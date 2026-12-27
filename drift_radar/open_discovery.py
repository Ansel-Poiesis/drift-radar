"""Deterministic zero-config open-domain concept discovery 2.0 & `.driftradar.yaml` generator.

v3.0 upgrades:
  - AST-driven code candidate extraction (Python `ast`, Tree-sitter TS/JS/Go/Java, strict regex fallback):
    eliminates function call kwargs, docstrings, parameter defaults, mutable `let` state flags,
    and `.env` credentials (`is_sensitive_key` + `redact_secrets`).
  - Automatic exclusion of test, fixture, build, audit, and telemetry snapshot files/directories.
  - Complete-Linkage / Medoid clustering replacing greedy snowball token union (`c_toks | cand.tokens`),
    requiring every member pair in a cluster to satisfy strict semantic similarity & consistent dimension.
  - Exports `extract_open_candidates_for_file(path, text, medium)` and `cluster_open_candidates(...)`
    so `IncrementalIRCache` can cache open-discovery candidates incrementally per file.
"""

from __future__ import annotations

import ast
import csv
import fnmatch
import io
import json
import re
try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:
    try:
        import tomli as tomllib  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

from drift_radar.conditions import extract_text_conditions, parse_scope_conditions, predicates_to_expr
from drift_radar.extractors.base import JsonSpanNode, parse_json_with_spans, rel_posix_path
from drift_radar.extractors.doc_policy import _read_document_lines, _update_fence_state
from drift_radar.extractors.table_csv import _pick_col, build_table_quantity
from drift_radar.extractors.ts_js import _camel_to_snake, _get_ts_parser, _node_text, _parse_literal
from drift_radar.models import (
    ArtifactSource,
    AtomicInvariant,
    ConditionPredicate,
    MediumType,
    NormalizedQuantity,
    Operator,
)
from drift_radar.normalizer import (
    detect_tax_basis,
    extract_quantity_from_clause,
    infer_unit_from_identifier,
    normalize_boolean,
    normalize_currency,
    normalize_data_size,
    normalize_duration,
    normalize_operator,
    normalize_rate,
    normalize_throughput,
)
from drift_radar.redaction import is_sensitive_key, redact_secrets
from drift_radar.symbol_table import eval_python_const_expr, eval_text_const_expr, parse_env_placeholder

# Directories excluded from open-domain discovery (relative path segments, lowercased)
OPEN_EXCLUDED_DIRS: frozenset[str] = frozenset({
    "tests",
    "test",
    "__tests__",
    "__fixtures__",
    "fixtures",
    "__mocks__",
    "mocks",
    "testdata",
    "e2e",
    "cypress",
    "playwright",
    "results",
    "audit",
    "audits",
    "benchmark",
    "benchmarks",
    "perf",
    "snapshots",
    "coverage",
    "dist",
    "build",
    "out",
    "target",
    "artifacts",
    "assets",
    "backlog",
    "motion",
})

OPEN_EXCLUDED_FILE_GLOBS: tuple[str, ...] = (
    "*_test.py",
    "test_*.py",
    "conftest.py",
    "*_test.go",
    "*test.java",
    "*.test.ts",
    "*.test.tsx",
    "*.test.js",
    "*.test.jsx",
    "*.test.cjs",
    "*.test.mjs",
    "*.spec.ts",
    "*.spec.tsx",
    "*.spec.js",
    "*.spec.jsx",
    "telemetry*.json",
    "audit*.json",
    "benchmark*.json",
    "verification*.json",
    "eval_report*.json",
    "trace*.json",
    "frames*.json",
    "raf-timing*.json",
    "*.analysis.json",
    "*.history.json",
    "metrics*.json",
    "prompts.json",
    "prompt-*.txt",
)

# High-signal engineering noise identifiers that are never cross-medium business policies
NOISE_IDENTIFIERS: frozenset[str] = frozenset({
    "port",
    "host",
    "debug",
    "verbose",
    "encoding",
    "charset",
    "indent",
    "status",
    "status_code",
    "http_status",
    "width",
    "height",
    "font_size",
    "line_height",
    "padding",
    "margin",
    "index",
    "offset",
    "page",
    "page_size",
    "chunk_size",
    "buffer_size",
    "batch_size",
    "workers",
    "threads",
    "exit_code",
    "true",
    "false",
    "null",
    "none",
    "version",
    "schema_version",
    "settled",
    "elapsed_ms",
    "elapsed_seconds",
    "sampled_span_ms",
    "average_cpu_percent",
    "capture_count",
    "expected_duration",
    "duration_ts",
    "duration",
    "max_ms",
    "min_ms",
    "ms",
    "intervals_above33ms",
    "retrieval_p50_ms",
    "retrieval_p95_ms",
    "llm_p50_ms",
    "llm_p95_ms",
    "latency_p50_ms",
    "latency_p95_ms",
    "retrieval_ms",
    "llm_ms",
    "latency_ms",
})

GENERIC_STOP_TOKENS: frozenset[str] = frozenset({
    "max",
    "min",
    "default",
    "limit",
    "threshold",
    "value",
    "amount",
    "num",
    "number",
    "count",
    "rate",
    "ratio",
    "percent",
    "pct",
    "days",
    "day",
    "hours",
    "hour",
    "minutes",
    "minute",
    "mins",
    "sec",
    "secs",
    "seconds",
    "second",
    "ms",
    "millis",
    "millisecond",
    "milliseconds",
    "cny",
    "rmb",
    "usd",
    "eur",
    "gbp",
    "yuan",
    "allow",
    "enable",
    "enabled",
    "forbid",
    "is",
    "has",
    "per",
    "of",
    "for",
    "in",
    "to",
    "the",
    "a",
    "an",
    "and",
    "or",
    "with",
    "from",
    "into",
    "right",
    "left",
    "text",
    "config",
    "setting",
    "policy",
    "rule",
    "time",
    "ts",
    "span",
    "median",
    "average",
    "mean",
    "elapsed",
    "total",
    "byte",
    "bytes",
    "kb",
    "mb",
    "gb",
    "tb",
    "kib",
    "mib",
    "gib",
    "tib",
    "bps",
    "qps",
    "rps",
    "rpm",
    "rph",
    "rpd",
})

# Bilingual business-stem mapping so Chinese docs and English code cluster deterministically
ZH_TO_EN_STEMS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("免运费", ("free", "shipping")),
    ("包邮", ("free", "shipping")),
    ("运费门槛", ("free", "shipping")),
    ("起送金额", ("min", "order", "delivery")),
    ("配送费", ("delivery", "fee")),
    ("积分抵扣", ("points", "deduction")),
    ("积分兑换", ("points", "redeem")),
    ("库存预留", ("inventory", "reserve")),
    ("库存锁定", ("inventory", "reserve")),
    ("锁单时长", ("inventory", "reserve")),
    ("订单超时", ("order", "expire")),
    ("支付超时", ("payment", "timeout")),
    ("登录失败", ("login", "attempt")),
    ("密码错误", ("login", "attempt")),
    ("锁定账号", ("login", "lock")),
    ("密码长度", ("password", "length")),
    ("口令长度", ("password", "length")),
    ("接口限流", ("api", "rate", "quota")),
    ("限流", ("api", "rate", "quota")),
    ("请求频率", ("api", "rate", "quota")),
    ("每分钟请求", ("api", "rate", "quota")),
    ("会话超时", ("session", "timeout")),
    ("登录有效期", ("session", "timeout")),
    ("免费试用", ("trial", "period")),
    ("试用期", ("trial", "period")),
    ("数据保留", ("data", "retention")),
    ("日志保留", ("log", "retention")),
    ("提现门槛", ("withdraw", "minimum")),
    ("单日提现", ("daily", "withdraw")),
    ("提现手续费", ("withdraw", "fee")),
    ("佣金比例", ("commission", "share")),
    ("分佣比例", ("commission", "share")),
    ("平台抽成", ("platform", "commission")),
    ("授信额度", ("credit", "line")),
    ("借款上限", ("loan", "cap")),
    ("年化利率", ("annual", "interest")),
    ("逾期罚息", ("overdue", "penalty")),
    ("首付比例", ("down", "payment")),
    ("折扣上限", ("discount", "cap")),
    ("最大折扣", ("discount", "cap")),
    ("邀请奖励", ("referral", "bonus")),
    ("发票税率", ("invoice", "tax")),
    ("退货运费", ("return", "shipping")),
    ("质保期", ("warranty", "period")),
    ("保修期", ("warranty", "period")),
)

EN_SYNONYM_MAP: dict[str, str] = {
    "attempts": "attempt",
    "retries": "attempt",
    "retry": "attempt",
    "tries": "attempt",
    "failures": "attempt",
    "rpm": "quota",
    "qps": "quota",
    "rps": "quota",
    "throttle": "quota",
    "ratelimit": "quota",
    "free_delivery": "shipping",
    "postage": "shipping",
    "freight": "shipping",
    "hold": "reserve",
    "lock": "reserve",
    "stock": "inventory",
    "point": "points",
    "credit_points": "points",
    "deduct": "deduction",
    "offset": "deduction",
    "expire": "timeout",
    "expiry": "timeout",
    "pwd": "password",
    "passwd": "password",
    "len": "length",
    "chars": "length",
    "characters": "length",
    "withdrawal": "withdraw",
    "payout": "withdraw",
    "apr": "interest",
    "late": "overdue",
    "delinquent": "overdue",
    "warranty_days": "warranty",
    "trial_days": "trial",
}

# Strict fallback regex (never matches `let`, never matches trailing comma `,` kwargs/params)
_STRICT_CONST_ASSIGN_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|final\s+[A-Za-z0-9_<>\[\]]+|public\s+static\s+final\s+[A-Za-z0-9_<>\[\]]+|private\s+static\s+final\s+[A-Za-z0-9_<>\[\]]+)?\s*"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[A-Za-z0-9_<>\[\]| ]+)?\s*=\s*"
    r"(?P<val>true|false|True|False|-?\d+(?:[_\d]*)(?:\.\d+)?)[LlfFdD]?\s*;?\s*(?:(?://|#)(?P<comment>.*))?$"
)

_ENV_ASSIGN_RE = re.compile(
    r"^\s*(?:export\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<val>[^#\n]*?)\s*(?:#(?P<comment>.*))?$"
)

_BUSINESS_SUFFIX_HINTS = (
    "days",
    "day",
    "hours",
    "hour",
    "minutes",
    "minute",
    "mins",
    "seconds",
    "second",
    "secs",
    "sec",
    "ms",
    "interval",
    "delay",
    "timeout",
    "ttl",
    "period",
    "window",
    "retention",
    "warranty",
    "cny",
    "rmb",
    "usd",
    "amount",
    "threshold",
    "score",
    "alpha",
    "weight",
    "price",
    "fee",
    "bonus",
    "cap",
    "limit",
    "rate",
    "ratio",
    "percent",
    "pct",
    "bps",
    "discount",
    "commission",
    "interest",
    "attempts",
    "retries",
    "rpm",
    "qps",
    "rps",
    "rph",
    "rpd",
    "quota",
    "length",
    "shipping",
    "points",
    "deduction",
    "reserve",
    "withdraw",
    "trial",
    "login",
    "password",
    "bytes",
    "kb",
    "mb",
    "gb",
    "kib",
    "mib",
    "gib",
)

# Technical/markup/benchmark words that must NOT become spurious open-domain business concepts in prose docs
_DOC_PROSE_NOISE_TOKENS: frozenset[str] = frozenset({
    "api", "docs", "doc", "json", "yaml", "yml", "md", "markdown", "http", "https", "url",
    "html", "img", "src", "alt", "href", "width", "height", "svg", "png", "jpg", "jpeg",
    "webp", "css", "js", "ts", "tsx", "py", "mcp", "cli", "fast", "fastapi", "view2",
    "webview2", "web", "p50", "p95", "p99", "sha256", "audit", "task", "tasks", "test",
    "tests", "passed", "failed", "badge", "badges", "logo", "style", "color", "white",
    "dark", "light", "paper", "preview", "assets", "github", "releases", "latest",
    "download", "windows", "linux", "macos", "file", "files", "line", "lines", "item",
    "items", "chunk", "chunks", "operations", "readme", "agents", "changelog", "local",
    "host", "server", "client", "worker", "desktop", "agent", "model", "prompt", "token",
    "tokens", "mode", "flag", "flags", "check", "checks", "status", "error", "level",
    "met", "ok", "utf", "utf8", "pdf", "csv", "txt", "mib", "gib", "mb", "gb", "kb",
    "ms", "v1", "v2", "v3", "v4", "vf", "gpu", "cuda", "cudnn", "float16", "int8",
    "workbench", "chromium", "headless",
    "supplement", "semantic", "support", "not", "assessed", "citation", "compact", "ingest",
    "true", "false", "none", "null", "for", "the", "with", "from", "into", "that", "this",
    "product", "app", "ui", "ux", "dom", "css", "svg", "env", "git", "pr", "ci", "cd",
    "and", "or", "right", "left", "text", "bold", "word", "letter", "letters",
})

# Generic single-stem engineering identifiers that must NEVER merge unrelated constants on a 1-token overlap
_GENERIC_SOLO_CODE_TOKENS: frozenset[str] = frozenset({
    "timeout", "ttl", "attempt", "interval", "delay", "quota", "length",
    "count", "score", "weight", "alpha", "ratio", "threshold", "budget",
    "debounce", "duration", "latency", "window", "period", "exit", "enter",
    "save", "load", "start", "stop", "init", "poll", "sync", "wait", "sleep",
    "pause", "tick", "frame", "step", "render", "scroll", "fade", "slide",
    "zoom", "scale", "opacity", "beta", "delta", "size", "bytes", "limit",
    "cap", "rate", "fee", "bonus", "price", "value", "state", "settled",
    "capture", "sample", "sampled", "cpu", "memory", "control", "leave",
    "fallback", "response", "request", "payload", "body", "buffer", "cache",
})

_CURRENCY_IDENT_HINTS = (
    "cny", "rmb", "usd", "eur", "gbp", "hkd", "jpy", "yuan", "amount", "price", "fee",
    "shipping", "withdraw", "bonus", "credit", "loan", "refund", "payout", "reimburse",
    "cost", "budget", "salary", "pay",
)

_DIMENSIONLESS_SCORE_HINTS = (
    "threshold", "score", "alpha", "beta", "gamma", "weight", "epsilon",
    "temperature", "prob", "confidence", "similarity", "abstain", "rerank",
)

_TELEMETRY_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:elapsed|sampled|p50|p95|p99|latency|cpu|memory|rss|heap|fps|raf|frame|capture|duration_ts|expected_duration|above\d+ms)(?:$|_)"
)

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_INLINE_CODE_RE = re.compile(r"`[^`]+`")
_PURE_HTML_LINE_RE = re.compile(r"^\s*</?(?:img|a|p|div|span|br|hr|table|tr|td|th|picture|source|figure)\b", re.IGNORECASE)

_DOC_POLICY_SIGNAL_RE = re.compile(
    r"(?:不得|必须|上限|下限|门槛|限额|阈值|配额|最多|至少|不超过|不低于|扣款|退款|报销|"
    r"免运费|运费|违约金|试用期|质保期|保修期|审批|锁定|保留|费率|利率|税率|折扣|佣金|提现|起送|"
    r"at\s+most|at\s+least|must|policy|threshold|limit|quota|cap|maximum|minimum)",
    re.IGNORECASE,
)

_DOC_ENGINEERING_LOG_NOISE_RE = re.compile(
    r"(?:SHA256|WebView2|Headless|Chromium|pytest|unittest|自动测试通过|变更文件|安装目录|备份并同步|"
    r"历史任务|正式\s*VF|VF\s*组|合成镜头|千镜|复用配置|同配置\s*\d+\s*次|重开|次切片|非空白字符|"
    r"扫描前\s*\d+|img\.shields\.io|for-the-badge|Level\s*\d+\s*徽章|徽章|字体缩放|字号|像素宽|契约一致)",
    re.IGNORECASE,
)

_DOC_CHANGE_STAT_PCT_RE = re.compile(
    r"(?:[+\-−－]\s*\d+(?:\.\d+)?\s*%|(?:瘦身|释放|压至|压缩|减少|降低|提升|提速|加速|增长|下降).{0,16}\d+(?:\.\d+)?\s*%)",
    re.IGNORECASE,
)

_DOC_EXAMPLE_NUM_RE = re.compile(r"(?:例如|比如|举例|示例|e\.g\.)\s*[:：]?\s*\d", re.IGNORECASE)

_DOC_COUNT_NOISE_OBJ_RE = re.compile(
    r"\d+(?:,\d{3})*\s*(?:项自动测试|项测试|个测试|passed|tests?|tasks?|条历史任务|条任务|"
    r"条记录|个变更文件|个文件|个资源文件|个正式|个镜头|次重开|次切片|个主题|个可用设备|个非空白字符|个字符|列)",
    re.IGNORECASE,
)

_DOC_SEMVER_RE = re.compile(
    r"(?:^|[\s/(\[（\-])(?:v|ver|version|版本|OPERATIONS\-)\s*\d+(?:\.\d+){1,3}\b|"
    r"\b\d+\.\d+\.\d+\b|"
    r"^\s*0\.\d+\s*(?:的|版|增加|新增|发布|支持|修复|重构|升级)",
    re.IGNORECASE,
)


def is_excluded_open_discovery_path(rel_path: str) -> bool:
    """Return True if a relative repo path is a test, fixture, build, audit, or telemetry artifact."""
    norm = rel_path.replace("\\", "/").lstrip("./")
    parts = [p.lower() for p in norm.split("/") if p]
    if not parts:
        return True
    # Check directory segments
    for seg in parts[:-1]:
        if seg in OPEN_EXCLUDED_DIRS:
            return True
    fname = parts[-1]
    for pat in OPEN_EXCLUDED_FILE_GLOBS:
        if fnmatch.fnmatch(fname, pat):
            return True
    return False


@dataclass
class OpenCandidate:
    """Raw extracted candidate invariant awaiting cross-file complete-linkage clustering."""

    rel_path: str
    medium: MediumType
    line_start: int
    symbol: str
    excerpt: str
    dimension: str
    quantity: NormalizedQuantity
    tokens: frozenset[str]
    raw_identifier: str
    label_hint: str
    conditions: list[ConditionPredicate] = field(default_factory=list)
    doc_version: Optional[str] = None
    effective_date: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rel_path": self.rel_path,
            "medium": self.medium.value,
            "line_start": self.line_start,
            "symbol": self.symbol,
            "excerpt": self.excerpt,
            "dimension": self.dimension,
            "quantity": self.quantity.model_dump(mode="json"),
            "tokens": sorted(self.tokens),
            "raw_identifier": self.raw_identifier,
            "label_hint": self.label_hint,
            "conditions": [c.model_dump(mode="json") for c in self.conditions],
            "doc_version": self.doc_version,
            "effective_date": self.effective_date,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "OpenCandidate":
        return cls(
            rel_path=str(payload["rel_path"]),
            medium=MediumType(payload["medium"]),
            line_start=int(payload["line_start"]),
            symbol=str(payload["symbol"]),
            excerpt=str(payload["excerpt"]),
            dimension=str(payload["dimension"]),
            quantity=NormalizedQuantity.model_validate(payload["quantity"]),
            tokens=frozenset(str(t) for t in payload.get("tokens", [])),
            raw_identifier=str(payload.get("raw_identifier", "")),
            label_hint=str(payload.get("label_hint", "")),
            conditions=[ConditionPredicate.model_validate(c) for c in payload.get("conditions", [])],
            doc_version=payload.get("doc_version"),
            effective_date=payload.get("effective_date"),
        )


def _tokenize_identifier(ident: str) -> frozenset[str]:
    snake = _camel_to_snake(ident)
    raw_parts = [p for p in re.split(r"[^a-z0-9]+", snake.lower()) if len(p) >= 2]
    stems: set[str] = set()
    for p in raw_parts:
        mapped = EN_SYNONYM_MAP.get(p, p)
        if mapped not in GENERIC_STOP_TOKENS:
            stems.add(mapped)
    return frozenset(stems)


def _tokenize_prose(text: str, *, filter_doc_noise: bool = False) -> tuple[frozenset[str], str]:
    stems: set[str] = set()
    matched_zh: list[str] = []
    for zh, en_tuple in ZH_TO_EN_STEMS:
        if zh in text:
            stems.update(en_tuple)
            matched_zh.append(zh)
    for word in re.findall(r"[A-Za-z][A-Za-z0-9_]{2,}", text):
        toks = _tokenize_identifier(word)
        if filter_doc_noise:
            toks = frozenset(t for t in toks if t not in _DOC_PROSE_NOISE_TOKENS)
        stems.update(toks)
    label = matched_zh[0] if matched_zh else ""
    return frozenset(stems), label


def _has_token(snake: str, *candidates: str) -> bool:
    parts = set(re.split(r"[^a-z0-9]+", snake.lower()))
    return any(c in parts for c in candidates)


def _infer_dimension_and_quantity(
    ident: str,
    val: bool | float,
    comment: str,
) -> tuple[Optional[str], Optional[NormalizedQuantity]]:
    snake = _camel_to_snake(ident)
    low = snake.lower()
    ctx = f"{low} {comment}".lower()

    if isinstance(val, bool):
        return "boolean", normalize_boolean(val, context_text=ctx)

    inferred_op = Operator.EQ
    stripped_low = low.lstrip("_")
    if stripped_low.startswith(("max_", "upper_")) or stripped_low.endswith(("_limit", "_cap", "_max")):
        inferred_op = Operator.LTE
    elif stripped_low.startswith(("min_", "lower_")) or stripped_low.endswith(("_min", "_minimum", "_threshold")):
        inferred_op = Operator.GTE

    # 0. Explicit throughput identifiers (`_qps`, `_rps`, `_rpm`, `_rph`, `_rpd`, `req_per_sec`, `req_per_min`)
    if _has_token(low, "qps", "rps", "rpm", "rph", "rpd") or any(
        k in low for k in ("req_per_sec", "req_per_min", "req_per_hour", "req_per_day")
    ):
        unit = infer_unit_from_identifier(low, comment, "throughput")
        qty = normalize_throughput(val, unit, operator=inferred_op, context_text=f"{ident} {comment}", raw_value=f"{val:g} {unit}")
        return "throughput", qty

    # 0.5 Explicit data size identifiers (`_bytes`, `_kb`, `_mb`, `_gb`, `_kib`, `_mib`, `_gib`)
    if _has_token(low, "bytes", "kb", "mb", "gb", "tb", "kib", "mib", "gib", "tib"):
        unit = infer_unit_from_identifier(low, comment, "data_size")
        qty = normalize_data_size(val, unit, operator=inferred_op, context_text=f"{ident} {comment}", raw_value=f"{val:g} {unit}")
        return "data_size", qty

    has_currency_cue = (
        any(k in low for k in _CURRENCY_IDENT_HINTS)
        or any(u in comment for u in ("万元", "千元", "元", "CNY", "RMB", "USD", "¥", "￥", "$"))
    )
    has_dimensionless_cue = any(k in low for k in _DIMENSIONLESS_SCORE_HINTS)
    has_explicit_rate_cue = any(k in low for k in ("percent", "pct", "bps", "commission", "discount", "interest", "tax", "deduction"))

    # 1. Explicit business rates (or rate/ratio without dimensionless score/threshold semantics)
    if (
        has_explicit_rate_cue
        or (any(k in low for k in ("rate", "ratio")) and not has_dimensionless_cue and not has_currency_cue)
    ):
        if _has_token(low, "bps") or "bps" in comment.lower() or "基点" in comment:
            qty = normalize_rate(val, "bps", operator=inferred_op, context_text=f"{ident} {comment}", explicit_basis=detect_tax_basis(f"{ident} {comment}"), raw_value=f"{val:g} bps")
            return "rate", qty
        if 0.0 < abs(val) <= 100.0:
            qty = normalize_rate(
                val,
                "%" if ("pct" in low or "percent" in low or "%" in comment) else "",
                operator=inferred_op,
                context_text=f"{ident} {comment}",
                explicit_basis=detect_tax_basis(f"{ident} {comment}"),
                raw_value=f"{val:g}",
            )
            return "rate", qty

    # 2. Sub-day / fine-grained duration identifiers (NEVER infer calendar_day for timeout/ttl/sec/ms/interval/delay/hour/minute!)
    has_fine_time = (
        _has_token(
            low,
            "ms", "millis", "millisecond", "milliseconds",
            "sec", "secs", "second", "seconds",
            "mins", "minute", "minutes",
            "hour", "hours", "hr", "hrs",
            "timeout", "ttl", "interval", "delay", "reserve",
        )
        or low.endswith("_min")
        or any(k in low for k in ("timeout", "ttl", "interval", "delay", "millis", "second", "minute", "hour"))
    )
    has_day_cue = (
        _has_token(low, "day", "days")
        or any(k in low for k in ("business_day", "calendar_day"))
        or any(u in comment for u in ("工作日", "自然日", "天"))
    )

    if has_fine_time and not has_day_cue:
        if _has_token(low, "ms", "millis", "millisecond", "milliseconds") or "毫秒" in comment:
            qty = normalize_duration(val, "ms", operator=inferred_op, context_text=f"{ident} {comment}", raw_value=f"{val:g}")
            return "duration", qty
        if _has_token(low, "sec", "secs", "second", "seconds") or "second" in low or "秒" in comment:
            qty = normalize_duration(val, "秒", operator=inferred_op, context_text=f"{ident} {comment}", raw_value=f"{val:g}")
            return "duration", qty
        if _has_token(low, "mins", "minute", "minutes") or low.endswith("_min") or "minute" in low or "分钟" in comment:
            qty = NormalizedQuantity(
                raw_value=f"{val:g} 分钟",
                value=float(val),
                canonical_unit="minute",
                dimension="duration",
                comparable_value=round(float(val) / (24.0 * 60.0), 6),
                operator=inferred_op,
            )
            return "duration", qty
        if _has_token(low, "hour", "hours", "hr", "hrs") or "hour" in low or "小时" in comment:
            qty = normalize_duration(val, "小时", operator=inferred_op, context_text=f"{ident} {comment}", raw_value=f"{val:g}")
            return "duration", qty
        qty = normalize_duration(val, "秒", operator=inferred_op, context_text=f"{ident} {comment}", raw_value=f"{val:g}")
        return "duration", qty

    # 3. Day/period-based durations
    if has_day_cue or any(k in low for k in ("period", "retention", "warranty", "trial")):
        unit = "工作日" if ("business" in ctx or "working" in ctx or "工作日" in comment) else "天"
        qty = normalize_duration(
            val,
            unit,
            operator=inferred_op,
            context_text=f"{ident} {comment}",
            explicit_basis="business_day" if unit == "工作日" else None,
            raw_value=f"{val:g}",
        )
        return "duration", qty

    # 4. Currency (requires explicit currency/money semantic cue; bare `threshold`/`score`/`alpha`/`weight` NEVER maps to CNY!)
    if has_currency_cue:
        unit = "万元" if ("wan" in low or "万元" in comment) else "元"
        qty = normalize_currency(
            val,
            unit,
            operator=inferred_op,
            context_text=f"{ident} {comment}",
            raw_value=f"{val:g}",
        )
        return "currency", qty

    # 5. Dimensionless thresholds / scores / weights / ratios
    if has_dimensionless_cue or any(k in low for k in ("ratio", "rate")):
        qty = NormalizedQuantity(
            raw_value=f"{val:g}",
            value=float(val),
            canonical_unit="score",
            dimension="score",
            comparable_value=float(val),
            operator=inferred_op,
        )
        return "score", qty

    # 6. Discrete counts
    if any(k in low for k in ("attempts", "retries", "retry", "quota", "length", "chars", "count")):
        qty = NormalizedQuantity(
            raw_value=f"{val:g}",
            value=float(val),
            canonical_unit="count",
            dimension="count",
            comparable_value=float(val),
            operator=inferred_op,
        )
        return "count", qty

    return None, None


def _make_code_candidate(
    *,
    rel_path: str,
    lineno: int,
    name: str,
    val: bool | float | int,
    excerpt: str,
    comment: str,
    covered_lines: set[tuple[str, int]],
    symbol: Optional[str] = None,
) -> Optional[OpenCandidate]:
    if (rel_path, lineno) in covered_lines:
        return None
    if is_sensitive_key(name):
        return None
    snake = _camel_to_snake(name)
    if snake in NOISE_IDENTIFIERS or len(snake) < 4 or _TELEMETRY_KEY_RE.search(snake):
        return None
    if not any(h in snake for h in _BUSINESS_SUFFIX_HINTS):
        return None
    if not isinstance(val, (bool, float, int)):
        return None
    if not isinstance(val, bool) and float(val) == 0.0 and any(
        k in snake for k in ("latency", "elapsed", "score", "ms", "bm25", "rrf", "dense", "attempt", "retry")
    ):
        return None
    clean_comment = redact_secrets(comment)
    dim, qty = _infer_dimension_and_quantity(name, val, clean_comment)
    if not dim or qty is None:
        return None
    tokens = _tokenize_identifier(name)
    prose_tokens, zh_label = _tokenize_prose(clean_comment)
    combined_tokens = frozenset(tokens | prose_tokens)
    if not combined_tokens:
        return None
    return OpenCandidate(
        rel_path=rel_path,
        medium=MediumType.CODE,
        line_start=lineno,
        symbol=symbol or name,
        excerpt=redact_secrets(excerpt.strip())[:240],
        dimension=dim,
        quantity=qty,
        tokens=combined_tokens,
        raw_identifier=snake,
        label_hint=zh_label or snake.replace("_", " ").title(),
    )


def _extract_python_ast_open_candidates(
    rel_path: str,
    text: str,
    covered_lines: set[tuple[str, int]],
) -> list[OpenCandidate]:
    """Extract only module-level & class-level immutable constants via Python `ast` (zero kwargs/docstring/local noise)."""
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError:
        return []
    lines = text.splitlines()

    # Collect local constant map and detect reassigned variables (mutable state flags)
    local_exprs: dict[str, ast.AST] = {}
    assign_counts: dict[str, int] = defaultdict(int)
    targets_to_visit: list[tuple[str, ast.stmt, str]] = []

    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            t_name = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                t_name = node.targets[0].id
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                t_name = node.target.id
            if t_name:
                assign_counts[t_name] += 1
                if node.value is not None:
                    local_exprs[t_name] = node.value
                targets_to_visit.append((t_name, node, t_name))
        elif isinstance(node, ast.ClassDef):
            cls_counts: dict[str, int] = defaultdict(int)
            for item in node.body:
                t_name = None
                if isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
                    t_name = item.targets[0].id
                elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name) and item.value is not None:
                    t_name = item.target.id
                if t_name:
                    cls_counts[t_name] += 1
            for item in node.body:
                t_name = None
                if isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
                    t_name = item.targets[0].id
                elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name) and item.value is not None:
                    t_name = item.target.id
                if t_name and cls_counts[t_name] == 1:
                    targets_to_visit.append((t_name, item, f"{node.name}.{t_name}"))

    out: list[OpenCandidate] = []
    for name, stmt, sym in targets_to_visit:
        if "." not in sym and assign_counts[name] > 1:
            continue
        val_node = getattr(stmt, "value", None)
        if val_node is None:
            continue
        val, _unit = eval_python_const_expr(val_node, lambda n: local_exprs.get(n))
        if not isinstance(val, (bool, int, float)):
            continue
        lineno = getattr(stmt, "lineno", 1)
        raw_line = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
        comment = raw_line.split("#", 1)[1].strip() if "#" in raw_line else ""
        cand = _make_code_candidate(
            rel_path=rel_path,
            lineno=lineno,
            name=name,
            val=val,
            excerpt=raw_line,
            comment=comment,
            covered_lines=covered_lines,
            symbol=sym,
        )
        if cand is not None:
            out.append(cand)
    return out


def _extract_ts_ast_open_candidates(
    rel_path: str,
    suffix: str,
    text: str,
    covered_lines: set[tuple[str, int]],
) -> Optional[list[OpenCandidate]]:
    """Extract only top-level `const` / `enum` / config-object constants via Tree-sitter (zero `let`/function-local/param noise)."""
    parser = _get_ts_parser(suffix)
    if parser is None:
        return None
    source_bytes = text.encode("utf-8")
    lines = text.splitlines()
    root = parser.parse(source_bytes).root_node
    out: list[OpenCandidate] = []
    const_vals: dict[str, tuple[Any, Optional[str]]] = {}

    def _inline_comment(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            ln = lines[lineno - 1]
            if "//" in ln:
                return ln.split("//", 1)[1].strip()
        return ""

    def _handle_declarator(decl, *, prefix: str = "") -> None:
        name_node = decl.child_by_field_name("name")
        val_node = decl.child_by_field_name("value")
        if name_node is None or val_node is None:
            return
        name = _node_text(name_node, source_bytes).strip()
        if not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", name):
            return
        if val_node.type == "object":
            for child in val_node.named_children:
                if child.type == "pair":
                    k_n = child.child_by_field_name("key")
                    v_n = child.child_by_field_name("value")
                    if k_n and v_n:
                        k_txt = _node_text(k_n, source_bytes).strip().strip("'\"")
                        v_txt = _node_text(v_n, source_bytes).strip()
                        val, unit = eval_text_const_expr(v_txt, lambda n: const_vals.get(n), lang="ts")
                        if isinstance(val, (bool, int, float)):
                            lno = child.start_point[0] + 1
                            raw_ln = lines[lno - 1] if 1 <= lno <= len(lines) else ""
                            cand = _make_code_candidate(
                                rel_path=rel_path,
                                lineno=lno,
                                name=k_txt,
                                val=val,
                                excerpt=raw_ln,
                                comment=_inline_comment(lno),
                                covered_lines=covered_lines,
                                symbol=f"{name}.{k_txt}",
                            )
                            if cand is not None:
                                out.append(cand)
            return

        v_txt = _node_text(val_node, source_bytes).strip()
        val, unit = eval_text_const_expr(v_txt, lambda n: const_vals.get(n), lang="ts")
        if isinstance(val, (bool, int, float)):
            const_vals[name] = (val, unit)
            lno = decl.start_point[0] + 1
            raw_ln = lines[lno - 1] if 1 <= lno <= len(lines) else ""
            cand = _make_code_candidate(
                rel_path=rel_path,
                lineno=lno,
                name=name,
                val=val,
                excerpt=raw_ln,
                comment=_inline_comment(lno),
                covered_lines=covered_lines,
                symbol=f"{prefix}{name}",
            )
            if cand is not None:
                out.append(cand)

    # Walk ONLY top-level statements (and exported declarations), NEVER inside function bodies
    for child in root.named_children:
        node = child
        if node.type == "export_statement":
            decl = node.child_by_field_name("declaration")
            if decl is None:
                continue
            node = decl
        if node.type == "lexical_declaration":
            # Strictly require `const`, NEVER `let`!
            decl_text = _node_text(node, source_bytes).lstrip()
            if not decl_text.startswith("const "):
                continue
            for sub in node.named_children:
                if sub.type == "variable_declarator":
                    _handle_declarator(sub)
        elif node.type == "enum_declaration":
            ename_n = node.child_by_field_name("name")
            ebody = node.child_by_field_name("body")
            ename = _node_text(ename_n, source_bytes).strip() if ename_n else ""
            if ebody is not None:
                for sub in ebody.named_children:
                    if sub.type == "enum_assignment":
                        mn = sub.child_by_field_name("name")
                        vn = sub.child_by_field_name("value")
                        if mn and vn:
                            mname = _node_text(mn, source_bytes).strip()
                            val, _ = eval_text_const_expr(_node_text(vn, source_bytes).strip(), lambda n: const_vals.get(n), lang="ts")
                            if isinstance(val, (bool, int, float)):
                                lno = sub.start_point[0] + 1
                                raw_ln = lines[lno - 1] if 1 <= lno <= len(lines) else ""
                                cand = _make_code_candidate(
                                    rel_path=rel_path,
                                    lineno=lno,
                                    name=mname,
                                    val=val,
                                    excerpt=raw_ln,
                                    comment=_inline_comment(lno),
                                    covered_lines=covered_lines,
                                    symbol=f"{ename}.{mname}" if ename else mname,
                                )
                                if cand is not None:
                                    out.append(cand)
    return out


def _extract_env_open_candidates(
    rel_path: str,
    text: str,
    covered_lines: set[tuple[str, int]],
) -> list[OpenCandidate]:
    out: list[OpenCandidate] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = _ENV_ASSIGN_RE.match(raw_line)
        if not m:
            continue
        name = m.group("name")
        if is_sensitive_key(name):
            continue
        raw_v = m.group("val").strip()
        ph = parse_env_placeholder(raw_v)
        if ph is not None:
            raw_v = ph[1]
        lit = _parse_literal(raw_v)
        if not isinstance(lit, (bool, int, float)):
            continue
        comment = (m.group("comment") or "").strip()
        cand = _make_code_candidate(
            rel_path=rel_path,
            lineno=lineno,
            name=name,
            val=lit,
            excerpt=stripped,
            comment=comment,
            covered_lines=covered_lines,
            symbol=name,
        )
        if cand is not None:
            out.append(cand)
    return out


def _extract_toml_open_candidates(
    rel_path: str,
    text: str,
    covered_lines: set[tuple[str, int]],
) -> list[OpenCandidate]:
    if tomllib is None:
        return []
    try:
        data = tomllib.loads(text)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    lines = text.splitlines()
    out: list[OpenCandidate] = []

    def _find_line(k: str) -> int:
        pat = re.compile(rf"^\s*['\"]?{re.escape(k)}['\"]?\s*=")
        for idx, ln in enumerate(lines, start=1):
            if pat.match(ln):
                return idx
        return 1

    def _walk(obj: dict[str, Any], trail: list[str]) -> None:
        for k, v in obj.items():
            if is_sensitive_key(str(k)):
                continue
            if isinstance(v, dict):
                _walk(v, trail + [str(k)])
            elif isinstance(v, (bool, int, float)):
                lno = _find_line(str(k))
                raw_ln = lines[lno - 1] if 1 <= lno <= len(lines) else f"{k} = {v}"
                comment = raw_ln.split("#", 1)[1].strip() if "#" in raw_ln else ""
                cand = _make_code_candidate(
                    rel_path=rel_path,
                    lineno=lno,
                    name=str(k),
                    val=v,
                    excerpt=raw_ln,
                    comment=comment,
                    covered_lines=covered_lines,
                    symbol=".".join(trail + [str(k)]),
                )
                if cand is not None:
                    out.append(cand)

    _walk(data, [])
    return out


def _extract_code_open_candidates(
    path: Path,
    rel_path: str,
    text: str,
    covered_lines: set[tuple[str, int]],
) -> list[OpenCandidate]:
    suf = path.suffix.lower()
    fname = path.name.lower()

    if fname == ".env" or fname.startswith(".env.") or fname.endswith(".env"):
        return _extract_env_open_candidates(rel_path, text, covered_lines)
    if suf == ".py":
        return _extract_python_ast_open_candidates(rel_path, text, covered_lines)
    if suf in {".ts", ".tsx", ".js", ".mjs", ".cjs"}:
        ts_res = _extract_ts_ast_open_candidates(rel_path, suf, text, covered_lines)
        if ts_res is not None:
            return ts_res
    if suf == ".toml":
        if fname in {"pyproject.toml", "cargo.toml", "poetry.toml", "ruff.toml", "mypy.toml"}:
            return []
        return _extract_toml_open_candidates(rel_path, text, covered_lines)

    # Strict regex fallback (Go/Java or TS without Tree-sitter): ignores `let` and trailing commas `,`
    out: list[OpenCandidate] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*", "--", "let ", "export let ")):
            continue
        if stripped.rstrip().endswith(","):
            continue
        m = _STRICT_CONST_ASSIGN_RE.match(raw_line)
        if not m:
            continue
        name = m.group("name")
        lit = _parse_literal(m.group("val"))
        if not isinstance(lit, (bool, float, int)):
            continue
        comment = (m.group("comment") or "").strip()
        cand = _make_code_candidate(
            rel_path=rel_path,
            lineno=lineno,
            name=name,
            val=lit,
            excerpt=stripped,
            comment=comment,
            covered_lines=covered_lines,
        )
        if cand is not None:
            out.append(cand)
    return out


def _sanitize_doc_text_for_open(text: str) -> str:
    """Strip HTML tags, URLs, Markdown link destinations, and inline code spans before open-discovery parsing."""
    cleaned = _MD_LINK_RE.sub(r"\1", text)
    cleaned = _HTML_TAG_RE.sub(" ", cleaned)
    cleaned = _URL_RE.sub(" ", cleaned)
    cleaned = _INLINE_CODE_RE.sub(" ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _is_doc_noise_candidate(
    raw_clause: str,
    clean_clause: str,
    dim: str,
    qty: NormalizedQuantity,
    zh_label: str,
) -> bool:
    """Reject non-policy document noise: HTML attributes, semvers, delta/shrink stats, test/task/file counts."""
    if _DOC_ENGINEERING_LOG_NOISE_RE.search(raw_clause):
        return True
    if _DOC_EXAMPLE_NUM_RE.search(clean_clause):
        return True
    if dim == "rate":
        if _DOC_CHANGE_STAT_PCT_RE.search(raw_clause):
            return True
        if qty.value is not None and qty.value > 100.0 and not re.search(r"利率|倍率|罚息|赔付", clean_clause):
            return True
        if "%" not in qty.raw_value and "百分比" not in qty.raw_value and "bps" not in qty.raw_value.lower() and "‰" not in qty.raw_value and _DOC_SEMVER_RE.search(raw_clause):
            return True
    if dim == "count":
        if _DOC_COUNT_NOISE_OBJ_RE.search(raw_clause):
            return True
    if not zh_label and not _DOC_POLICY_SIGNAL_RE.search(clean_clause):
        return True
    return False


def _extract_doc_open_candidates(
    path: Path,
    rel_path: str,
    text: Optional[str],
    covered_lines: set[tuple[str, int]],
) -> list[OpenCandidate]:
    if text is not None and path.suffix.lower() not in {".pdf", ".docx"}:
        lines = text.splitlines()
    else:
        lines, _ = _read_document_lines(path)
    out: list[OpenCandidate] = []
    fence_char: Optional[str] = None
    fence_len = 0

    for lineno, raw_line in enumerate(lines, start=1):
        toggled, fence_char, fence_len = _update_fence_state(raw_line, fence_char, fence_len)
        stripped = raw_line.strip()
        if toggled or fence_char is not None or not stripped or stripped.startswith("#") or (rel_path, lineno) in covered_lines:
            continue
        if _PURE_HTML_LINE_RE.match(stripped):
            continue

        for raw_clause in [c.strip() for c in re.split(r"[；;]", stripped) if c.strip()]:
            clean_clause = _sanitize_doc_text_for_open(raw_clause)
            if not clean_clause:
                continue
            tokens, zh_label = _tokenize_prose(clean_clause, filter_doc_noise=True)
            if len(tokens) < 2:
                continue

            dim_candidates: list[tuple[str, Optional[NormalizedQuantity]]] = []
            if any(u in clean_clause for u in ("%", "‰", "百分比", "比例", "费率", "利率", "基点")) or re.search(r"\bbps\b", clean_clause, re.IGNORECASE):
                dim_candidates.append(("rate", extract_quantity_from_clause(clean_clause, "rate", Operator.EQ)))
            if any(u in clean_clause for u in ("万元", "千元", "元", "¥", "￥", "CNY", "RMB")):
                dim_candidates.append(("currency", extract_quantity_from_clause(clean_clause, "currency", Operator.GTE)))
            if re.search(r"\d+(?:,\d{3})*(?:\.\d+)?\s*(?:次/分钟|次/秒|次/小时|次/天|rpm|qps|rps|rph|rpd|req/s|req/min|MB/s|KB/s|GB/s)", clean_clause, re.IGNORECASE):
                dim_candidates.append(("throughput", extract_quantity_from_clause(clean_clause, "throughput", Operator.LTE)))
            if any(u in clean_clause for u in ("分钟", "minutes", "mins")):
                mm = re.search(r"(\d+(?:\.\d+)?)\s*(分钟|minutes?|mins?)", clean_clause, re.IGNORECASE)
                if mm:
                    val = float(mm.group(1))
                    op = normalize_operator(clean_clause, default=Operator.LTE)
                    dim_candidates.append(
                        (
                            "duration",
                            NormalizedQuantity(
                                raw_value=mm.group(0).strip(),
                                value=val,
                                canonical_unit="minute",
                                dimension="duration",
                                comparable_value=round(val / (24.0 * 60.0), 6),
                                operator=op,
                            ),
                        )
                    )
            if any(u in clean_clause for u in ("工作日", "自然日", "天", "小时", "周", "个月", "days", "hours")):
                dim_candidates.append(("duration", extract_quantity_from_clause(clean_clause, "duration", Operator.LTE)))
            if re.search(r"\d+(?:,\d{3})*\s*(?:次|位|字符|笔|attempts?|retries)", clean_clause, re.IGNORECASE):
                dim_candidates.append(("count", extract_quantity_from_clause(clean_clause, "count", Operator.LTE)))

            for dim, qty in dim_candidates:
                if qty is not None and not _is_doc_noise_candidate(raw_clause, clean_clause, dim, qty, zh_label):
                    out.append(
                        OpenCandidate(
                            rel_path=rel_path,
                            medium=MediumType.DOC,
                            line_start=lineno,
                            symbol=zh_label or "doc.clause",
                            excerpt=redact_secrets(stripped)[:240],
                            dimension=qty.dimension,
                            quantity=qty,
                            tokens=tokens,
                            raw_identifier="",
                            label_hint=zh_label or " ".join(sorted(tokens)),
                            conditions=extract_text_conditions(clean_clause),
                        )
                    )
                    break
    return out


def _extract_table_open_candidates(
    path: Path,
    rel_path: str,
    text: Optional[str],
    covered_lines: set[tuple[str, int]],
) -> list[OpenCandidate]:
    suffix = path.suffix.lower()
    rows_with_lno: list[tuple[int, str, dict[str, str]]] = []

    if suffix in {".csv", ".tsv"}:
        raw_text = text if text is not None else path.read_text(encoding="utf-8-sig", errors="replace")
        raw_lines = raw_text.splitlines()
        reader = csv.DictReader(io.StringIO(raw_text), delimiter="\t" if suffix == ".tsv" else ",")
        for idx, row in enumerate(reader):
            lno = idx + 2
            if (rel_path, lno) in covered_lines:
                continue
            excerpt = raw_lines[lno - 1].strip() if lno <= len(raw_lines) else ""
            rows_with_lno.append((lno, excerpt, {k: (v or "").strip() for k, v in row.items() if k}))
    elif suffix in {".xlsx", ".xlsm"}:
        try:
            import openpyxl  # type: ignore[import-not-found]
        except ImportError:
            return []
        wb = openpyxl.load_workbook(filename=str(path), data_only=True, read_only=True)
        try:
            for sheet in wb.worksheets:
                it = sheet.iter_rows(values_only=True)
                try:
                    header_tuple = next(it)
                except StopIteration:
                    continue
                headers = [str(h).strip() if h is not None else "" for h in header_tuple]
                for r_idx, vals in enumerate(it, start=2):
                    if (rel_path, r_idx) in covered_lines:
                        continue
                    row_d = {
                        headers[i]: ("" if vals[i] is None else str(vals[i]).strip())
                        for i in range(min(len(headers), len(vals)))
                        if headers[i]
                    }
                    excerpt = ", ".join(f"{k}={v}" for k, v in row_d.items() if v)
                    rows_with_lno.append((r_idx, excerpt, row_d))
        finally:
            wb.close()

    out: list[OpenCandidate] = []
    for lno, excerpt, row in rows_with_lno:
        metric = _pick_col(row, ("metric", "key", "rule", "concept", "rule_key", "指标"))
        val_raw = _pick_col(row, ("value", "threshold", "amount", "数值"))
        unit_raw = _pick_col(row, ("unit", "单位"))
        op_raw = _pick_col(row, ("rule_operator", "operator", "op", "操作符"))
        basis_raw = _pick_col(row, ("basis", "tax_basis", "direction", "口径"))
        scope_raw = _pick_col(row, ("scope", "plan", "适用范围"))
        notes_raw = _pick_col(row, ("notes", "description", "说明", "备注"))

        if not metric or not val_raw or is_sensitive_key(metric):
            continue
        snake = _camel_to_snake(metric)
        if snake in NOISE_IDENTIFIERS:
            continue
        lit = _parse_literal(val_raw)
        if not isinstance(lit, (bool, float, int)):
            continue

        tokens = _tokenize_identifier(metric)
        p_tokens, zh_label = _tokenize_prose(f"{metric} {notes_raw}")
        combined = frozenset(tokens | p_tokens)
        if not combined:
            continue

        dim: Optional[str] = None
        u_low = unit_raw.strip().lower()
        if isinstance(lit, bool):
            dim = "boolean"
        elif u_low in {"%", "‰", "bps", "percent", "百分比"} or "%" in val_raw:
            dim = "rate"
        elif u_low in {"qps", "rps", "rpm", "rph", "rpd", "req/s", "req/min", "次/秒", "次/分钟", "mb/s", "kb/s"}:
            dim = "throughput"
        elif u_low in {"b", "byte", "bytes", "kb", "mb", "gb", "tb", "kib", "mib", "gib", "tib"}:
            dim = "data_size"
        elif unit_raw in {"元", "万元", "千元", "CNY", "RMB", "USD", "分"}:
            dim = "currency"
        elif unit_raw in {"天", "自然日", "工作日", "小时", "周", "月", "days", "business_day", "分钟", "minutes"}:
            dim = "duration"
        elif unit_raw in {"次", "位", "字符", "attempts", "count"}:
            dim = "count"
        else:
            dim, _ = _infer_dimension_and_quantity(metric, lit, notes_raw)

        if not dim:
            continue

        op = normalize_operator(op_raw, default=Operator.EQ) if op_raw else Operator.EQ
        if not op_raw:
            if snake.startswith("max_") or snake.endswith(("_limit", "_cap")):
                op = Operator.LTE
            elif snake.startswith("min_") or snake.endswith(("_min", "_threshold")):
                op = Operator.GTE

        if dim == "duration" and unit_raw in {"分钟", "minutes", "mins"}:
            qty: Optional[NormalizedQuantity] = NormalizedQuantity(
                raw_value=f"{val_raw} {unit_raw}".strip(),
                value=float(lit),
                canonical_unit="minute",
                dimension="duration",
                comparable_value=round(float(lit) / (24.0 * 60.0), 6),
                operator=op,
            )
        else:
            qty = build_table_quantity(dim, val_raw, unit_raw, basis_raw, op, f"{metric} {notes_raw}")
        if qty is None:
            continue

        _, conds = parse_scope_conditions(scope_raw) if scope_raw else ("global", [])
        out.append(
            OpenCandidate(
                rel_path=rel_path,
                medium=MediumType.TABLE,
                line_start=lno,
                symbol=f"row:{lno} ({metric})",
                excerpt=redact_secrets(excerpt)[:240],
                dimension=qty.dimension,
                quantity=qty,
                tokens=combined,
                raw_identifier=snake,
                label_hint=zh_label or metric,
                conditions=conds,
            )
        )
    return out


def _extract_yaml_json_open_candidates(
    path: Path,
    rel_path: str,
    text: str,
    covered_lines: set[tuple[str, int]],
) -> list[OpenCandidate]:
    raw_lines = text.splitlines()
    suffix = path.suffix.lower()
    is_json = suffix == ".json"

    if is_json:
        # C-speed parse first so huge JSON files (>256 KB) never pay Python-level span-tree overhead
        try:
            data = json.loads(text)
        except Exception:
            return []
        if not isinstance(data, dict):
            return []
        top_keys_low = {str(k).lower() for k in data.keys()}
        if top_keys_low & {"dependencies", "devdependencies", "samples", "frames", "measurements", "benchmarks", "timings"}:
            return []
        root_jnode = parse_json_with_spans(text) if len(text) <= 256_000 else None
    else:
        root_jnode = None
        try:
            data = yaml.safe_load(text)
        except Exception:
            return []
        if not isinstance(data, dict):
            return []

    is_openapi = "openapi" in data or "swagger" in data
    medium = MediumType.CODE if is_openapi else MediumType.PROMPT
    out: list[OpenCandidate] = []

    def _find_yaml_line(needle: str) -> int:
        for idx, line in enumerate(raw_lines, start=1):
            if needle in line:
                return idx
        return 1

    def _emit_kv_candidate(k_str: str, val: Any, lno: int, trail: str) -> None:
        if is_sensitive_key(k_str) or (rel_path, lno) in covered_lines:
            return
        snake = _camel_to_snake(k_str)
        if snake in NOISE_IDENTIFIERS or _TELEMETRY_KEY_RE.search(snake):
            return
        if not any(h in snake for h in _BUSINESS_SUFFIX_HINTS):
            return
        dim, qty = _infer_dimension_and_quantity(k_str, val, "")
        if not dim or qty is None:
            return
        tokens = _tokenize_identifier(k_str)
        if not tokens:
            return
        excerpt = raw_lines[lno - 1].strip() if 1 <= lno <= len(raw_lines) else f"{k_str}: {val}"
        out.append(
            OpenCandidate(
                rel_path=rel_path,
                medium=medium,
                line_start=lno,
                symbol=f"{trail}.{k_str}" if trail else k_str,
                excerpt=redact_secrets(excerpt)[:240],
                dimension=dim,
                quantity=qty,
                tokens=tokens,
                raw_identifier=snake,
                label_hint=snake,
            )
        )

    def _emit_prompt_text_candidates(v: str, k_str: str, lno_hint: int, trail: str) -> None:
        for sub_line in v.splitlines():
            cleaned = sub_line.strip().lstrip("-*• ").strip()
            if not cleaned:
                continue
            lno = lno_hint if is_json else _find_yaml_line(cleaned[:24])
            if (rel_path, lno) in covered_lines:
                continue
            tokens, zh_label = _tokenize_prose(cleaned, filter_doc_noise=True)
            if len(tokens) < 2:
                continue
            for dim in ("rate", "currency", "throughput", "duration", "count"):
                qty = extract_quantity_from_clause(cleaned, dim, Operator.LTE)
                if qty and not _is_doc_noise_candidate(cleaned, cleaned, dim, qty, zh_label):
                    out.append(
                        OpenCandidate(
                            rel_path=rel_path,
                            medium=medium,
                            line_start=lno,
                            symbol=f"{trail}.{k_str}" if trail else k_str,
                            excerpt=redact_secrets(cleaned)[:240],
                            dimension=qty.dimension,
                            quantity=qty,
                            tokens=tokens,
                            raw_identifier="",
                            label_hint=zh_label or " ".join(sorted(tokens)),
                            conditions=extract_text_conditions(cleaned),
                        )
                    )
                    break

    if is_json and root_jnode is not None:
        def _walk_json(jnode: JsonSpanNode, trail: str, in_large_array: bool = False) -> None:
            if isinstance(jnode.value, dict) and isinstance(jnode.items, list):
                if in_large_array:
                    return
                omap = {k: (kn, vn) for k, kn, vn in jnode.items}
                if "properties" in omap and isinstance(omap["properties"][1].value, dict) and isinstance(omap["properties"][1].items, list):
                    for pname, _pkn, pvn in omap["properties"][1].items:
                        if not isinstance(pvn.value, dict) or is_sensitive_key(pname):
                            continue
                        snake = _camel_to_snake(pname)
                        if snake in NOISE_IDENTIFIERS or _TELEMETRY_KEY_RE.search(snake):
                            continue
                        pmap = {k: vn for k, _, vn in (pvn.items or [])}
                        desc = str(pvn.value.get("description", ""))
                        for bk, op in (("maximum", Operator.LTE), ("minimum", Operator.GTE), ("default", Operator.EQ)):
                            if bk in pmap and isinstance(pmap[bk].value, (int, float, bool)):
                                val = pmap[bk].value
                                if isinstance(val, (int, float)) and not isinstance(val, bool) and val == 0 and bk == "minimum":
                                    continue
                                lno = pmap[bk].line_start
                                if (rel_path, lno) in covered_lines:
                                    continue
                                dim, qty = _infer_dimension_and_quantity(pname, val, desc)
                                if dim and qty:
                                    qty.operator = op
                                    tokens = frozenset(_tokenize_identifier(pname) | _tokenize_prose(desc, filter_doc_noise=True)[0])
                                    if tokens:
                                        out.append(
                                            OpenCandidate(
                                                rel_path=rel_path,
                                                medium=medium,
                                                line_start=lno,
                                                symbol=f"{trail}.{pname}.{bk}",
                                                excerpt=redact_secrets(raw_lines[lno - 1].strip())[:240],
                                                dimension=dim,
                                                quantity=qty,
                                                tokens=tokens,
                                                raw_identifier=snake,
                                                label_hint=_tokenize_prose(desc)[1] or snake,
                                            )
                                        )
                                    break
                for k, _kn, vn in jnode.items:
                    if is_sensitive_key(k):
                        continue
                    if isinstance(vn.value, str) and k.lower() in {"system_prompt", "prompt", "instructions", "rules", "guidelines"}:
                        _emit_prompt_text_candidates(vn.value, k, vn.line_start, trail)
                    elif isinstance(vn.value, (int, float, bool)):
                        _emit_kv_candidate(k, vn.value, vn.line_start, trail)
                    elif isinstance(vn.value, (dict, list)):
                        _walk_json(vn, f"{trail}.{k}" if trail else k, in_large_array=False)
            elif isinstance(jnode.value, list) and isinstance(jnode.items, list):
                # Lists of >5 dicts are telemetry/measurement series, not config policy rules
                is_series = len(jnode.items) > 5 and all(isinstance(it.value, dict) for it in jnode.items[:5])
                if is_series:
                    return
                for idx, item in enumerate(jnode.items):
                    _walk_json(item, f"{trail}[{idx}]", in_large_array=False)

        _walk_json(root_jnode, "")
        return out

    def _walk_yaml(obj: Any, trail: str) -> None:
        if isinstance(obj, dict):
            if isinstance(obj.get("properties"), dict):
                for pname, pschema in obj["properties"].items():
                    if not isinstance(pschema, dict) or is_sensitive_key(str(pname)):
                        continue
                    snake = _camel_to_snake(str(pname))
                    if snake in NOISE_IDENTIFIERS or _TELEMETRY_KEY_RE.search(snake):
                        continue
                    desc = str(pschema.get("description", ""))
                    for bk, op in (("maximum", Operator.LTE), ("minimum", Operator.GTE), ("default", Operator.EQ)):
                        if bk in pschema and isinstance(pschema[bk], (int, float, bool)):
                            val = pschema[bk]
                            if isinstance(val, (int, float)) and not isinstance(val, bool) and val == 0 and bk == "minimum":
                                continue
                            lno = _find_yaml_line(str(pname))
                            if (rel_path, lno) in covered_lines:
                                continue
                            dim, qty = _infer_dimension_and_quantity(str(pname), val, desc)
                            if dim and qty:
                                qty.operator = op
                                tokens = frozenset(_tokenize_identifier(str(pname)) | _tokenize_prose(desc, filter_doc_noise=True)[0])
                                if tokens:
                                    out.append(
                                        OpenCandidate(
                                            rel_path=rel_path,
                                            medium=medium,
                                            line_start=lno,
                                            symbol=f"{trail}.{pname}.{bk}",
                                            excerpt=redact_secrets(raw_lines[lno - 1].strip())[:240],
                                            dimension=dim,
                                            quantity=qty,
                                            tokens=tokens,
                                            raw_identifier=snake,
                                            label_hint=_tokenize_prose(desc)[1] or snake,
                                        )
                                    )
                                break
            for k, v in obj.items():
                k_str = str(k)
                if is_sensitive_key(k_str):
                    continue
                if isinstance(v, str) and k_str.lower() in {"system_prompt", "prompt", "instructions", "rules", "guidelines"}:
                    _emit_prompt_text_candidates(v, k_str, 1, trail)
                elif isinstance(v, (int, float, bool)):
                    _emit_kv_candidate(k_str, v, _find_yaml_line(k_str), trail)
                elif isinstance(v, (dict, list)):
                    _walk_yaml(v, f"{trail}.{k_str}" if trail else k_str)
        elif isinstance(obj, list):
            is_series = len(obj) > 5 and all(isinstance(it, dict) for it in obj[:5])
            if is_series:
                return
            for idx, item in enumerate(obj):
                _walk_yaml(item, f"{trail}[{idx}]")

    _walk_yaml(data, "")
    return out


def _extract_properties_open_candidates(
    rel_path: str,
    text: str,
    covered_lines: set[tuple[str, int]],
) -> list[OpenCandidate]:
    out: list[OpenCandidate] = []
    prop_re = re.compile(r"^\s*(?P<key>[A-Za-z0-9_.\-]+)\s*(?:=|:)\s*(?P<val>[^#!\n]*?)\s*(?:(?:#|!)(?P<comment>.*))?$")
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        if (rel_path, lineno) in covered_lines:
            continue
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "!")):
            continue
        m = prop_re.match(raw_line)
        if not m:
            continue
        key = m.group("key").strip()
        if is_sensitive_key(key):
            continue
        leaf = key.split(".")[-1].replace("-", "_")
        raw_v = m.group("val").strip()
        ph = parse_env_placeholder(raw_v)
        if ph is not None:
            raw_v = ph[1]
        lit = _parse_literal(raw_v)
        if not isinstance(lit, (bool, float, int)):
            continue
        comment = (m.group("comment") or "").strip()
        cand = _make_code_candidate(
            rel_path=rel_path,
            lineno=lineno,
            name=leaf,
            val=lit,
            excerpt=stripped,
            comment=comment,
            covered_lines=covered_lines,
            symbol=f"prop.{key}",
        )
        if cand is not None:
            out.append(cand)
    return out


_CODE_EXTS = {".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".go", ".java", ".toml", ".properties"}
_DOC_EXTS = {".md", ".markdown", ".txt", ".pdf", ".docx"}
_TABLE_EXTS = {".csv", ".tsv", ".xlsx", ".xlsm"}
_CFG_EXTS = {".yaml", ".yml", ".json"}
_BINARY_EXTS = {".pdf", ".docx", ".xlsx", ".xlsm"}


def extract_open_candidates_for_file(
    path: Path,
    text: Optional[str] = None,
    medium: Optional[MediumType] = None,
    *,
    root_dir: Optional[Path] = None,
    covered_lines: Optional[set[tuple[str, int]]] = None,
) -> list[OpenCandidate]:
    """Single-file open-discovery candidate extractor designed for `IncrementalIRCache` integration."""
    rel_path = rel_posix_path(path, root_dir) if root_dir is not None else path.name
    if is_excluded_open_discovery_path(rel_path):
        return []

    cov = covered_lines or set()
    suf = path.suffix.lower()
    fname = path.name.lower()

    if text is None and suf not in _BINARY_EXTS:
        try:
            text = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            return []

    if suf == ".properties":
        return _extract_properties_open_candidates(rel_path, text or "", cov)
    if suf in _CODE_EXTS or fname == ".env" or fname.startswith(".env.") or fname.endswith(".env"):
        return _extract_code_open_candidates(path, rel_path, text or "", cov)
    if suf in _DOC_EXTS or medium == MediumType.DOC:
        return _extract_doc_open_candidates(path, rel_path, text, cov)
    if suf in _TABLE_EXTS or medium == MediumType.TABLE:
        return _extract_table_open_candidates(path, rel_path, text, cov)
    if suf in _CFG_EXTS or medium == MediumType.PROMPT:
        return _extract_yaml_json_open_candidates(path, rel_path, text or "", cov)
    return []


def _tokens_similarity(a: frozenset[str], b: frozenset[str]) -> float:
    """Strict pairwise semantic token similarity (returns 0.0 when incompatible)."""
    if not a or not b:
        return 0.0
    inter = a & b
    if not inter:
        return 0.0
    # Shared intersection MUST contain at least one domain-specific (non-generic) token
    domain_inter = inter - _GENERIC_SOLO_CODE_TOKENS
    if not domain_inter:
        return 0.0
    if a == b:
        return 1.0
    # If both sides carry conflicting domain qualifiers while sharing only 1 domain token, do not merge
    diff_a = (a - b) - _GENERIC_SOLO_CODE_TOKENS
    diff_b = (b - a) - _GENERIC_SOLO_CODE_TOKENS
    if diff_a and diff_b and len(domain_inter) < 2:
        return 0.0
    union = a | b
    jaccard = len(inter) / len(union)
    overlap = len(inter) / min(len(a), len(b))
    if len(inter) >= 2 and jaccard >= 0.5:
        return jaccard
    if len(inter) >= 2 and overlap >= 0.66 and jaccard >= 0.4:
        return jaccard
    if len(a) == 1 and len(b) == 1 and inter:
        return 1.0
    return 0.0


def _tokens_match(a: frozenset[str], b: frozenset[str]) -> bool:
    return _tokens_similarity(a, b) > 0.0


def _is_paired_min_max_code_bounds(a: OpenCandidate, b: OpenCandidate) -> bool:
    """Two code identifiers explicitly named `min_*` and `max_*` define a valid range, not the same bound."""
    if a.medium != MediumType.CODE or b.medium != MediumType.CODE:
        return False
    na = a.raw_identifier.lstrip("_")
    nb = b.raw_identifier.lstrip("_")
    a_min, a_max = na.startswith("min_"), na.startswith("max_")
    b_min, b_max = nb.startswith("min_"), nb.startswith("max_")
    return (a_min and b_max) or (a_max and b_min)


def cluster_open_candidates(candidates: list[OpenCandidate]) -> list[AtomicInvariant]:
    """Complete-Linkage / Medoid clustering of dimension-consistent cross-file open-domain candidates.

    Unlike greedy union clustering (`c_toks | cand.tokens`), every new candidate MUST satisfy
    strict pairwise token similarity with EVERY existing member of a cluster AND keep a non-generic
    core token intersection, mathematically eliminating snowball cluster drift.
    """
    by_dim: dict[str, list[OpenCandidate]] = defaultdict(list)
    for cand in candidates:
        by_dim[cand.dimension].append(cand)

    discovered: list[AtomicInvariant] = []
    for dim, group in sorted(by_dim.items()):
        # Deterministic ordering
        group.sort(key=lambda c: (c.rel_path, c.line_start, c.symbol))
        clusters: list[list[OpenCandidate]] = []
        cluster_cores: list[frozenset[str]] = []

        for cand in group:
            best_idx: Optional[int] = None
            best_score = 0.0
            best_core: Optional[frozenset[str]] = None

            for idx, members in enumerate(clusters):
                # Core intersection must contain at least one non-generic domain token
                new_core = cluster_cores[idx] & cand.tokens
                if not new_core or not (new_core - _GENERIC_SOLO_CODE_TOKENS):
                    continue

                # Complete-linkage check: cand must match EVERY existing member and not be a min/max pair
                total_sim = 0.0
                compatible = True
                for existing in members:
                    if _is_paired_min_max_code_bounds(cand, existing):
                        compatible = False
                        break
                    sim = _tokens_similarity(cand.tokens, existing.tokens)
                    if sim <= 0.0:
                        compatible = False
                        break
                    total_sim += sim

                if not compatible:
                    continue
                avg_sim = total_sim / len(members)
                if avg_sim > best_score:
                    best_score = avg_sim
                    best_idx = idx
                    best_core = new_core

            if best_idx is not None and best_core is not None:
                clusters[best_idx].append(cand)
                cluster_cores[best_idx] = best_core
            else:
                clusters.append([cand])
                cluster_cores.append(cand.tokens)

        for idx, members in enumerate(clusters):
            distinct_files = {m.rel_path for m in members}
            # Require cross-file corroboration (>=2 distinct files) to suppress single-file noise
            if len(distinct_files) < 2:
                continue

            core = cluster_cores[idx]
            token_freq: dict[str, int] = defaultdict(int)
            for m in members:
                for t in m.tokens:
                    token_freq[t] += 1
            # Prefer core tokens first, then highest frequency, deterministic alpha tie-break
            ordered_tokens = sorted(
                token_freq.keys(),
                key=lambda t: (0 if t in core else 1, -token_freq[t], t),
            )
            top_tokens = ordered_tokens[:3]
            slug = "_".join(top_tokens)
            concept_key = f"open.{slug}"

            zh_labels = [m.label_hint for m in members if re.search(r"[\u4e00-\u9fff]", m.label_hint)]
            concept_label = zh_labels[0] if zh_labels else f"{slug.replace('_', ' ').title()} ({dim})"

            for m in members:
                discovered.append(
                    AtomicInvariant(
                        concept_key=concept_key,
                        concept_label=concept_label,
                        conditions=list(m.conditions),
                        condition_expr=predicates_to_expr(m.conditions),
                        quantity=m.quantity,
                        source=ArtifactSource(
                            path=m.rel_path,
                            medium=m.medium,
                            line_start=m.line_start,
                            line_end=m.line_start,
                            symbol=m.symbol,
                            excerpt=redact_secrets(m.excerpt)[:240],
                            doc_version=m.doc_version,
                            effective_date=m.effective_date,
                        ),
                        confidence=0.86,
                        extraction_method="open_discovery",
                        notes=f"离线开放域完全连接聚类 (core={','.join(sorted(core))})",
                    )
                )

    return discovered


def discover_open_domain_invariants(
    files: list[Path],
    root_dir: Path,
    existing_invariants: list[AtomicInvariant],
) -> list[AtomicInvariant]:
    """Discover and cluster unknown cross-file business invariants deterministically."""
    covered_lines: set[tuple[str, int]] = {
        (inv.source.path, inv.source.line_start) for inv in existing_invariants
    }

    candidates: list[OpenCandidate] = []
    for fp in files:
        candidates.extend(
            extract_open_candidates_for_file(
                fp,
                text=None,
                medium=None,
                root_dir=root_dir,
                covered_lines=covered_lines,
            )
        )

    return cluster_open_candidates(candidates)


def generate_driftradar_config(target_dir: Path) -> str:
    """Scan a repository with open discovery and synthesize a ready-to-commit `.driftradar.yaml`."""
    from drift_radar.engine import DriftCompiler

    compiler = DriftCompiler(open_discovery=True, attach_patches=False)
    report = compiler.scan(target_dir)

    by_key: dict[str, list[AtomicInvariant]] = defaultdict(list)
    for inv in report.invariants:
        if inv.concept_key == "policy.version":
            continue
        by_key[inv.concept_key].append(inv)

    concepts_out: list[dict[str, Any]] = []
    for key, invs in sorted(by_key.items()):
        sample = invs[0]
        code_aliases: set[str] = set()
        yaml_keys: set[str] = set()
        csv_keys: set[str] = set()
        text_keywords: set[str] = set()

        for inv in invs:
            sym = (inv.source.symbol or "").strip()
            if inv.source.medium == MediumType.CODE:
                clean_sym = sym.split("::")[-1].split(".")[-1].split("(")[0].strip()
                if clean_sym and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", clean_sym):
                    code_aliases.add(_camel_to_snake(clean_sym))
            elif inv.source.medium == MediumType.PROMPT:
                parts = [p for p in sym.split(".") if p and p not in {"maximum", "minimum", "default", "properties", "system_prompt"}]
                if parts:
                    yaml_keys.add(_camel_to_snake(parts[-1]))
            elif inv.source.medium == MediumType.TABLE:
                m = re.search(r"\(([^)]+)\)", sym)
                if m:
                    csv_keys.add(m.group(1).strip().lower())
            elif inv.source.medium == MediumType.DOC:
                for zh, _ in ZH_TO_EN_STEMS:
                    if zh in inv.source.excerpt:
                        text_keywords.add(zh)
                if inv.concept_label and re.search(r"[\u4e00-\u9fff]", inv.concept_label):
                    text_keywords.add(inv.concept_label)

        concepts_out.append(
            {
                "key": key,
                "label": sample.concept_label,
                "dimension": sample.quantity.dimension,
                "default_operator": sample.quantity.operator.value,
                "code_aliases": sorted(code_aliases),
                "yaml_keys": sorted(yaml_keys or code_aliases),
                "csv_keys": sorted(csv_keys or code_aliases),
                "text_keywords": sorted(text_keywords) or [sample.concept_label],
                "business_impact": f"跨介质「{sample.concept_label}」规则不一致，可能导致线上行为偏差。",
            }
        )

    payload = {
        "version": 2,
        "generated_by": "drift-radar init (zero-config open discovery)",
        "concepts": concepts_out,
    }
    header = (
        "# DriftRadar v3.0 project invariant registry\n"
        "# Auto-generated by `drift-radar init`. Edit aliases/keywords freely and commit to Git.\n\n"
    )
    return header + yaml.safe_dump(payload, allow_unicode=True, sort_keys=False)

"""Deterministic zero-config open-domain concept discovery & `.driftradar.yaml` generator.

Allows DriftRadar to scan unfamiliar enterprise repositories WITHOUT pre-written
`.driftradar.yaml` rules and WITHOUT paid LLM calls by:
  1) Extracting unknown numeric/boolean business thresholds across code, `.env`,
     OpenAPI schemas, CSV/Excel tables, YAML/JSON configs, and Markdown/Word docs;
  2) Normalizing Chinese/English business phrases and code identifiers into semantic
     token sets;
  3) Clustering dimension-compatible candidates that appear across >=2 distinct files
     into canonical `open.<slug>` invariants fed straight into the Z3 SMT compiler.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import yaml

from drift_radar.conditions import extract_text_conditions, parse_scope_conditions
from drift_radar.extractors.base import rel_posix_path
from drift_radar.extractors.doc_policy import _read_document_lines
from drift_radar.extractors.table_csv import _pick_col, build_table_quantity
from drift_radar.extractors.ts_js import _camel_to_snake, _parse_literal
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
    normalize_boolean,
    normalize_currency,
    normalize_duration,
    normalize_operator,
    normalize_rate,
)

# High-signal engineering noise identifiers that are never cross-medium business policies
NOISE_IDENTIFIERS = {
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
}

GENERIC_STOP_TOKENS = {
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
    "seconds",
    "cny",
    "rmb",
    "usd",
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
    "config",
    "setting",
    "policy",
    "rule",
}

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
    "ttl": "timeout",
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

_CODE_ASSIGN_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var|final\s+[A-Za-z0-9_<>\[\]]+|public\s+static\s+final\s+[A-Za-z0-9_<>\[\]]+|private\s+static\s+final\s+[A-Za-z0-9_<>\[\]]+)?\s*"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[A-Za-z0-9_<>\[\]| ]+)?\s*=\s*"
    r"(?P<val>true|false|True|False|-?\d+(?:[_\d]*)(?:\.\d+)?)[LlfFdD]?\s*[,;]?\s*(?:(?://|#)(?P<comment>.*))?$"
)

_BUSINESS_SUFFIX_HINTS = (
    "days",
    "day",
    "hours",
    "hour",
    "minutes",
    "mins",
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
    "price",
    "fee",
    "bonus",
    "cap",
    "limit",
    "rate",
    "ratio",
    "percent",
    "pct",
    "discount",
    "commission",
    "interest",
    "attempts",
    "retries",
    "rpm",
    "qps",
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
)


@dataclass
class OpenCandidate:
    """Raw extracted candidate invariant awaiting cross-file clustering."""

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


def _tokenize_identifier(ident: str) -> frozenset[str]:
    snake = _camel_to_snake(ident)
    raw_parts = [p for p in re.split(r"[^a-z0-9]+", snake.lower()) if len(p) >= 2]
    stems: set[str] = set()
    for p in raw_parts:
        mapped = EN_SYNONYM_MAP.get(p, p)
        if mapped not in GENERIC_STOP_TOKENS:
            stems.add(mapped)
    return frozenset(stems)


def _tokenize_prose(text: str) -> tuple[frozenset[str], str]:
    stems: set[str] = set()
    matched_zh: list[str] = []
    for zh, en_tuple in ZH_TO_EN_STEMS:
        if zh in text:
            stems.update(en_tuple)
            matched_zh.append(zh)
    for word in re.findall(r"[A-Za-z][A-Za-z0-9_]{2,}", text):
        stems.update(_tokenize_identifier(word))
    label = matched_zh[0] if matched_zh else ""
    return frozenset(stems), label


def _infer_dimension_and_quantity(
    ident: str,
    val: bool | float,
    comment: str,
) -> tuple[Optional[str], Optional[NormalizedQuantity]]:
    snake = _camel_to_snake(ident)
    ctx = f"{snake} {comment}".lower()

    if isinstance(val, bool):
        return "boolean", normalize_boolean(val, context_text=ctx)

    inferred_op = Operator.EQ
    if snake.startswith(("max_", "upper_")) or snake.endswith(("_limit", "_cap", "_max")):
        inferred_op = Operator.LTE
    elif snake.startswith(("min_", "lower_")) or snake.endswith(("_min", "_minimum", "_threshold")):
        inferred_op = Operator.GTE

    if any(k in snake for k in ("rate", "ratio", "percent", "pct", "commission", "discount", "interest", "tax", "deduction")):
        if 0.0 < abs(val) <= 100.0:
            qty = normalize_rate(
                val,
                "%" if ("pct" in snake or "percent" in snake or "%" in comment) else "",
                operator=inferred_op,
                context_text=f"{ident} {comment}",
                explicit_basis=detect_tax_basis(f"{ident} {comment}"),
                raw_value=f"{val:g}",
            )
            return "rate", qty

    if any(k in snake for k in ("days", "day", "business_day", "period", "retention", "warranty", "trial")):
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

    if any(k in snake for k in ("hours", "hour", "minutes", "minute", "mins", "timeout", "ttl", "reserve")):
        if "min" in snake or "分钟" in comment:
            # Normalize minutes into days for duration consistency, or preserve as count if unit-explicit
            qty = NormalizedQuantity(
                raw_value=f"{val:g} 分钟",
                value=float(val),
                canonical_unit="minute",
                dimension="duration",
                comparable_value=round(float(val) / (24.0 * 60.0), 6),
                operator=inferred_op,
            )
            return "duration", qty
        unit = "小时" if ("hour" in snake or "小时" in comment) else "天"
        qty = normalize_duration(
            val,
            unit,
            operator=inferred_op,
            context_text=f"{ident} {comment}",
            raw_value=f"{val:g}",
        )
        return "duration", qty

    if any(k in snake for k in ("cny", "rmb", "yuan", "amount", "threshold", "price", "shipping", "withdraw", "bonus", "credit", "loan")):
        unit = "万元" if ("wan" in snake or "万元" in comment) else "元"
        qty = normalize_currency(
            val,
            unit,
            operator=inferred_op,
            context_text=f"{ident} {comment}",
            raw_value=f"{val:g}",
        )
        return "currency", qty

    if any(k in snake for k in ("attempts", "retries", "retry", "rpm", "qps", "quota", "length", "chars", "count")):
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


def _extract_code_open_candidates(
    path: Path,
    root_dir: Path,
    covered_lines: set[tuple[str, int]],
) -> list[OpenCandidate]:
    rel_path = rel_posix_path(path, root_dir)
    lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    out: list[OpenCandidate] = []

    for lineno, raw_line in enumerate(lines, start=1):
        if (rel_path, lineno) in covered_lines:
            continue
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*", "--")):
            continue
        m = _CODE_ASSIGN_RE.match(raw_line)
        if not m:
            continue
        name = m.group("name")
        snake = _camel_to_snake(name)
        if snake in NOISE_IDENTIFIERS or len(snake) < 4:
            continue
        if not any(h in snake for h in _BUSINESS_SUFFIX_HINTS):
            continue
        lit = _parse_literal(m.group("val"))
        if not isinstance(lit, (bool, float, int)):
            continue
        comment = (m.group("comment") or "").strip()
        dim, qty = _infer_dimension_and_quantity(name, lit, comment)
        if not dim or qty is None:
            continue
        tokens = _tokenize_identifier(name)
        prose_tokens, zh_label = _tokenize_prose(comment)
        combined_tokens = frozenset(tokens | prose_tokens)
        if not combined_tokens:
            continue
        out.append(
            OpenCandidate(
                rel_path=rel_path,
                medium=MediumType.CODE,
                line_start=lineno,
                symbol=name,
                excerpt=stripped[:240],
                dimension=dim,
                quantity=qty,
                tokens=combined_tokens,
                raw_identifier=snake,
                label_hint=zh_label or snake.replace("_", " ").title(),
            )
        )
    return out


def _extract_doc_open_candidates(
    path: Path,
    root_dir: Path,
    covered_lines: set[tuple[str, int]],
) -> list[OpenCandidate]:
    rel_path = rel_posix_path(path, root_dir)
    lines, _ = _read_document_lines(path)
    out: list[OpenCandidate] = []
    in_fence = False

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence or not stripped or stripped.startswith("#") or (rel_path, lineno) in covered_lines:
            continue

        for clause in [c.strip() for c in re.split(r"[；;]", stripped) if c.strip()]:
            tokens, zh_label = _tokenize_prose(clause)
            if len(tokens) < 2:
                continue

            # Try dimensions in order of unit explicitness
            dim_candidates: list[tuple[str, Optional[NormalizedQuantity]]] = []
            if "%" in clause or "百分比" in clause or "比例" in clause or "费率" in clause or "利率" in clause:
                dim_candidates.append(("rate", extract_quantity_from_clause(clause, "rate", Operator.EQ)))
            if any(u in clause for u in ("万元", "千元", "元", "¥", "￥", "CNY", "RMB")):
                dim_candidates.append(("currency", extract_quantity_from_clause(clause, "currency", Operator.GTE)))
            if any(u in clause for u in ("分钟", "minutes", "mins")):
                mm = re.search(r"(\d+(?:\.\d+)?)\s*(分钟|minutes?|mins?)", clause, re.IGNORECASE)
                if mm:
                    val = float(mm.group(1))
                    op = normalize_operator(clause, default=Operator.LTE)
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
            if any(u in clause for u in ("工作日", "自然日", "天", "小时", "周", "个月", "days", "hours")):
                dim_candidates.append(("duration", extract_quantity_from_clause(clause, "duration", Operator.LTE)))
            if any(u in clause for u in ("次", "位", "字符", "笔", "条", "rpm", "qps", "attempts", "retries")):
                dim_candidates.append(("count", extract_quantity_from_clause(clause, "count", Operator.LTE)))

            for dim, qty in dim_candidates:
                if qty is not None:
                    out.append(
                        OpenCandidate(
                            rel_path=rel_path,
                            medium=MediumType.DOC,
                            line_start=lineno,
                            symbol=zh_label or "doc.clause",
                            excerpt=stripped[:240],
                            dimension=dim,
                            quantity=qty,
                            tokens=tokens,
                            raw_identifier="",
                            label_hint=zh_label or " ".join(sorted(tokens)),
                            conditions=extract_text_conditions(clause),
                        )
                    )
                    break
    return out


def _extract_table_open_candidates(
    path: Path,
    root_dir: Path,
    covered_lines: set[tuple[str, int]],
) -> list[OpenCandidate]:
    rel_path = rel_posix_path(path, root_dir)
    suffix = path.suffix.lower()
    rows_with_lno: list[tuple[int, str, dict[str, str]]] = []

    if suffix in {".csv", ".tsv"}:
        raw_text = path.read_text(encoding="utf-8-sig", errors="replace")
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

        if not metric or not val_raw:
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

        # Infer dimension from unit first, then identifier
        dim: Optional[str] = None
        if isinstance(lit, bool):
            dim = "boolean"
        elif unit_raw in {"%", "percent", "百分比"} or "%" in val_raw:
            dim = "rate"
        elif unit_raw in {"元", "万元", "千元", "CNY", "RMB", "分"}:
            dim = "currency"
        elif unit_raw in {"天", "自然日", "工作日", "小时", "周", "月", "days", "business_day", "分钟", "minutes"}:
            dim = "duration"
        elif unit_raw in {"次", "rpm", "qps", "位", "字符", "attempts", "count"}:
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
                excerpt=excerpt[:240],
                dimension=dim,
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
    root_dir: Path,
    covered_lines: set[tuple[str, int]],
) -> list[OpenCandidate]:
    rel_path = rel_posix_path(path, root_dir)
    raw_text = path.read_text(encoding="utf-8-sig", errors="replace")
    raw_lines = raw_text.splitlines()
    try:
        data = json.loads(raw_text) if path.suffix.lower() == ".json" else yaml.safe_load(raw_text)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []

    is_openapi = "openapi" in data or "swagger" in data
    medium = MediumType.CODE if is_openapi else MediumType.PROMPT
    out: list[OpenCandidate] = []

    def _find_line(needle: str) -> int:
        for idx, line in enumerate(raw_lines, start=1):
            if needle in line:
                return idx
        return 1

    def _walk(obj: Any, trail: str) -> None:
        if isinstance(obj, dict):
            # Schema properties (OpenAPI or Tool Schema)
            if isinstance(obj.get("properties"), dict):
                for pname, pschema in obj["properties"].items():
                    if not isinstance(pschema, dict):
                        continue
                    snake = _camel_to_snake(pname)
                    if snake in NOISE_IDENTIFIERS:
                        continue
                    desc = str(pschema.get("description", ""))
                    for bk, op in (("maximum", Operator.LTE), ("minimum", Operator.GTE), ("default", Operator.EQ)):
                        if bk in pschema and isinstance(pschema[bk], (int, float, bool)):
                            val = pschema[bk]
                            if isinstance(val, (int, float)) and not isinstance(val, bool) and val == 0 and bk == "minimum":
                                continue
                            lno = _find_line(pname)
                            if (rel_path, lno) in covered_lines:
                                continue
                            dim, qty = _infer_dimension_and_quantity(pname, val, desc)
                            if dim and qty:
                                qty.operator = op
                                tokens = frozenset(_tokenize_identifier(pname) | _tokenize_prose(desc)[0])
                                if tokens:
                                    out.append(
                                        OpenCandidate(
                                            rel_path=rel_path,
                                            medium=medium,
                                            line_start=lno,
                                            symbol=f"{trail}.{pname}.{bk}",
                                            excerpt=raw_lines[lno - 1].strip()[:240],
                                            dimension=dim,
                                            quantity=qty,
                                            tokens=tokens,
                                            raw_identifier=snake,
                                            label_hint=_tokenize_prose(desc)[1] or snake,
                                        )
                                    )
                                break
            for k, v in obj.items():
                if isinstance(v, str) and k.lower() in {"system_prompt", "prompt", "instructions", "rules", "guidelines"}:
                    for sub_line in v.splitlines():
                        cleaned = sub_line.strip().lstrip("-*• ").strip()
                        if not cleaned:
                            continue
                        lno = _find_line(cleaned[:24])
                        if (rel_path, lno) in covered_lines:
                            continue
                        tokens, zh_label = _tokenize_prose(cleaned)
                        if len(tokens) < 2:
                            continue
                        for dim in ("rate", "currency", "duration", "count"):
                            qty = extract_quantity_from_clause(cleaned, dim, Operator.LTE)
                            if qty:
                                out.append(
                                    OpenCandidate(
                                        rel_path=rel_path,
                                        medium=medium,
                                        line_start=lno,
                                        symbol=f"{trail}.{k}",
                                        excerpt=cleaned[:240],
                                        dimension=dim,
                                        quantity=qty,
                                        tokens=tokens,
                                        raw_identifier="",
                                        label_hint=zh_label or " ".join(sorted(tokens)),
                                        conditions=extract_text_conditions(cleaned),
                                    )
                                )
                                break
                elif isinstance(v, (int, float, bool)):
                    snake = _camel_to_snake(str(k))
                    if snake not in NOISE_IDENTIFIERS and any(h in snake for h in _BUSINESS_SUFFIX_HINTS):
                        lno = _find_line(f"{k}")
                        if (rel_path, lno) not in covered_lines:
                            dim, qty = _infer_dimension_and_quantity(str(k), v, "")
                            if dim and qty:
                                tokens = _tokenize_identifier(str(k))
                                if tokens:
                                    out.append(
                                        OpenCandidate(
                                            rel_path=rel_path,
                                            medium=medium,
                                            line_start=lno,
                                            symbol=f"{trail}.{k}" if trail else str(k),
                                            excerpt=raw_lines[lno - 1].strip()[:240],
                                            dimension=dim,
                                            quantity=qty,
                                            tokens=tokens,
                                            raw_identifier=snake,
                                            label_hint=snake,
                                        )
                                    )
                elif isinstance(v, (dict, list)):
                    _walk(v, f"{trail}.{k}" if trail else str(k))
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                _walk(item, f"{trail}[{idx}]")

    _walk(data, "")
    return out


def _tokens_match(a: frozenset[str], b: frozenset[str]) -> bool:
    if not a or not b:
        return False
    inter = a & b
    if not inter:
        return False
    union = a | b
    jaccard = len(inter) / len(union)
    if len(inter) >= 2:
        return True
    if jaccard >= 0.5:
        return True
    # Single distinctive stem match only when both sides are compact single-stem business keys
    if len(a) == 1 and len(b) == 1 and inter:
        return True
    return False


def _extract_properties_open_candidates(
    path: Path,
    root_dir: Path,
    covered_lines: set[tuple[str, int]],
) -> list[OpenCandidate]:
    rel_path = rel_posix_path(path, root_dir)
    lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    out: list[OpenCandidate] = []
    prop_re = re.compile(r"^\s*(?P<key>[A-Za-z0-9_.\-]+)\s*(?:=|:)\s*(?P<val>[^#!\n]*?)\s*(?:(?:#|!)(?P<comment>.*))?$")
    for lineno, raw_line in enumerate(lines, start=1):
        if (rel_path, lineno) in covered_lines:
            continue
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "!")):
            continue
        m = prop_re.match(raw_line)
        if not m:
            continue
        key = m.group("key").strip()
        leaf = key.split(".")[-1].replace("-", "_")
        snake = _camel_to_snake(leaf)
        if snake in NOISE_IDENTIFIERS or len(snake) < 4:
            continue
        if not any(h in snake for h in _BUSINESS_SUFFIX_HINTS):
            continue
        lit = _parse_literal(m.group("val").strip())
        if not isinstance(lit, (bool, float, int)):
            continue
        comment = (m.group("comment") or "").strip()
        dim, qty = _infer_dimension_and_quantity(snake, lit, comment)
        if not dim or qty is None:
            continue
        tokens = frozenset(_tokenize_identifier(snake) | _tokenize_prose(comment)[0])
        if not tokens:
            continue
        out.append(
            OpenCandidate(
                rel_path=rel_path,
                medium=MediumType.CODE,
                line_start=lineno,
                symbol=f"prop.{key}",
                excerpt=stripped[:240],
                dimension=dim,
                quantity=qty,
                tokens=tokens,
                raw_identifier=snake,
                label_hint=_tokenize_prose(comment)[1] or snake.replace("_", " ").title(),
            )
        )
    return out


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
    code_exts = {".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".go", ".java", ".toml", ".properties"}
    doc_exts = {".md", ".markdown", ".txt", ".pdf", ".docx"}
    table_exts = {".csv", ".tsv", ".xlsx", ".xlsm"}
    cfg_exts = {".yaml", ".yml", ".json"}

    for fp in files:
        suf = fp.suffix.lower()
        name = fp.name.lower()
        if suf == ".properties":
            candidates.extend(_extract_properties_open_candidates(fp, root_dir, covered_lines))
        elif suf in code_exts or name == ".env" or name.startswith(".env.") or name.endswith(".env"):
            candidates.extend(_extract_code_open_candidates(fp, root_dir, covered_lines))
        elif suf in doc_exts:
            candidates.extend(_extract_doc_open_candidates(fp, root_dir, covered_lines))
        elif suf in table_exts:
            candidates.extend(_extract_table_open_candidates(fp, root_dir, covered_lines))
        elif suf in cfg_exts:
            candidates.extend(_extract_yaml_json_open_candidates(fp, root_dir, covered_lines))

    # Cluster dimension-compatible candidates greedily by semantic token overlap
    by_dim: dict[str, list[OpenCandidate]] = defaultdict(list)
    for cand in candidates:
        by_dim[cand.dimension].append(cand)

    discovered: list[AtomicInvariant] = []
    for dim, group in sorted(by_dim.items()):
        clusters: list[list[OpenCandidate]] = []
        cluster_tokens: list[frozenset[str]] = []

        for cand in group:
            placed = False
            for idx, c_toks in enumerate(cluster_tokens):
                if _tokens_match(cand.tokens, c_toks):
                    clusters[idx].append(cand)
                    cluster_tokens[idx] = frozenset(c_toks | cand.tokens)
                    placed = True
                    break
            if not placed:
                clusters.append([cand])
                cluster_tokens.append(cand.tokens)

        for members in clusters:
            distinct_files = {m.rel_path for m in members}
            # Require cross-file corroboration (>=2 distinct files) to suppress single-file noise
            if len(distinct_files) < 2:
                continue

            # Pick deterministic canonical slug from most frequent tokens or identifiers
            token_freq: dict[str, int] = defaultdict(int)
            for m in members:
                for t in m.tokens:
                    token_freq[t] += 1
            top_tokens = sorted(token_freq.keys(), key=lambda t: (-token_freq[t], t))[:3]
            slug = "_".join(top_tokens)
            concept_key = f"open.{slug}"

            # Prefer Chinese prose label if present, else clean title
            zh_labels = [m.label_hint for m in members if re.search(r"[\u4e00-\u9fff]", m.label_hint)]
            concept_label = zh_labels[0] if zh_labels else f"{slug.replace('_', ' ').title()} ({dim})"

            for m in members:
                discovered.append(
                    AtomicInvariant(
                        concept_key=concept_key,
                        concept_label=concept_label,
                        conditions=list(m.conditions),
                        quantity=m.quantity,
                        source=ArtifactSource(
                            path=m.rel_path,
                            medium=m.medium,
                            line_start=m.line_start,
                            line_end=m.line_start,
                            symbol=m.symbol,
                            excerpt=m.excerpt,
                            doc_version=m.doc_version,
                            effective_date=m.effective_date,
                        ),
                        confidence=0.86,
                        extraction_method="open_discovery",
                        notes=f"离线开放域自动聚类 (tokens={','.join(top_tokens)})",
                    )
                )

    return discovered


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
        "# DriftRadar v2.0 project invariant registry\n"
        "# Auto-generated by `drift-radar init`. Edit aliases/keywords freely and commit to Git.\n\n"
    )
    return header + yaml.safe_dump(payload, allow_unicode=True, sort_keys=False)

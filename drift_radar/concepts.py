"""Extensible business concept registry mapping heterogeneous identifiers and clauses to canonical IR keys."""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
from functools import lru_cache
import logging
from pathlib import Path
import re
from typing import Optional

import yaml

from drift_radar.models import MediumType, Operator

_LOG = logging.getLogger(__name__)

CANONICAL_DIMENSIONS = frozenset({
    "duration",
    "currency",
    "rate",
    "boolean",
    "version",
    "count",
    "throughput",
    "data_size",
})
DIMENSION_ALIASES: dict[str, str] = {
    "storage": "data_size",
    "bytes": "data_size",
    "byte": "data_size",
    "size": "data_size",
    "file_size": "data_size",
    "memory": "data_size",
    "qps": "throughput",
    "rpm": "throughput",
    "bandwidth": "throughput",
    "rate_limit": "throughput",
    "time": "duration",
    "money": "currency",
    "amount": "currency",
    "price": "currency",
    "percentage": "rate",
    "percent": "rate",
    "ratio": "rate",
    "bool": "boolean",
    "flag": "boolean",
    "integer": "count",
    "number": "count",
}


def normalize_dimension_name(raw: str) -> str:
    """Normalize user-configured concept dimension names and map common aliases (e.g. `storage` -> `data_size`)."""
    dim = str(raw or "duration").strip().lower()
    if dim in CANONICAL_DIMENSIONS:
        return dim
    mapped = DIMENSION_ALIASES.get(dim)
    if mapped:
        _LOG.warning(
            "Concept dimension '%s' is an alias; normalized automatically to canonical dimension '%s'.",
            dim,
            mapped,
        )
        return mapped
    _LOG.warning(
        "Unknown concept dimension '%s'; supported dimensions are: %s.",
        dim,
        ", ".join(sorted(CANONICAL_DIMENSIONS)),
    )
    return dim

UNIT_SUFFIX_STRIP = (
    "_usd",
    "_eur",
    "_gbp",
    "_hkd",
    "_jpy",
    "_cny",
    "_rmb",
    "_mins",
    "_minutes",
    "_secs",
    "_seconds",
    "_ms",
    "_hours",
    "_qps",
    "_rps",
    "_rpm",
    "_rph",
    "_rpd",
    "_bps",
    "_bytes",
    "_kib",
    "_mib",
    "_gib",
    "_tib",
    "_kb",
    "_mb",
    "_gb",
    "_tb",
)


@lru_cache(maxsize=512)
def _compile_ascii_kw_re(kw_lower: str) -> re.Pattern[str]:
    prefix = r"(?<![a-z0-9])" if kw_lower[0].isascii() and kw_lower[0].isalnum() else ""
    suffix = r"(?![a-z0-9])" if kw_lower[-1].isascii() and kw_lower[-1].isalnum() else ""
    return re.compile(prefix + re.escape(kw_lower) + suffix)


def _keyword_matches(kw: str, lowered_text: str) -> bool:
    kw_low = kw.lower()
    if not kw_low:
        return False
    # Fast substring pre-check avoids regex overhead in the common negative case
    if kw_low not in lowered_text:
        return False
    # Enforce ASCII word boundaries when keyword starts or ends with an ASCII alphanumeric char
    # (prevents "sla" matching "slanting"/"translated", "cap" matching "capital", etc.,
    # while still matching mixed CJK+ASCII like "SLA目标" / "API限流").
    if (kw_low[0].isascii() and kw_low[0].isalnum()) or (kw_low[-1].isascii() and kw_low[-1].isalnum()):
        return bool(_compile_ascii_kw_re(kw_low).search(lowered_text))
    return True


@dataclass(frozen=True)
class AuthorityPolicy:
    """Declarative SSOT authority precedence loaded from `.driftradar.yaml`."""

    paths: tuple[str, ...] = field(default_factory=tuple)
    medium_order: tuple[str, ...] = ("doc", "table", "code", "prompt")

    def path_rank(self, rel_path: str) -> int:
        """Higher rank wins as canonical baseline; 0 if path matches no explicit rule."""
        norm = rel_path.lstrip("./").replace("\\", "/")
        total = len(self.paths)
        for idx, pattern in enumerate(self.paths):
            pat = pattern.strip().lstrip("./").replace("\\", "/")
            if not pat:
                continue
            if fnmatch.fnmatch(norm, pat) or norm == pat or (
                pat.endswith("/**") and norm.startswith(pat[:-3].rstrip("/") + "/")
            ):
                return total - idx
        return 0

    def medium_rank(self, medium: MediumType) -> int:
        order = [m.lower() for m in self.medium_order]
        val = medium.value.lower()
        if val in order:
            return len(order) - order.index(val)
        return 0


@dataclass(frozen=True)
class CrossConceptAssertion:
    """Declarative cross-concept relational invariant proved via Z3 SMT."""

    id: str
    expr: str
    severity: str = "high"
    message: str = ""


@dataclass(frozen=True)
class ProjectPolicyConfig:
    """Project-level `.driftradar.yaml` governance policy."""

    authority: AuthorityPolicy = field(default_factory=AuthorityPolicy)
    assertions: tuple[CrossConceptAssertion, ...] = field(default_factory=tuple)
    check_tier_monotonicity: bool = True
    exclude: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class ConceptSpec:
    """Definition of a canonical enterprise business invariant concept."""

    key: str
    label: str
    dimension: str  # duration | currency | rate | boolean | version | count
    default_operator: Operator = Operator.EQ
    code_aliases: tuple[str, ...] = field(default_factory=tuple)
    text_keywords: tuple[str, ...] = field(default_factory=tuple)
    yaml_keys: tuple[str, ...] = field(default_factory=tuple)
    csv_keys: tuple[str, ...] = field(default_factory=tuple)
    business_impact: str = "跨介质业务规则不一致，可能导致计费偏差、客诉或合规风险。"
    tier_monotonicity: Optional[str] = None  # "higher_is_better" | "lower_is_better" | None


DEFAULT_CONCEPTS: tuple[ConceptSpec, ...] = (
    ConceptSpec(
        key="refund.window_days",
        label="全额退款申请窗口期",
        dimension="duration",
        default_operator=Operator.LTE,
        code_aliases=(
            "max_refund_window_days",
            "refund_window_days",
            "refund_days",
            "days_since_purchase",
            "refund_period_days",
            "full_refund_days",
        ),
        text_keywords=(
            "退款窗口",
            "全额退款",
            "无理由退款",
            "申请退款",
            "退款期",
            "退费窗口",
            "refund window",
            "full refund",
        ),
        yaml_keys=(
            "refund_days",
            "refund_window_days",
            "max_refund_days",
            "days_since_purchase",
        ),
        csv_keys=(
            "refund_window",
            "refund_window_days",
            "full_refund_window",
            "退款窗口期",
        ),
        business_impact="客服/Agent 承诺的退款期限与代码拦截或财务制度不一致，极易引发超期客诉或误拒正常退款。",
        tier_monotonicity="higher_is_better",
    ),
    ConceptSpec(
        key="refund.auto_approve_limit",
        label="客服自动退款审批上限",
        dimension="currency",
        default_operator=Operator.LTE,
        code_aliases=(
            "auto_approve_refund_limit_cny",
            "auto_approve_refund_limit",
            "auto_refund_limit",
            "max_auto_refund_amount",
            "amount_cny",
            "refund_amount_cny",
        ),
        text_keywords=(
            "自动审批",
            "自主审批",
            "自动打款",
            "免审退款",
            "单笔退款金额",
            "自动退款",
            "auto approve",
            "auto-approve",
        ),
        yaml_keys=(
            "amount_cny",
            "auto_approve_limit",
            "max_auto_refund_cny",
            "refund_amount_cny",
        ),
        csv_keys=(
            "auto_approve_limit",
            "auto_refund_limit",
            "auto_approve_refund_limit",
            "自动审批上限",
        ),
        business_impact="高额退款绕过财务总监复核闸门直接自动出款，存在重大资金风控与内控审计缺陷。",
    ),
    ConceptSpec(
        key="refund.cancellation_fee_rate",
        label="提前解约违约金费率",
        dimension="rate",
        default_operator=Operator.EQ,
        code_aliases=(
            "cancellation_fee_rate",
            "early_termination_fee_rate",
            "cancel_fee_rate",
            "refund_fee_rate",
        ),
        text_keywords=(
            "违约金",
            "解约费",
            "提前解约",
            "退款手续费",
            "cancellation fee",
            "termination fee",
        ),
        yaml_keys=(
            "cancellation_fee_rate",
            "cancel_fee_rate",
            "termination_fee_rate",
        ),
        csv_keys=(
            "cancellation_fee_rate",
            "early_termination_fee",
            "违约金费率",
        ),
        business_impact="违约金比率或含税/不含税口径漂移会导致账单实收与合同约定出现系统性税差和金额纠纷。",
        tier_monotonicity="lower_is_better",
    ),
    ConceptSpec(
        key="refund.custom_deployment_eligible",
        label="私有化定制部署退款资格",
        dimension="boolean",
        default_operator=Operator.FORBID,
        code_aliases=(
            "allow_custom_deployment_refund",
            "custom_deployment_refundable",
            "enable_custom_refund",
        ),
        text_keywords=(
            "定制部署",
            "私有化定制",
            "私有化部署",
            "custom_deployment",
            "custom deployment",
        ),
        yaml_keys=(
            "allow_custom_deployment_refund",
            "custom_deployment_refundable",
        ),
        csv_keys=(
            "custom_deployment_refundable",
            "custom_deployment_eligible",
            "定制部署退款",
        ),
        business_impact="代码或 Agent 允许不可退的定制交付订单走退款流程，造成直接交付沉没成本损失与合同违约。",
    ),
    ConceptSpec(
        key="subscription.renewal_notice_days",
        label="年度订阅取消续费通知期",
        dimension="duration",
        default_operator=Operator.GTE,
        code_aliases=(
            "renewal_cancel_notice_days",
            "renewal_notice_days",
            "cancel_notice_days",
            "notice_days",
        ),
        text_keywords=(
            "取消续费",
            "续费取消",
            "自动续费",
            "年度续费",
            "续费通知",
            "renewal notice",
            "cancel renewal",
        ),
        yaml_keys=(
            "renewal_notice_days",
            "renewal_cancel_notice_days",
            "notice_days",
        ),
        csv_keys=(
            "renewal_notice_days",
            "renewal_cancel_notice",
            "取消续费通知期",
        ),
        business_impact="提前通知期阈值或前后时间方向相反，导致续费扣款争议与自动扣费合规风险。",
    ),
    ConceptSpec(
        key="sla.uptime_target",
        label="服务可用性 SLA 目标",
        dimension="rate",
        default_operator=Operator.GTE,
        code_aliases=(
            "sla_uptime_target",
            "min_sla_uptime",
            "uptime_sla",
        ),
        text_keywords=(
            "可用性",
            "SLA",
            "uptime",
            "服务可用率",
        ),
        yaml_keys=("sla_uptime_target", "uptime_sla"),
        csv_keys=("sla_uptime_target", "sla_uptime", "可用性目标"),
        business_impact="SLA 承诺与监控赔付阈值不一致，将触发非预期服务费抵扣或违约索赔。",
        tier_monotonicity="higher_is_better",
    ),
    ConceptSpec(
        key="policy.version",
        label="业务策略基线版本",
        dimension="version",
        default_operator=Operator.EQ,
        code_aliases=(
            "policy_version",
            "rules_version",
            "billing_policy_version",
        ),
        text_keywords=(
            "策略版本",
            "制度版本",
            "版本",
            "policy_version",
            "policy version",
        ),
        yaml_keys=("policy_version", "rules_version"),
        csv_keys=("policy_version", "rules_version", "策略版本"),
        business_impact="下游代码或 Agent Prompt 仍绑定过期制度版本，表明存在未同步的规则漂移风险。",
    ),
)


class ConceptRegistry:
    """Registry supporting built-in concepts plus optional project `.driftradar.yaml` extensions."""

    def __init__(self, concepts: Optional[list[ConceptSpec]] = None) -> None:
        self._by_key: dict[str, ConceptSpec] = {}
        for spec in concepts or list(DEFAULT_CONCEPTS):
            self._by_key[spec.key] = spec

    @classmethod
    def _find_config_path(cls, project_root: Path) -> Optional[Path]:
        for name in (".driftradar.yaml", ".driftradar.yml"):
            p = project_root / name
            if p.is_file():
                return p
        return None

    @classmethod
    def load_project_policy(cls, project_root: Path) -> ProjectPolicyConfig:
        cfg_path = cls._find_config_path(project_root)
        if cfg_path is None:
            return ProjectPolicyConfig()
        try:
            data = yaml.safe_load(cfg_path.read_text(encoding="utf-8-sig")) or {}
        except Exception:
            return ProjectPolicyConfig()
        if not isinstance(data, dict):
            return ProjectPolicyConfig()

        raw_auth = data.get("authority") or {}
        paths: tuple[str, ...] = ()
        medium_order: tuple[str, ...] = ("doc", "table", "code", "prompt")
        if isinstance(raw_auth, dict):
            raw_paths = raw_auth.get("paths") or []
            if isinstance(raw_paths, list):
                paths = tuple(str(p).strip() for p in raw_paths if str(p).strip())
            raw_mo = raw_auth.get("medium_order")
            if isinstance(raw_mo, list) and raw_mo:
                medium_order = tuple(str(m).strip().lower() for m in raw_mo if str(m).strip())

        assertions: list[CrossConceptAssertion] = []
        raw_asserts = data.get("assertions") or []
        if isinstance(raw_asserts, list):
            for idx, item in enumerate(raw_asserts, start=1):
                if isinstance(item, str) and item.strip():
                    assertions.append(CrossConceptAssertion(id=f"ASSERT-{idx:02d}", expr=item.strip()))
                elif isinstance(item, dict) and item.get("expr"):
                    assertions.append(
                        CrossConceptAssertion(
                            id=str(item.get("id") or f"ASSERT-{idx:02d}"),
                            expr=str(item["expr"]).strip(),
                            severity=str(item.get("severity", "high")).strip().lower(),
                            message=str(item.get("message", "")).strip(),
                        )
                    )

        raw_ex = data.get("exclude") or []
        excludes = tuple(str(g).strip() for g in raw_ex if str(g).strip()) if isinstance(raw_ex, list) else ()
        check_mono = bool(data.get("check_tier_monotonicity", True))

        return ProjectPolicyConfig(
            authority=AuthorityPolicy(paths=paths, medium_order=medium_order),
            assertions=tuple(assertions),
            check_tier_monotonicity=check_mono,
            exclude=excludes,
        )

    @classmethod
    def for_project(cls, project_root: Path) -> "ConceptRegistry":
        registry = cls()
        config_path = cls._find_config_path(project_root)
        if config_path is not None:
            try:
                data = yaml.safe_load(config_path.read_text(encoding="utf-8-sig")) or {}
            except Exception:
                data = {}
            if not isinstance(data, dict):
                return registry
            for item in data.get("concepts", []):
                if not isinstance(item, dict) or "key" not in item:
                    continue
                op_raw = str(item.get("default_operator", "=="))
                op = Operator(op_raw) if op_raw in {o.value for o in Operator} else Operator.EQ
                mono_raw = item.get("tier_monotonicity")
                mono = str(mono_raw).strip().lower() if mono_raw not in (None, "", "none") else None
                spec = ConceptSpec(
                    key=str(item["key"]),
                    label=str(item.get("label", item["key"])),
                    dimension=normalize_dimension_name(str(item.get("dimension", "duration"))),
                    default_operator=op,
                    code_aliases=tuple(str(x).lower() for x in item.get("code_aliases", [])),
                    text_keywords=tuple(str(x) for x in item.get("text_keywords", [])),
                    yaml_keys=tuple(str(x).lower() for x in item.get("yaml_keys", [])),
                    csv_keys=tuple(str(x).lower() for x in item.get("csv_keys", [])),
                    business_impact=str(
                        item.get(
                            "business_impact",
                            "跨介质业务规则不一致，可能导致业务执行偏差。",
                        )
                    ),
                    tier_monotonicity=mono,
                )
                registry._by_key[spec.key] = spec
        return registry

    def get(self, key: str) -> Optional[ConceptSpec]:
        return self._by_key.get(key)

    def all_specs(self) -> list[ConceptSpec]:
        return list(self._by_key.values())

    def _candidate_identifier_forms(self, name: str) -> list[str]:
        norm = name.strip().lower().replace("-", "_")
        forms = [norm]
        for suf in UNIT_SUFFIX_STRIP:
            if norm.endswith(suf) and len(norm) > len(suf) + 2:
                stripped = norm[: -len(suf)]
                if stripped not in forms:
                    forms.append(stripped)
        return forms

    def match_code_identifier(self, name: str) -> Optional[ConceptSpec]:
        for cand in self._candidate_identifier_forms(name):
            for spec in self._by_key.values():
                if cand in spec.code_aliases or cand == spec.key.replace(".", "_"):
                    return spec
        return None

    def match_yaml_key(self, key: str) -> Optional[ConceptSpec]:
        for cand in self._candidate_identifier_forms(key):
            for spec in self._by_key.values():
                if cand in spec.yaml_keys or cand in spec.code_aliases:
                    return spec
        return None

    def match_csv_metric(self, metric: str) -> Optional[ConceptSpec]:
        normalized = metric.strip().lower()
        for spec in self._by_key.values():
            if (
                normalized == spec.key.lower()
                or normalized in spec.csv_keys
                or normalized in spec.code_aliases
            ):
                return spec
        return None

    def rank_text_clauses(self, text: str, exclude_version: bool = True) -> list[ConceptSpec]:
        """Return all matching concept specs ranked by keyword specificity (plus unit-signal bonus)."""
        lowered = text.lower()
        scored: list[tuple[int, ConceptSpec]] = []

        has_pct = (
            "%" in text
            or "‰" in text
            or "百分比" in text
            or "基点" in text
            or "千分" in text
            or "percent" in lowered
            or bool(re.search(r"\bbps\b", lowered))
        )
        has_currency = any(u in text for u in ("万元", "千元", "元", "¥", "￥", "$", "€", "£")) or "cny" in lowered or "rmb" in lowered or "usd" in lowered
        has_duration = (
            any(u in text for u in ("工作日", "自然日", "天", "周", "个月", "小时", "分钟", "秒"))
            or "day" in lowered
            or bool(re.search(r"(?<![a-z0-9])\d+(?:\.\d+)?\s*(?:ms|secs?|seconds?|mins?|minutes?|hrs?|hours?|wks?|weeks?|[shdw])(?![a-z])", lowered))
        )
        has_throughput = (
            any(u in text for u in ("次/秒", "次/分钟", "次/小时", "次/天"))
            or bool(re.search(r"\b(?:qps|rps|rpm|rph|rpd|req/s|req/min|mb/s|kb/s|gb/s)\b", lowered))
        )
        has_data_size = bool(re.search(r"\b(?:kib|mib|gib|tib|kb|mb|gb|tb|bytes?)\b", lowered)) or "字节" in text

        for spec in self._by_key.values():
            if exclude_version and spec.key == "policy.version":
                continue
            score = 0
            for kw in spec.text_keywords:
                if _keyword_matches(kw, lowered):
                    score += max(len(kw), 2)
            if score <= 0:
                continue
            # Dimension-signal boost ensures e.g. "超过无理由退款期后提前解约，收取 5% 违约金" picks rate over duration
            if spec.dimension == "rate" and has_pct:
                score += 6
            elif spec.dimension == "currency" and has_currency:
                score += 6
            elif spec.dimension == "duration" and has_duration:
                score += 4
            elif spec.dimension == "throughput" and has_throughput:
                score += 6
            elif spec.dimension == "data_size" and has_data_size:
                score += 6
            scored.append((score, spec))

        scored.sort(key=lambda item: item[0], reverse=True)
        return [spec for _, spec in scored]

    def match_text_clause(self, text: str, exclude_version: bool = True) -> Optional[ConceptSpec]:
        """Match a natural-language clause to the highest-specificity business concept."""
        ranked = self.rank_text_clauses(text, exclude_version=exclude_version)
        return ranked[0] if ranked else None

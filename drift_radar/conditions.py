"""Deterministic multi-dimensional condition predicate extraction & normalization.

Extracts structured scoping conditions (customer tier, contract phase, order type,
region, order amount guards, etc.) from natural language, code `if` branches, SQL
CHECK predicates, and CSV/Excel scope columns so the Z3/SMT solver can:
  1) Eliminate false positives when two rules apply to disjoint cohorts;
  2) Synthesize multi-dimensional counterexample witnesses when scopes overlap.
"""

from __future__ import annotations

import re
from typing import Any, Optional

from drift_radar.models import ConditionPredicate

TIER_SYNONYMS: dict[str, str] = {
    "vip": "vip",
    "尊享": "vip",
    "尊享版": "vip",
    "大客户": "vip",
    "金卡": "vip",
    "铂金": "vip",
    "黑金": "vip",
    "private_enterprise": "private_enterprise",
    "私有化旗舰版": "private_enterprise",
    "私有化版": "private_enterprise",
    "enterprise": "enterprise",
    "企业专享版": "enterprise",
    "专享版": "enterprise",
    "企业版": "enterprise",
    "企业客户": "enterprise",
    "旗舰版": "enterprise",
    "pro": "pro",
    "professional": "pro",
    "专业版": "pro",
    "专业客户": "pro",
    "standard": "standard",
    "basic": "standard",
    "regular": "standard",
    "normal": "standard",
    "标准 saas 版": "standard",
    "标准saas版": "standard",
    "标准版": "standard",
    "普通": "standard",
    "普通用户": "standard",
    "普通客户": "standard",
    "个人版": "standard",
    "基础版": "standard",
    "free": "free",
    "starter": "free",
    "免费版": "free",
    "试用版": "free",
}

# Consume the longest alias at each position. A nested alias in 私有化旗舰版
# does not imply a second cohort, while a separate 旗舰版 still does.
_TIER_RE = re.compile(
    "|".join(
        rf"\b{re.escape(token)}\b" if token.isascii() else re.escape(token)
        for token in sorted(TIER_SYNONYMS, key=len, reverse=True)
    )
)

PHASE_SYNONYMS: dict[str, str] = {
    "first_year": "first_year",
    "first-year": "first_year",
    "initial": "first_year",
    "new": "first_year",
    "首年": "first_year",
    "第一年": "first_year",
    "新签": "first_year",
    "新客户": "first_year",
    "首次开通": "first_year",
    "renewal": "renewal",
    "renew": "renewal",
    "returning": "renewal",
    "续约": "renewal",
    "续费客户": "renewal",
    "老客户": "renewal",
    "次年起": "renewal",
}

ORDER_TYPE_SYNONYMS: dict[str, str] = {
    "custom": "custom",
    "private_deploy": "custom",
    "bespoke": "custom",
    "定制单": "custom",
    "定制订单": "custom",
    "私有化定制": "custom",
    "standard_order": "standard_order",
    "saas": "standard_order",
    "公有云": "standard_order",
    "标准订单": "standard_order",
}

REGION_SYNONYMS: dict[str, str] = {
    "cn": "cn",
    "china": "cn",
    "中国大陆": "cn",
    "国内": "cn",
    "eu": "eu",
    "europe": "eu",
    "欧盟": "eu",
    "us": "us",
    "usa": "us",
    "北美": "us",
    "美国": "us",
}

VAR_ALIASES: dict[str, str] = {
    "tier": "customer_tier",
    "plan": "customer_tier",
    "plan_type": "customer_tier",
    "customer_tier": "customer_tier",
    "user_tier": "customer_tier",
    "member_level": "customer_tier",
    "account_tier": "customer_tier",
    "subscription_tier": "customer_tier",
    "is_vip": "customer_tier",
    "isvip": "customer_tier",
    "contract_phase": "contract_phase",
    "contract_year": "contract_phase",
    "is_first_year": "contract_phase",
    "isfirstyear": "contract_phase",
    "is_renewal": "contract_phase",
    "isrenewal": "contract_phase",
    "order_type": "order_type",
    "deployment_type": "order_type",
    "is_custom": "order_type",
    "iscustom": "order_type",
    "region": "region",
    "country": "region",
    "market": "region",
    "order_amount": "order_amount",
    "order_amount_cny": "order_amount",
    "contract_amount": "order_amount",
    "loan_amount": "order_amount",
    "credit_score": "credit_score",
    "risk_score": "risk_score",
    "risk_level": "risk_level",
}

_AMOUNT_GUARD_RE = re.compile(
    r"(?:单笔|订单|合同|借款|授信)(?:金额|额度)?\s*"
    r"(?P<op>超过|大于|高于|满|不少于|大于等于|>=|>|不超过|小于等于|低于|小于|<=|<)\s*"
    r"(?P<num>\d+(?:,\d{3})*(?:\.\d+)?)\s*(?P<unit>万元|万|千元|元|CNY|RMB)?",
    re.IGNORECASE,
)

_SCORE_GUARD_RE = re.compile(
    r"(?:信用分|风控分|credit[_\s]?score|risk[_\s]?score)\s*"
    r"(?P<op>超过|大于|高于|不少于|大于等于|>=|>|不超过|小于等于|低于|小于|<=|<)\s*"
    r"(?P<num>\d+(?:\.\d+)?)",
    re.IGNORECASE,
)

_SCOPE_KV_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_]*)\s*(<=|>=|!=|==|=|<|>)\s*(['\"]?[^,;&\s]+['\"]?)"
)


def _normalize_var_name(raw: str) -> str:
    snake = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", raw.strip())
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", snake).lower()
    return VAR_ALIASES.get(snake, snake)


def _normalize_enum_value(var: str, raw_val: Any) -> Any:
    if isinstance(raw_val, (int, float)) and not isinstance(raw_val, bool):
        if var == "contract_phase":
            return "first_year" if int(raw_val) == 1 else "renewal"
        return float(raw_val)
    if isinstance(raw_val, bool):
        return raw_val
    text = str(raw_val).strip().strip("'\"").lower()
    if var == "customer_tier":
        return TIER_SYNONYMS.get(text, text)
    if var == "contract_phase":
        return PHASE_SYNONYMS.get(text, text)
    if var == "order_type":
        return ORDER_TYPE_SYNONYMS.get(text, text)
    if var == "region":
        return REGION_SYNONYMS.get(text, text)
    return text


def normalize_code_condition(
    var_name: str,
    op: str,
    raw_value: Any,
    *,
    negated: bool = False,
) -> Optional[ConditionPredicate]:
    """Normalize a code/SQL binary or boolean guard into a canonical ConditionPredicate."""
    raw_lower = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", var_name.strip())
    raw_lower = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw_lower).lower()
    canon_var = VAR_ALIASES.get(raw_lower, raw_lower)

    # Boolean convenience flags like `is_vip == True` or `if is_first_year:`
    if raw_lower in {"is_vip", "isvip"}:
        truth = bool(raw_value)
        if negated:
            truth = not truth
        return ConditionPredicate(var="customer_tier", op="==" if truth else "!=", value="vip")
    if raw_lower in {"is_first_year", "isfirstyear"}:
        truth = bool(raw_value)
        if negated:
            truth = not truth
        return ConditionPredicate(
            var="contract_phase",
            op="==" if truth else "!=",
            value="first_year",
        )
    if raw_lower in {"is_renewal", "isrenewal"}:
        truth = bool(raw_value)
        if negated:
            truth = not truth
        return ConditionPredicate(
            var="contract_phase",
            op="==" if truth else "!=",
            value="renewal",
        )
    if raw_lower in {"is_custom", "iscustom"}:
        truth = bool(raw_value)
        if negated:
            truth = not truth
        return ConditionPredicate(
            var="order_type",
            op="==" if truth else "!=",
            value="custom",
        )

    # Only keep recognized scoping/cohort variables so arbitrary business checks don't pollute conditions
    if canon_var not in {
        "customer_tier",
        "contract_phase",
        "order_type",
        "region",
        "order_amount",
        "credit_score",
        "risk_score",
        "risk_level",
        "channel",
    }:
        return None

    op_clean = op.strip()
    if op_clean in {"=", "==="}:
        op_clean = "=="
    elif op_clean in {"<>", "!=="}:
        op_clean = "!="

    if negated:
        flip = {
            "==": "!=",
            "!=": "==",
            "<=": ">",
            "<": ">=",
            ">=": "<",
            ">": "<=",
            "in": "not_in",
            "not_in": "in",
        }
        op_clean = flip.get(op_clean, op_clean)

    if isinstance(raw_value, (list, tuple, set)):
        norm_list = sorted({str(_normalize_enum_value(canon_var, v)) for v in raw_value})
        return ConditionPredicate(var=canon_var, op="not_in" if op_clean == "not_in" else "in", value=norm_list)

    norm_val = _normalize_enum_value(canon_var, raw_value)
    return ConditionPredicate(var=canon_var, op=op_clean, value=norm_val)


def _op_word_to_sym(word: str) -> str:
    w = word.strip()
    if w in {"超过", "大于", "高于", ">"}:
        return ">"
    if w in {"满", "不少于", "大于等于", ">="}:
        return ">="
    if w in {"不超过", "小于等于", "<="}:
        return "<="
    if w in {"低于", "小于", "<"}:
        return "<"
    return "=="


def without_amount_guard(text: str) -> str:
    """Skip a conditional order amount when looking for the rule's own monetary limit."""
    match = _AMOUNT_GUARD_RE.search(text)
    if match:
        rest = text[match.end():]
        if re.match(r"\s*(?:时|则)", rest) and re.search(r"\d", rest):
            return text[:match.start()] + rest
    return text


def extract_text_conditions(text: str, *, include_order_type: bool = False) -> list[ConditionPredicate]:
    """Extract structured multi-dimensional conditions from Chinese/English prose clauses."""
    lowered = text.lower()
    preds: list[ConditionPredicate] = []

    # 1. Customer tier cohort detection (supports multi-tier union like "企业版与专业版")
    matched_tiers = sorted({TIER_SYNONYMS[m.group()] for m in _TIER_RE.finditer(lowered)})
    if len(matched_tiers) == 1:
        preds.append(ConditionPredicate(var="customer_tier", op="==", value=matched_tiers[0]))
    elif len(matched_tiers) > 1:
        preds.append(ConditionPredicate(var="customer_tier", op="in", value=matched_tiers))

    # 2. Contract phase
    matched_phases: list[str] = []
    for token, canon in sorted(PHASE_SYNONYMS.items(), key=lambda kv: -len(kv[0])):
        if re.fullmatch(r"[a-z0-9_-]+", token):
            if re.search(rf"\b{re.escape(token)}\b", lowered):
                if canon not in matched_phases:
                    matched_phases.append(canon)
        else:
            if token in text:
                if canon not in matched_phases:
                    matched_phases.append(canon)
    if len(matched_phases) == 1:
        preds.append(ConditionPredicate(var="contract_phase", op="==", value=matched_phases[0]))
    elif len(matched_phases) > 1:
        preds.append(ConditionPredicate(var="contract_phase", op="in", value=sorted(matched_phases)))

    # 3. Region
    matched_regions: list[str] = []
    for token, canon in sorted(REGION_SYNONYMS.items(), key=lambda kv: -len(kv[0])):
        if re.fullmatch(r"[a-z0-9_-]+", token):
            if re.search(rf"\b{re.escape(token)}\b", lowered):
                if canon not in matched_regions:
                    matched_regions.append(canon)
        else:
            if token in text:
                if canon not in matched_regions:
                    matched_regions.append(canon)
    if len(matched_regions) == 1:
        preds.append(ConditionPredicate(var="region", op="==", value=matched_regions[0]))
    elif len(matched_regions) > 1:
        preds.append(ConditionPredicate(var="region", op="in", value=sorted(matched_regions)))

    # 4. Order type (only when explicitly requested so custom_deployment concept itself isn't double-scoped)
    if include_order_type:
        matched_orders: list[str] = []
        for token, canon in sorted(ORDER_TYPE_SYNONYMS.items(), key=lambda kv: -len(kv[0])):
            if re.fullmatch(r"[a-z0-9_-]+", token):
                if re.search(rf"\b{re.escape(token)}\b", lowered):
                    if canon not in matched_orders:
                        matched_orders.append(canon)
            else:
                if token in text:
                    if canon not in matched_orders:
                        matched_orders.append(canon)
        if len(matched_orders) == 1:
            preds.append(ConditionPredicate(var="order_type", op="==", value=matched_orders[0]))

    # 5. Numeric precondition guards (e.g. "单笔超过 5000 元时...", "信用分 >= 700")
    for m in _AMOUNT_GUARD_RE.finditer(text):
        # Avoid capturing the main threshold of an auto-approve-limit sentence as a precondition
        if "自动审批" in text or "免审" in text:
            continue
        num = float(m.group("num").replace(",", ""))
        unit = (m.group("unit") or "").strip()
        if unit in {"万元", "万"}:
            num *= 10_000.0
        elif unit == "千元":
            num *= 1_000.0
        preds.append(
            ConditionPredicate(
                var="order_amount",
                op=_op_word_to_sym(m.group("op")),
                value=num,
            )
        )

    for m in _SCORE_GUARD_RE.finditer(text):
        num = float(m.group("num"))
        preds.append(
            ConditionPredicate(
                var="credit_score",
                op=_op_word_to_sym(m.group("op")),
                value=num,
            )
        )

    return deduplicate_conditions(preds)


def parse_scope_conditions(scope_raw: str) -> tuple[str, list[ConditionPredicate]]:
    """Parse a CSV/Excel `scope` or `condition` cell into normalized scope string + predicates."""
    cleaned = scope_raw.strip()
    if not cleaned or cleaned.lower() in {"all", "default", "global", "全部", "*"}:
        return "global", []

    preds: list[ConditionPredicate] = []
    # Explicit key=val expressions like `tier=vip; contract_phase=first_year; credit_score>=700`
    for m in _SCOPE_KV_RE.finditer(cleaned):
        raw_v = m.group(3).strip().strip("'\"")
        val: Any = raw_v
        try:
            val = float(raw_v)
        except ValueError:
            if raw_v.lower() == "true":
                val = True
            elif raw_v.lower() == "false":
                val = False
        pred = normalize_code_condition(m.group(1), m.group(2), val)
        if pred is not None:
            preds.append(pred)

    # Also inspect natural-language tokens (e.g., "VIP/首年" or "enterprise")
    if not preds:
        preds.extend(extract_text_conditions(cleaned))

    # Keep `scope="global"` when conditions are structured so the compiler pairs them
    # through the Z3 SMT cohort-overlap solver instead of blind string-partitioning.
    if preds:
        return "global", deduplicate_conditions(preds)
    return cleaned, []


def deduplicate_conditions(preds: list[ConditionPredicate]) -> list[ConditionPredicate]:
    seen: set[tuple[str, str, str]] = set()
    out: list[ConditionPredicate] = []
    for p in preds:
        key = p.canonical_key()
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out

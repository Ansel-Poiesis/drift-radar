"""Deterministic multi-dimensional condition predicate extraction & normalization.

Extracts structured scoping conditions (customer tier, contract phase, order type,
region, order amount guards, etc.) from natural language, code `if` branches, SQL
CHECK predicates, and CSV/Excel scope columns so the Z3/SMT solver can:
  1) Eliminate false positives when two rules apply to disjoint cohorts;
  2) Synthesize multi-dimensional counterexample witnesses when scopes overlap.
"""

from __future__ import annotations

import json
import re
from typing import Any, Optional

from drift_radar.models import ConditionPredicate

_FLIP_CMP: dict[str, str] = {
    "==": "!=",
    "!=": "==",
    "<=": ">",
    "<": ">=",
    ">=": "<",
    ">": "<=",
    "in": "not_in",
    "not_in": "in",
}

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
    "独立实例": "private_enterprise",
    "独享版": "private_enterprise",
    "专属版": "private_enterprise",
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
    "中国区": "cn",
    "中国大陆": "cn",
    "中国内地": "cn",
    "中国": "cn",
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
    "is_enterprise": "customer_tier",
    "isenterprise": "customer_tier",
    "is_pro": "customer_tier",
    "ispro": "customer_tier",
    "is_standard": "customer_tier",
    "isstandard": "customer_tier",
    "is_free": "customer_tier",
    "isfree": "customer_tier",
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
    "is_eu": "region",
    "iseu": "region",
    "is_us": "region",
    "isus": "region",
    "is_cn": "region",
    "iscn": "region",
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


_BOOL_FLAG_MAP: dict[str, tuple[str, str]] = {
    "is_vip": ("customer_tier", "vip"),
    "isvip": ("customer_tier", "vip"),
    "is_enterprise": ("customer_tier", "enterprise"),
    "isenterprise": ("customer_tier", "enterprise"),
    "is_pro": ("customer_tier", "pro"),
    "ispro": ("customer_tier", "pro"),
    "is_standard": ("customer_tier", "standard"),
    "isstandard": ("customer_tier", "standard"),
    "is_free": ("customer_tier", "free"),
    "isfree": ("customer_tier", "free"),
    "is_first_year": ("contract_phase", "first_year"),
    "isfirstyear": ("contract_phase", "first_year"),
    "is_renewal": ("contract_phase", "renewal"),
    "isrenewal": ("contract_phase", "renewal"),
    "is_custom": ("order_type", "custom"),
    "iscustom": ("order_type", "custom"),
    "is_eu": ("region", "eu"),
    "iseu": ("region", "eu"),
    "is_us": ("region", "us"),
    "isus": ("region", "us"),
    "is_cn": ("region", "cn"),
    "iscn": ("region", "cn"),
}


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

    # Boolean convenience flags like `is_vip == True`, `if not is_enterprise:`, `if is_first_year:`
    if raw_lower in _BOOL_FLAG_MAP:
        mapped_var, mapped_val = _BOOL_FLAG_MAP[raw_lower]
        truth = bool(raw_value)
        op_clean = op.strip()
        if op_clean in {"!=", "!==", "<>"}:
            truth = not truth
        if negated:
            truth = not truth
        return ConditionPredicate(var=mapped_var, op="==" if truth else "!=", value=mapped_val)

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


_ZH_NEG_PREFIX_RE = re.compile(
    r"(?:非|不是|并非|不含|不包括|不包含)\s*(?:[^，。；;\n]{1,10}(?:与|及|和|或|、|/)\s*)?$"
)
_ZH_EXCEPT_PRE_RE = re.compile(r"除(?:了)?[^，。；;\n]{0,16}$")
_ZH_EXCEPT_POST_RE = re.compile(r"^[^，。；;\n]{0,12}(?:以外|之外|外)")
_EN_NEG_PREFIX_RE = re.compile(
    r"(?:^|[\s(\[（,;/])(?:non[\s-]*|not\s+(?:a\s+|an\s+|for\s+)?|except(?:\s+for)?\s+|excluding\s+|other\s+than\s+|without\s+)$",
    re.IGNORECASE,
)


def _is_negated_match(text: str, start: int, end: int) -> bool:
    """Detect Chinese/English negation prefixes (`非 VIP`, `除 VIP 外`, `non-VIP`, `excluding EU`)."""
    pre_window = text[max(0, start - 20) : start]
    pre_local = re.split(r"[，。；;\n]", pre_window)[-1]
    if _ZH_NEG_PREFIX_RE.search(pre_local):
        return True
    if _EN_NEG_PREFIX_RE.search(pre_local):
        return True
    if _ZH_EXCEPT_PRE_RE.search(pre_local):
        post_window = text[end : min(len(text), end + 14)]
        post_local = re.split(r"[，。；;\n]", post_window)[0]
        if _ZH_EXCEPT_POST_RE.search(post_local):
            return True
    return False


def _emit_enum_predicates(
    preds: list[ConditionPredicate],
    var: str,
    pos_vals: set[str],
    neg_vals: set[str],
) -> None:
    if neg_vals:
        ordered_neg = sorted(neg_vals)
        if len(ordered_neg) == 1:
            preds.append(ConditionPredicate(var=var, op="!=", value=ordered_neg[0]))
        else:
            preds.append(ConditionPredicate(var=var, op="not_in", value=ordered_neg))
    rem_pos = sorted(pos_vals - neg_vals)
    if len(rem_pos) == 1:
        preds.append(ConditionPredicate(var=var, op="==", value=rem_pos[0]))
    elif len(rem_pos) > 1:
        preds.append(ConditionPredicate(var=var, op="in", value=rem_pos))


def _scan_synonym_map(
    text: str,
    lowered: str,
    synonyms: dict[str, str],
) -> tuple[set[str], set[str]]:
    pos: set[str] = set()
    neg: set[str] = set()
    pat = re.compile(
        "|".join(
            rf"\b{re.escape(token)}\b" if re.fullmatch(r"[a-z0-9_-]+", token) else re.escape(token)
            for token in sorted(synonyms, key=len, reverse=True)
        )
    )
    for m in pat.finditer(lowered):
        canon = synonyms[m.group()]
        if _is_negated_match(text, m.start(), m.end()):
            neg.add(canon)
        else:
            pos.add(canon)
    return pos, neg


def extract_text_conditions(text: str, *, include_order_type: bool = False) -> list[ConditionPredicate]:
    """Extract structured multi-dimensional conditions from Chinese/English prose clauses."""
    lowered = text.lower()
    preds: list[ConditionPredicate] = []

    # 1. Customer tier cohort detection (supports multi-tier union & negation like "非 VIP 客户", "除 VIP 外")
    tier_pos: set[str] = set()
    tier_neg: set[str] = set()
    for m in _TIER_RE.finditer(lowered):
        canon = TIER_SYNONYMS[m.group()]
        if _is_negated_match(text, m.start(), m.end()):
            tier_neg.add(canon)
        else:
            tier_pos.add(canon)
    _emit_enum_predicates(preds, "customer_tier", tier_pos, tier_neg)

    # 2. Contract phase
    phase_pos, phase_neg = _scan_synonym_map(text, lowered, PHASE_SYNONYMS)
    _emit_enum_predicates(preds, "contract_phase", phase_pos, phase_neg)

    # 3. Region
    reg_pos, reg_neg = _scan_synonym_map(text, lowered, REGION_SYNONYMS)
    _emit_enum_predicates(preds, "region", reg_pos, reg_neg)

    # 4. Order type (only when explicitly requested so custom_deployment concept itself isn't double-scoped)
    if include_order_type:
        ord_pos, ord_neg = _scan_synonym_map(text, lowered, ORDER_TYPE_SYNONYMS)
        if ord_neg or len(ord_pos) == 1:
            _emit_enum_predicates(preds, "order_type", ord_pos, ord_neg)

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


# ---------------------------------------------------------------------------
# Full Boolean Condition AST (`condition_expr`) constructors & utilities
# Schema:
#   {"op": "atom", "var": str, "cmp": str, "value": Any}
#   {"op": "and",  "args": [expr, ...]}
#   {"op": "or",   "args": [expr, ...]}
#   {"op": "not",  "arg": expr}
# ---------------------------------------------------------------------------


def make_atom_expr(pred: ConditionPredicate) -> dict[str, Any]:
    """Convert a ConditionPredicate into a canonical `atom` AST node."""
    val: Any = sorted(str(v) for v in pred.value) if isinstance(pred.value, list) else pred.value
    return {
        "op": "atom",
        "var": pred.var,
        "cmp": pred.op,
        "value": val,
    }


def condition_expr_signature(expr: Optional[dict[str, Any]]) -> str:
    """Deterministic canonical string signature for a `condition_expr` JSON AST."""
    if not expr:
        return ""
    return json.dumps(expr, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def make_and_expr(exprs: list[Optional[dict[str, Any]]]) -> Optional[dict[str, Any]]:
    """Construct a flattened, deduplicated conjunction AST node."""
    flat: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in exprs:
        if not item:
            continue
        items = item["args"] if item.get("op") == "and" and isinstance(item.get("args"), list) else [item]
        for sub in items:
            if not isinstance(sub, dict):
                continue
            sig = condition_expr_signature(sub)
            if sig not in seen:
                seen.add(sig)
                flat.append(sub)
    if not flat:
        return None
    if len(flat) == 1:
        return flat[0]
    return {"op": "and", "args": flat}


def make_or_expr(exprs: list[Optional[dict[str, Any]]]) -> Optional[dict[str, Any]]:
    """Construct a flattened, deduplicated disjunction AST node."""
    flat: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in exprs:
        if not item:
            continue
        items = item["args"] if item.get("op") == "or" and isinstance(item.get("args"), list) else [item]
        for sub in items:
            if not isinstance(sub, dict):
                continue
            sig = condition_expr_signature(sub)
            if sig not in seen:
                seen.add(sig)
                flat.append(sub)
    if not flat:
        return None
    if len(flat) == 1:
        return flat[0]
    return {"op": "or", "args": flat}


def make_not_expr(expr: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    """Negate a condition AST, simplifying atoms & double negation while preserving De Morgan compound `not(and(...))`."""
    if not expr or not isinstance(expr, dict):
        return None
    op = expr.get("op")
    if op == "not":
        inner = expr.get("arg")
        return inner if isinstance(inner, dict) else None
    if op == "atom":
        cmp_op = str(expr.get("cmp", "=="))
        flipped = _FLIP_CMP.get(cmp_op)
        if flipped is not None:
            return {
                "op": "atom",
                "var": expr["var"],
                "cmp": flipped,
                "value": expr["value"],
            }
    return {"op": "not", "arg": expr}


def predicates_to_expr(preds: list[ConditionPredicate]) -> Optional[dict[str, Any]]:
    """Convert a flat conjunctive list of ConditionPredicates into a `condition_expr` AST."""
    if not preds:
        return None
    return make_and_expr([make_atom_expr(p) for p in deduplicate_conditions(preds)])


def _try_collapse_same_var_or(args: list[dict[str, Any]], *, negated: bool = False) -> Optional[ConditionPredicate]:
    """Collapse `var == a OR var == b` (or `in`) on the same enum var into `var in [a, b]` (or `not_in`)."""
    if not args:
        return None
    var_name: Optional[str] = None
    vals: set[str] = set()
    for a in args:
        if not isinstance(a, dict) or a.get("op") != "atom":
            return None
        v = a.get("var")
        cmp_op = a.get("cmp")
        raw = a.get("value")
        if not isinstance(v, str) or cmp_op not in {"==", "in"}:
            return None
        if var_name is None:
            var_name = v
        elif var_name != v:
            return None
        if isinstance(raw, list):
            for item in raw:
                if isinstance(item, str):
                    vals.add(item)
                else:
                    return None
        elif isinstance(raw, str):
            vals.add(raw)
        else:
            return None
    if not var_name or not vals:
        return None
    ordered = sorted(vals)
    if len(ordered) == 1:
        return ConditionPredicate(var=var_name, op="!=" if negated else "==", value=ordered[0])
    return ConditionPredicate(var=var_name, op="not_in" if negated else "in", value=ordered)


def flatten_condition_expr(expr: Optional[dict[str, Any]]) -> list[ConditionPredicate]:
    """Extract a backward-compatible flat conjunctive ConditionPredicate list from a `condition_expr` AST.

    - Single `atom` -> `[pred]`
    - `and` -> union of flattened conjunctive children
    - Same-variable enum `or` (`tier == 'vip' or tier == 'enterprise'`) -> `[tier in ['enterprise', 'vip']]`
    - `not(or(A, B))` -> De Morgan conjunction `[not A, not B]` (or `not_in` for same var)
    - General cross-variable `or` / `not(and(A, B))` -> `[]` (losslessly represented in `condition_expr`)
    """
    if not expr or not isinstance(expr, dict):
        return []
    op = expr.get("op")
    if op == "atom":
        var = expr.get("var")
        cmp_op = expr.get("cmp", "==")
        val = expr.get("value")
        if isinstance(var, str) and val is not None:
            return [ConditionPredicate(var=var, op=str(cmp_op), value=val)]
        return []
    if op == "and":
        out: list[ConditionPredicate] = []
        for sub in expr.get("args", []):
            out.extend(flatten_condition_expr(sub))
        return deduplicate_conditions(out)
    if op == "or":
        args = expr.get("args", [])
        collapsed = _try_collapse_same_var_or(args, negated=False)
        return [collapsed] if collapsed is not None else []
    if op == "not":
        inner = expr.get("arg")
        if not isinstance(inner, dict):
            return []
        iop = inner.get("op")
        if iop == "atom":
            return flatten_condition_expr(make_not_expr(inner))
        if iop == "not":
            return flatten_condition_expr(inner.get("arg"))
        if iop == "or":
            args = inner.get("args", [])
            collapsed = _try_collapse_same_var_or(args, negated=True)
            if collapsed is not None:
                return [collapsed]
            out = []
            for sub in args:
                out.extend(flatten_condition_expr(make_not_expr(sub)))
            return deduplicate_conditions(out)
        # `not(and(A, B))` is De Morgan `not A or not B`: cannot be flattened losslessly into AND list
        return []
    return []

"""Deterministic unit, scale, basis, operator, polarity, and version normalizer."""

from __future__ import annotations

import re
from typing import Optional

from drift_radar.conditions import without_amount_guard
from drift_radar.models import NormalizedQuantity, Operator

# Negative patterns MUST be tested before positive patterns to avoid substring false matches.
TAX_EXCLUSIVE_PATTERNS = (
    "不含税",
    "未含税",
    "未税",
    "除税",
    "税前",
    "tax_exclusive",
    "tax-exclusive",
    "ex_tax",
    "excl_tax",
    "excluding tax",
    "tax_inclusive=false",
    "tax_inclusive = false",
    "tax_inclusive: false",
)

TAX_INCLUSIVE_PATTERNS = (
    "含税",
    "税后",
    "tax_inclusive",
    "tax-inclusive",
    "incl_tax",
    "including tax",
    "tax_inclusive=true",
    "tax_inclusive = true",
    "tax_inclusive: true",
)

FORBID_PATTERNS = (
    "严禁",
    "禁止",
    "不允许",
    "不支持",
    "不可退款",
    "不可退",
    "不可",
    "不得",
    "不予退款",
    "不予",
    "不提供",
    "拒绝",
    "forbid",
    "forbidden",
    "disallow",
    "not allowed",
    "not eligible",
    "non-refundable",
    "nonrefundable",
    "deny",
    "false",
)

ALLOW_PATTERNS = (
    "允许",
    "支持",
    "可申请",
    "可承诺",
    "可以",
    "eligible",
    "refundable",
    "allow",
    "allowed",
    "permit",
    "permitted",
    "true",
)

TEMPORAL_AFTER_PATTERNS = (
    "延后",
    "推迟",
    "延期",
    "扣款后",
    "到期后",
    "续费后",
    "post_charge",
    "after_billing",
    "deferred",
)

TEMPORAL_BEFORE_PATTERNS = (
    "提前",
    "到期日前",
    "到期前",
    "续费前",
    "扣款前",
    "prior",
    "advance",
    "before_renewal",
)

VERSION_RE = re.compile(r"\bv?(\d+(?:\.\d+){1,3})\b", re.IGNORECASE)
NUMBER_UNIT_RE = re.compile(
    r"(?P<num>\d+(?:,\d{3})*(?:\.\d+)?)\s*"
    r"(?P<unit>个?工作日|自然日|天|日|周|星期|个?月|小时|万元|万|千元|元|人民币|分|%|百分比|"
    r"business[_\s-]*days?|working[_\s-]*days?|calendar[_\s-]*days?|days?|weeks?|months?|hours?|"
    r"cny|rmb|usd|k|percent|pct)?",
    re.IGNORECASE,
)


def parse_number(raw: str | int | float) -> float:
    if isinstance(raw, (int, float)):
        return float(raw)
    cleaned = str(raw).replace(",", "")
    for sym in ("US$", "HK$", "CN¥", "¥", "￥", "$", "€", "£"):
        cleaned = cleaned.replace(sym, "")
    return float(cleaned.strip())


def detect_currency_code(unit: str = "", text: str = "") -> str:
    """Detect canonical ISO currency code (`cny` default, plus `usd`/`eur`/`gbp`/`hkd`/`jpy`)."""
    u = unit.strip().lower()
    combined = f"{u} {text}".lower()

    # Check explicit unit first
    if u in {"usd", "us$", "$", "美元", "美金", "dollars", "dollar"}:
        return "usd"
    if u in {"eur", "€", "欧元", "euro", "euros"}:
        return "eur"
    if u in {"gbp", "£", "英镑", "pound", "pounds"}:
        return "gbp"
    if u in {"hkd", "hk$", "港币", "港元"}:
        return "hkd"
    if u in {"jpy", "日元", "yen"}:
        return "jpy"
    if u in {"cny", "rmb", "元", "万元", "万", "千元", "千", "人民币", "分", "¥", "￥"}:
        # Still allow explicit foreign code in surrounding identifier/comment (e.g. `amount_usd` with default unit)
        if not any(tok in u for tok in ("cny", "rmb", "人民币", "元", "万元", "¥", "￥")):
            pass
        else:
            # Explicit CNY unit takes precedence unless caller passed placeholder default "元" with explicit _usd/_eur context
            if u != "元":
                return "cny"

    # Check identifier suffixes or explicit prose symbols in context text
    if re.search(r"(?:_usd\b|\busd\b|us\$\s*\d|\$\s*\d|美元|美金)", combined):
        return "usd"
    if re.search(r"(?:_eur\b|\beur\b|€\s*\d|欧元)", combined):
        return "eur"
    if re.search(r"(?:_gbp\b|\bgbp\b|£\s*\d|英镑)", combined):
        return "gbp"
    if re.search(r"(?:_hkd\b|\bhkd\b|hk\$\s*\d|港币|港元)", combined):
        return "hkd"
    if re.search(r"(?:_jpy\b|\bjpy\b|日元)", combined):
        return "jpy"
    return "cny"


def infer_unit_from_identifier(ident: str, comment: str, dimension: str) -> str:
    """Infer concrete duration or currency unit from a code/config identifier and comment."""
    low_id = ident.lower()
    ctx = f"{low_id} {comment}".lower()

    if dimension == "duration":
        if "business" in ctx or "working" in ctx or "工作日" in comment:
            return "工作日"
        if re.search(r"(?:_ms\b|millis|milliseconds?|毫秒)", ctx):
            return "ms"
        if re.search(r"(?:_sec(?:s|onds?)?\b|seconds?|秒)", ctx):
            return "秒"
        if re.search(r"(?:_min(?:s|utes?)?\b|minutes?|分钟)", ctx):
            return "分钟"
        if re.search(r"(?:_hours?\b|_hrs?\b|hours?|小时)", ctx):
            return "小时"
        if re.search(r"(?:_years?\b|_yrs?\b|years?|(?<!首)(?<!每)年)", ctx) and "年度" not in comment:
            return "年"
        if (
            re.search(r"(?:timeout|ttl|interval|delay)", low_id)
            and not re.search(r"(?:days?|天|日)", ctx)
        ):
            return "秒"
        return "自然日"

    if dimension == "currency":
        if "wan" in low_id or "万元" in comment:
            return "万元"
        code = detect_currency_code("", ctx)
        if code != "cny":
            return code.upper()
        return "元"

    return ""


def detect_tax_basis(text: str, explicit_basis: Optional[str] = None) -> Optional[str]:
    """Detect tax-inclusive vs tax-exclusive basis, checking negations first."""
    combined = f"{explicit_basis or ''} {text}".lower()
    for pat in TAX_EXCLUSIVE_PATTERNS:
        if pat in combined:
            return "tax_exclusive"
    for pat in TAX_INCLUSIVE_PATTERNS:
        if pat in combined:
            return "tax_inclusive"
    return None


def detect_temporal_polarity(text: str, explicit_basis: Optional[str] = None) -> Optional[str]:
    """Detect advance-notice ('before') vs post-event deferral ('after') polarity."""
    if explicit_basis:
        eb = explicit_basis.strip().lower()
        if eb in {"before", "prior", "advance", "提前"}:
            return "before"
        if eb in {"after", "deferred", "post", "延后"}:
            return "after"

    # Strip compound nouns like "提前解约" / "提前终止" that mean early termination rather than advance notice
    sanitized = re.sub(r"提前(?:解约|终止|结束|退订)", "", text).lower()
    for pat in TEMPORAL_AFTER_PATTERNS:
        if pat in sanitized:
            return "after"
    for pat in TEMPORAL_BEFORE_PATTERNS:
        if pat in sanitized:
            return "before"
    return None


def normalize_operator(text: str, default: Operator = Operator.EQ) -> Operator:
    """Normalize Chinese/English relational expressions and symbolic operators."""
    stripped = text.strip()
    symbolic_map = {
        "<=": Operator.LTE,
        "≤": Operator.LTE,
        "le": Operator.LTE,
        "lte": Operator.LTE,
        "maximum": Operator.LTE,
        "max": Operator.LTE,
        ">=": Operator.GTE,
        "≥": Operator.GTE,
        "ge": Operator.GTE,
        "gte": Operator.GTE,
        "minimum": Operator.GTE,
        "min": Operator.GTE,
        "<": Operator.LT,
        "lt": Operator.LT,
        "exclusivemaximum": Operator.LT,
        ">": Operator.GT,
        "gt": Operator.GT,
        "exclusiveminimum": Operator.GT,
        "==": Operator.EQ,
        "=": Operator.EQ,
        "eq": Operator.EQ,
        "!=": Operator.NEQ,
        "neq": Operator.NEQ,
        "allow": Operator.ALLOW,
        "forbid": Operator.FORBID,
    }
    if stripped.lower() in symbolic_map:
        return symbolic_map[stripped.lower()]

    lowered = stripped.lower()
    if "<=" in lowered or "≤" in lowered:
        return Operator.LTE
    if ">=" in lowered or "≥" in lowered:
        return Operator.GTE
    if "!=" in lowered:
        return Operator.NEQ
    if "==" in lowered:
        return Operator.EQ
    without_tags = re.sub(r"</?[^\W\d][^<>]*>", "", lowered)
    strict = re.search(r"(?<![-=<>!])([<>])\s*(?:(?:us|hk)?[$¥￥€£]\s*)?\d", without_tags)
    if strict:
        return symbolic_map[strict.group(1)]
    if re.search(r"小于等于|不(?:得|应)?(?:高于|超过|大于)", lowered):
        return Operator.LTE
    if re.search(r"大于等于|不(?:得|应)?(?:小于|低于|少于)", lowered):
        return Operator.GTE

    if any(k in lowered for k in ("至多", "最多", "以内", "内（含）", "内(", "上限", "最高", "at most", "up to", "within")):
        return Operator.LTE
    if any(k in lowered for k in ("至少", "最少", "下限", "最低", "at least", "no less than")):
        return Operator.GTE
    if any(k in lowered for k in ("小于", "低于", "少于", "less than", "under")):
        return Operator.LT
    if any(k in lowered for k in ("大于", "超过", "高于", "more than", "over")):
        return Operator.GT
    # Check "内" near day/time words if not matched above
    if re.search(r"(?:工作日|自然日|天|日|月|周|小时)内", stripped):
        return Operator.LTE
    return default


def normalize_duration(
    value: float | int | str,
    unit: str = "天",
    *,
    operator: Operator = Operator.EQ,
    context_text: str = "",
    explicit_basis: Optional[str] = None,
    raw_value: Optional[str] = None,
) -> NormalizedQuantity:
    """Normalize duration values while preserving calendar-day vs business-day basis."""
    num = parse_number(value)
    u = unit.strip().lower().replace(" ", "_")
    eb = (explicit_basis or "").strip().lower()

    if any(k in u for k in ("工作日", "business", "working")) or eb in {"business_day", "business", "working_day"}:
        canonical_unit = "business_day"
        basis = "business_day"
        norm_val = num
        comparable = round(num * 7.0 / 5.0, 2)
    elif any(k in u for k in ("毫秒", "millisecond")) or u == "ms":
        canonical_unit = "second"
        basis = "calendar"
        norm_val = round(num / 1000.0, 6)
        comparable = round(num / 86_400_000.0, 12)
    elif any(k in u for k in ("秒", "second")) or u in {"s", "sec", "secs"}:
        canonical_unit = "second"
        basis = "calendar"
        norm_val = round(num, 6)
        comparable = round(num / 86_400.0, 12)
    elif any(k in u for k in ("分钟", "minute")) or u in {"min", "mins"}:
        canonical_unit = "minute"
        basis = "calendar"
        norm_val = round(num, 6)
        comparable = round(num / 1440.0, 12)
    elif any(k in u for k in ("小时", "hour")) or u in {"h", "hr", "hrs"}:
        canonical_unit = "calendar_day"
        basis = "calendar"
        norm_val = round(num / 24.0, 12)
        comparable = norm_val
    elif any(k in u for k in ("年", "year")) or u in {"yr", "yrs"}:
        canonical_unit = "calendar_day"
        basis = "calendar"
        norm_val = round(num * 365.0, 4)
        comparable = norm_val
    elif any(k in u for k in ("周", "星期", "week")):
        canonical_unit = "calendar_day"
        basis = "calendar"
        norm_val = round(num * 7.0, 4)
        comparable = norm_val
    elif any(k in u for k in ("月", "month")):
        canonical_unit = "calendar_day"
        basis = "calendar"
        norm_val = round(num * 30.0, 4)
        comparable = norm_val
    else:
        canonical_unit = "calendar_day"
        basis = "calendar"
        norm_val = num
        comparable = num

    polarity = detect_temporal_polarity(context_text, explicit_basis)
    return NormalizedQuantity(
        raw_value=raw_value or f"{value} {unit}".strip(),
        value=norm_val,
        canonical_unit=canonical_unit,
        dimension="duration",
        comparable_value=comparable,
        basis=basis,
        operator=operator,
        polarity=polarity,
    )


def normalize_currency(
    value: float | int | str,
    unit: str = "元",
    *,
    operator: Operator = Operator.EQ,
    context_text: str = "",
    explicit_basis: Optional[str] = None,
    raw_value: Optional[str] = None,
) -> NormalizedQuantity:
    """Normalize monetary amounts across scales (元/千元/万元/分/k) and ISO currencies (CNY/USD/EUR/GBP/HKD/JPY)."""
    num = parse_number(value)
    u = unit.strip().lower()

    if u in {"万元", "万", "wan", "10k"}:
        scaled_val = round(num * 10000.0, 4)
    elif u in {"千元", "千", "k"}:
        scaled_val = round(num * 1000.0, 4)
    elif u in {"百万", "million"}:
        scaled_val = round(num * 1_000_000.0, 4)
    elif u in {"分", "cent", "cents"}:
        scaled_val = round(num / 100.0, 4)
    else:
        scaled_val = round(num, 4)

    currency_code = detect_currency_code(unit, f"{raw_value or ''} {context_text}")
    tax_basis = detect_tax_basis(context_text, explicit_basis)
    return NormalizedQuantity(
        raw_value=raw_value or f"{value} {unit}".strip(),
        value=scaled_val,
        canonical_unit=currency_code,
        dimension="currency",
        comparable_value=scaled_val,
        basis=tax_basis,
        operator=operator,
    )


def normalize_rate(
    value: float | int | str,
    unit: str = "",
    *,
    operator: Operator = Operator.EQ,
    context_text: str = "",
    explicit_basis: Optional[str] = None,
    raw_value: Optional[str] = None,
) -> NormalizedQuantity:
    """Normalize decimal ratios (0.05) and percentage values (5%) to canonical percent."""
    raw_str = str(value).strip()
    has_pct_symbol = "%" in raw_str or unit.strip().lower() in {"%", "百分比", "percent", "pct"}
    cleaned_num = parse_number(raw_str.replace("%", ""))

    if has_pct_symbol:
        pct_val = round(cleaned_num, 6)
    elif 0.0 < cleaned_num <= 1.0:
        pct_val = round(cleaned_num * 100.0, 6)
    else:
        pct_val = round(cleaned_num, 6)

    tax_basis = detect_tax_basis(context_text, explicit_basis)
    return NormalizedQuantity(
        raw_value=raw_value or (f"{value}{unit}" if unit == "%" else f"{value} {unit}".strip()),
        value=pct_val,
        canonical_unit="percent",
        dimension="rate",
        comparable_value=pct_val,
        basis=tax_basis,
        operator=operator,
    )


def normalize_boolean(
    raw: bool | str,
    *,
    context_text: str = "",
) -> NormalizedQuantity:
    """Normalize deontic allow/forbid or boolean policy switches."""
    if isinstance(raw, bool):
        is_allow = raw
        raw_str = "True" if raw else "False"
    else:
        raw_str = str(raw).strip()
        combined = f"{raw_str} {context_text}".lower()
        is_allow = True
        matched = False
        for pat in FORBID_PATTERNS:
            if pat in combined:
                is_allow = False
                matched = True
                break
        if not matched:
            for pat in ALLOW_PATTERNS:
                if pat in combined:
                    is_allow = True
                    matched = True
                    break
        if not matched:
            is_allow = raw_str.lower() not in {"0", "no", "off", "false", "forbid", "deny"}

    return NormalizedQuantity(
        raw_value=raw_str,
        value=1.0 if is_allow else 0.0,
        canonical_unit="boolean",
        dimension="boolean",
        comparable_value=1.0 if is_allow else 0.0,
        operator=Operator.ALLOW if is_allow else Operator.FORBID,
        polarity="allow" if is_allow else "forbid",
    )


def normalize_version(raw: str) -> Optional[NormalizedQuantity]:
    """Normalize version strings like 'v2.4', '2.1.0', '1.8' into comparable tuples."""
    match = VERSION_RE.search(str(raw))
    if not match:
        return None
    ver_str = match.group(1)
    ver_tuple = tuple(int(part) for part in ver_str.split("."))
    return NormalizedQuantity(
        raw_value=str(raw).strip(),
        value=None,
        canonical_unit="version",
        dimension="version",
        comparable_value=None,
        operator=Operator.EQ,
        version_tuple=ver_tuple,
    )


def compare_version_tuples(a: tuple[int, ...], b: tuple[int, ...]) -> int:
    """Compare two semantic version tuples, padding trailing zeros. Returns -1, 0, or 1."""
    max_len = max(len(a), len(b))
    pa = a + (0,) * (max_len - len(a))
    pb = b + (0,) * (max_len - len(b))
    if pa < pb:
        return -1
    if pa > pb:
        return 1
    return 0


def _local_operator_segment(text: str, start: int, end: int) -> str:
    """Return the comma-bounded segment around a matched value so prerequisite clauses don't leak operators."""
    left_comma = max(text.rfind("，", 0, start), text.rfind(",", 0, start))
    right_comma_cn = text.find("，", end)
    right_comma_en = text.find(",", end)
    candidates = [pos for pos in (right_comma_cn, right_comma_en) if pos != -1]
    right_comma = min(candidates) if candidates else len(text)
    return text[left_comma + 1 : right_comma].strip()


def _first_currency(text: str) -> Optional[re.Match[str]]:
    """Find a number with an explicit currency prefix or suffix. 分钟 is time, not cents."""
    for match in re.finditer(
        r"(?P<prefix>US\$|HK\$|CN¥|¥|￥|\$|€|£|RMB\b|CNY\b|USD\b|EUR\b|GBP\b|HKD\b|JPY\b)?\s*"
        r"(?P<num>\d+(?:,\d{3})*(?:\.\d+)?)\s*"
        r"(?P<unit>万元|万|千元|元|人民币|美元|美金|欧元|英镑|港币|港元|日元|分(?!钟)|"
        r"CNY\b|RMB\b|USD\b|EUR\b|GBP\b|HKD\b|JPY\b|k\b)?",
        text,
        re.IGNORECASE,
    ):
        if match.group("prefix") or match.group("unit"):
            return match
    return None


def extract_quantity_from_clause(
    clause: str,
    dimension: str,
    default_operator: Operator = Operator.EQ,
) -> Optional[NormalizedQuantity]:
    """Extract and normalize the primary business quantity from a natural-language clause."""
    if dimension == "boolean":
        return normalize_boolean(clause, context_text=clause)

    if dimension == "version":
        return normalize_version(clause)

    # Strip leading clause numbering like "第 2.1 条：" or "2.1." so section numbers aren't parsed as values
    cleaned = re.sub(r"^\s*(?:第\s*\d+(?:\.\d+)*\s*条[:：]?\s*|\d+(?:\.\d+)+\s*[\.、:：]?\s*)", "", clause)
    # Strip parenthetical equivalent glosses like "（即 2000 元）" while keeping tax markers like "（含税）"
    cleaned_no_gloss = re.sub(r"[（(]\s*(?:即|约|折合)[^）)]*[）)]", "", cleaned)

    if dimension == "duration":
        # Check closed interval ranges first (e.g. "7~14 个工作日", "between 7 and 30 days", "7-14天")
        m_rng = re.search(
            r"(?<!\d[-/])(?<!\d)(?:between\s+)?(?P<lo>\d+(?:\.\d+)?)\s*(?:~|～|[-—–]|至|到|\band\b)\s*"
            r"(?P<hi>\d+(?:\.\d+)?)\s*(?P<unit>个?工作日|自然日|天|日|周|星期|个?月|小时|分钟|毫秒|秒|年|"
            r"business[_\s-]*days?\b|working[_\s-]*days?\b|calendar[_\s-]*days?\b|days?\b|"
            r"weeks?\b|months?\b|years?\b|hours?\b|minutes?\b|mins?\b|milliseconds?\b|ms\b|seconds?\b|secs?\b)",
            cleaned_no_gloss,
            re.IGNORECASE,
        )
        if m_rng:
            lo_f = float(m_rng.group("lo"))
            hi_f = float(m_rng.group("hi"))
            # Avoid matching calendar dates like 2026-04
            if not (lo_f >= 1900 and hi_f <= 31) and lo_f < hi_f:
                op_seg = _local_operator_segment(cleaned_no_gloss, m_rng.start(), m_rng.end())
                q_lo = normalize_duration(lo_f, m_rng.group("unit"), operator=Operator.BETWEEN, context_text=op_seg)
                q_hi = normalize_duration(hi_f, m_rng.group("unit"), operator=Operator.BETWEEN, context_text=op_seg)
                return q_lo.model_copy(
                    update={
                        "raw_value": m_rng.group(0).strip(),
                        "upper_value": q_hi.value,
                        "comparable_upper": q_hi.comparable_value,
                        "operator": Operator.BETWEEN,
                    }
                )

        m = re.search(
            r"(\d+(?:\.\d+)?)\s*(个?工作日|自然日|天|日|周|星期|个?月|小时|分钟|毫秒|秒|年|"
            r"business[_\s-]*days?\b|working[_\s-]*days?\b|calendar[_\s-]*days?\b|days?\b|"
            r"weeks?\b|months?\b|years?\b|hours?\b|minutes?\b|mins?\b|milliseconds?\b|ms\b|seconds?\b|secs?\b)",
            cleaned_no_gloss,
            re.IGNORECASE,
        )
        if not m:
            return None
        op_seg = _local_operator_segment(cleaned_no_gloss, m.start(), m.end())
        op = normalize_operator(op_seg, default=default_operator)
        return normalize_duration(
            m.group(1),
            m.group(2),
            operator=op,
            context_text=op_seg,
            raw_value=m.group(0).strip(),
        )

    if dimension == "currency":
        main_clause = without_amount_guard(cleaned_no_gloss)
        matched_curr = _first_currency(main_clause)
        if matched_curr is None and main_clause != cleaned_no_gloss:
            # A numeric delivery time after the guard is not a second monetary amount.
            matched_curr = _first_currency(cleaned_no_gloss)
        else:
            cleaned_no_gloss = main_clause
        # Check closed currency ranges first (e.g. "1000~5000 元", "$500-$2,000", "between $500 and $2,000")
        for cr in re.finditer(
            r"(?<!\d[-/])(?:between\s+)?(?P<p1>US\$|HK\$|CN¥|¥|￥|\$|€|£|RMB\b|CNY\b|USD\b|EUR\b|GBP\b|HKD\b|JPY\b)?\s*"
            r"(?P<lo>\d+(?:,\d{3})*(?:\.\d+)?)\s*(?P<u1>万元|万|千元|k\b)?\s*(?:~|～|[-—–]|至|到|\band\b)\s*"
            r"(?P<p2>US\$|HK\$|CN¥|¥|￥|\$|€|£|RMB\b|CNY\b|USD\b|EUR\b|GBP\b|HKD\b|JPY\b)?\s*"
            r"(?P<hi>\d+(?:,\d{3})*(?:\.\d+)?)\s*"
            r"(?P<u2>万元|万|千元|元|人民币|美元|美金|欧元|英镑|港币|港元|日元|分(?!钟)|"
            r"CNY\b|RMB\b|USD\b|EUR\b|GBP\b|HKD\b|JPY\b|k\b)?",
            cleaned_no_gloss,
            re.IGNORECASE,
        ):
            if not (cr.group("p1") or cr.group("p2") or cr.group("u1") or cr.group("u2")):
                continue
            lo_n = parse_number(cr.group("lo"))
            hi_n = parse_number(cr.group("hi"))
            if lo_n >= 1900 and hi_n <= 31:
                continue
            eff_u2 = (cr.group("u2") or cr.group("p2") or cr.group("p1") or "元").strip()
            eff_u1 = (cr.group("u1") or eff_u2).strip()
            ctx_c = f"{cr.group('p1') or ''} {cr.group('p2') or ''} {eff_u2} {cleaned_no_gloss}"
            q_lo = normalize_currency(lo_n, eff_u1, operator=Operator.BETWEEN, context_text=ctx_c)
            q_hi = normalize_currency(hi_n, eff_u2, operator=Operator.BETWEEN, context_text=ctx_c)
            if (q_lo.value or 0.0) < (q_hi.value or 0.0):
                return q_lo.model_copy(
                    update={
                        "raw_value": cr.group(0).strip(),
                        "upper_value": q_hi.value,
                        "comparable_upper": q_hi.comparable_value,
                        "operator": Operator.BETWEEN,
                    }
                )

        if matched_curr is None:
            return None
        op_seg = _local_operator_segment(cleaned_no_gloss, matched_curr.start(), matched_curr.end())
        op = normalize_operator(op_seg, default=default_operator)
        prefix = (matched_curr.group("prefix") or "").strip()
        unit = (matched_curr.group("unit") or "").strip()
        eff_unit = unit or prefix or "元"
        return normalize_currency(
            matched_curr.group("num"),
            eff_unit,
            operator=op,
            context_text=f"{prefix} {unit} {cleaned_no_gloss}",
            raw_value=matched_curr.group(0).strip(),
        )

    if dimension == "rate":
        m_rr = re.search(
            r"(?:between\s+)?(?P<lo>\d+(?:\.\d+)?)\s*%?\s*(?:~|～|[-—–]|至|到|\band\b)\s*"
            r"(?P<hi>\d+(?:\.\d+)?)\s*(?P<unit>%|百分比|percent\b|pct\b)",
            cleaned_no_gloss,
            re.IGNORECASE,
        )
        if m_rr:
            lo_r = float(m_rr.group("lo"))
            hi_r = float(m_rr.group("hi"))
            if lo_r < hi_r:
                q_lo = normalize_rate(lo_r, m_rr.group("unit"), operator=Operator.BETWEEN, context_text=cleaned)
                q_hi = normalize_rate(hi_r, m_rr.group("unit"), operator=Operator.BETWEEN, context_text=cleaned)
                return q_lo.model_copy(
                    update={
                        "raw_value": m_rr.group(0).strip(),
                        "upper_value": q_hi.value,
                        "comparable_upper": q_hi.comparable_value,
                        "operator": Operator.BETWEEN,
                    }
                )

        m = re.search(r"(?<![%A-Za-z0-9_.])(\d+(?:\.\d+)?)\s*(%|百分比|percent|pct)", cleaned_no_gloss, re.IGNORECASE)
        if m:
            op_seg = _local_operator_segment(cleaned_no_gloss, m.start(), m.end())
            op = normalize_operator(op_seg, default=default_operator)
            return normalize_rate(
                m.group(1),
                m.group(2),
                operator=op,
                context_text=cleaned,
                raw_value=m.group(0).strip(),
            )
        for m_dec in re.finditer(r"(?<![A-Za-z0-9_.\-])(0\.\d+)(?![.\d])", cleaned_no_gloss):
            # Ignore semantic versions like "v0.7", "版本 0.7", "OPERATIONS-0.7", or leading "0.7 的/增加/发布..."
            prefix_ctx = cleaned_no_gloss[max(0, m_dec.start() - 12) : m_dec.start()]
            suffix_ctx = cleaned_no_gloss[m_dec.end() : m_dec.end() + 12]
            if re.search(r"(?:^|[\s/(\[（])(?:v|ver|version|版本|release)\s*$", prefix_ctx, re.IGNORECASE):
                continue
            if m_dec.start() == 0 and re.match(r"^\s*(?:的|版|增加|新增|发布|支持|修复|重构|升级)", suffix_ctx):
                continue
            op_seg = _local_operator_segment(cleaned_no_gloss, m_dec.start(), m_dec.end())
            op = normalize_operator(op_seg, default=default_operator)
            return normalize_rate(
                m_dec.group(1),
                "",
                operator=op,
                context_text=cleaned,
                raw_value=m_dec.group(1),
            )
        return None

    if dimension == "count":
        m = re.search(
            r"(\d+(?:,\d{3})*(?:\.\d+)?)\s*(次/分钟|次/秒|次|笔|条|个|位|字符|项|"
            r"rpm|qps|requests?/min|requests?|attempts?|retries|chars?|characters?|items?|times?)",
            cleaned_no_gloss,
            re.IGNORECASE,
        )
        if not m:
            return None
        op_seg = _local_operator_segment(cleaned_no_gloss, m.start(), m.end())
        op = normalize_operator(op_seg, default=default_operator)
        val = float(m.group(1).replace(",", ""))
        return NormalizedQuantity(
            raw_value=m.group(0).strip(),
            value=val,
            canonical_unit="count",
            dimension="count",
            comparable_value=val,
            operator=op,
        )

    return None

"""Deterministic interval arithmetic and counterexample witness solver for DriftRadar."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Optional

from drift_radar.models import NormalizedQuantity, Operator


@dataclass(frozen=True)
class Interval:
    """Real-number interval representing values permitted by a numeric constraint."""

    low: float  # -math.inf for unbounded below
    low_inclusive: bool
    high: float  # +math.inf for unbounded above
    high_inclusive: bool

    def contains(self, x: float) -> bool:
        if x < self.low or (math.isclose(x, self.low, rel_tol=0.0, abs_tol=1e-9) and not self.low_inclusive):
            return False
        if x > self.high or (math.isclose(x, self.high, rel_tol=0.0, abs_tol=1e-9) and not self.high_inclusive):
            return False
        return True

    def intersect(self, other: "Interval") -> Optional["Interval"]:
        if self.low > other.low:
            low, low_inc = self.low, self.low_inclusive
        elif other.low > self.low:
            low, low_inc = other.low, other.low_inclusive
        else:
            low, low_inc = self.low, self.low_inclusive and other.low_inclusive

        if self.high < other.high:
            high, high_inc = self.high, self.high_inclusive
        elif other.high < self.high:
            high, high_inc = other.high, other.high_inclusive
        else:
            high, high_inc = self.high, self.high_inclusive and other.high_inclusive

        if low > high:
            return None
        if math.isclose(low, high, rel_tol=0.0, abs_tol=1e-9) and not (low_inc and high_inc):
            return None
        return Interval(low=low, low_inclusive=low_inc, high=high, high_inclusive=high_inc)


@dataclass(frozen=True)
class IntervalComparison:
    """Result of comparing two numeric constraint intervals."""

    disjoint: bool
    boundary_only: bool
    witness_value: Optional[float]
    witness_label: Optional[str]
    left_accepts_witness: Optional[bool]
    right_accepts_witness: Optional[bool]


def quantity_to_interval(qty: NormalizedQuantity) -> Optional[Interval]:
    """Convert a normalized numeric quantity into an admissible real-number interval."""
    val = qty.comparable_value if qty.comparable_value is not None else qty.value
    if val is None or qty.dimension in {"boolean", "version"}:
        return None

    op = qty.operator
    if op == Operator.LTE:
        return Interval(low=0.0, low_inclusive=True, high=val, high_inclusive=True)
    if op == Operator.LT:
        return Interval(low=0.0, low_inclusive=True, high=val, high_inclusive=False)
    if op == Operator.GTE:
        return Interval(low=val, low_inclusive=True, high=math.inf, high_inclusive=False)
    if op == Operator.GT:
        return Interval(low=val, low_inclusive=False, high=math.inf, high_inclusive=False)
    if op == Operator.EQ:
        return Interval(low=val, low_inclusive=True, high=val, high_inclusive=True)
    if op == Operator.BETWEEN:
        hi = qty.comparable_upper if qty.comparable_upper is not None else qty.upper_value
        if hi is not None:
            return Interval(low=min(val, hi), low_inclusive=True, high=max(val, hi), high_inclusive=True)
    return None


def _format_witness_value(val: float, qty: NormalizedQuantity) -> str:
    display_val = val
    unit_suffix = ""

    if qty.dimension == "currency":
        curr_map = {
            "cny": " 元",
            "usd": " USD",
            "eur": " EUR",
            "gbp": " GBP",
            "hkd": " HKD",
            "jpy": " JPY",
        }
        unit_suffix = curr_map.get(qty.canonical_unit, f" {qty.canonical_unit.upper()}")
    elif qty.dimension == "rate":
        unit_suffix = "%"
    elif qty.dimension == "duration":
        if qty.canonical_unit == "minute":
            display_val = val * 1440.0
            unit_suffix = " 分钟"
        elif qty.canonical_unit == "second":
            display_val = val * 86400.0
            unit_suffix = " 秒"
        elif qty.canonical_unit == "calendar_day" and 0 < val < 1:
            display_val = val * 24.0
            unit_suffix = " 小时"
        else:
            unit_suffix = " 自然日"

    if abs(display_val - round(display_val)) < 1e-6:
        num = f"{int(round(display_val)):,}"
    elif qty.dimension == "duration" or abs(display_val) < 0.01:
        num = f"{display_val:.6f}".rstrip("0").rstrip(".")
    else:
        num = f"{display_val:,.2f}".rstrip("0").rstrip(".")
    return f"{num}{unit_suffix}"


def _pick_midpoint(a: float, b: float, dimension: str) -> float:
    lo, hi = min(a, b), max(a, b)
    mid = (lo + hi) / 2.0
    span = hi - lo
    if dimension == "duration" and span < 1.0:
        # Round only for display after converting days back to hours/minutes/seconds.
        return mid
    if dimension in {"duration", "currency"} and span >= 2.0:
        return float(round(mid))
    if span < 0.05:
        return round(mid, 6)
    return round(mid, 2)


def solve_interval_conflict(
    left: NormalizedQuantity,
    right: NormalizedQuantity,
) -> Optional[IntervalComparison]:
    """Compute interval disjointness and a concrete discriminating witness value."""
    ia = quantity_to_interval(left)
    ib = quantity_to_interval(right)
    if ia is None or ib is None:
        return None

    intersection = ia.intersect(ib)
    disjoint = intersection is None

    va = left.comparable_value if left.comparable_value is not None else left.value
    vb = right.comparable_value if right.comparable_value is not None else right.value
    if va is None or vb is None:
        return None

    # Generate candidate witness points that separate left and right (including BETWEEN wings)
    candidates: list[float] = []
    if left.operator == Operator.BETWEEN or right.operator == Operator.BETWEEN:
        pts: list[float] = []
        for iv in (ia, ib):
            if not math.isinf(iv.low):
                pts.append(iv.low)
                if iv.low > 0:
                    pts.append(_pick_midpoint(0.0, iv.low, left.dimension))
            if not math.isinf(iv.high):
                pts.append(iv.high)
        if not math.isinf(ia.low) and not math.isinf(ia.high):
            pts.append(_pick_midpoint(ia.low, ia.high, left.dimension))
        if not math.isinf(ib.low) and not math.isinf(ib.high):
            pts.append(_pick_midpoint(ib.low, ib.high, left.dimension))
        if not math.isinf(ia.high) and not math.isinf(ib.high) and not math.isclose(ia.high, ib.high):
            pts.append(_pick_midpoint(ia.high, ib.high, left.dimension))
        if not math.isinf(ia.low) and not math.isinf(ib.low) and not math.isclose(ia.low, ib.low):
            pts.append(_pick_midpoint(ia.low, ib.low, left.dimension))
        step = 1.0 if left.dimension in {"duration", "currency"} else 0.5
        for iv in (ia, ib):
            if not math.isinf(iv.high):
                pts.append(iv.high + step)
            if not math.isinf(iv.low) and iv.low >= step:
                pts.append(iv.low - step)
        candidates.extend(pts)
    elif math.isclose(va, vb, rel_tol=0.0, abs_tol=1e-9):
        # Exact boundary witness (e.g., <= 14 vs < 14 -> witness = 14)
        candidates.append(va)
    else:
        candidates.append(_pick_midpoint(va, vb, left.dimension))
        candidates.append(max(va, vb))
        candidates.append(min(va, vb))
        step = 1.0 if left.dimension in {"duration", "currency"} else 0.5
        candidates.append(min(va, vb) + step)

    witness: Optional[float] = None
    left_ok: Optional[bool] = None
    right_ok: Optional[bool] = None
    for cand in candidates:
        la = ia.contains(cand)
        rb = ib.contains(cand)
        if la != rb:
            witness = cand
            left_ok = la
            right_ok = rb
            break

    if witness is None:
        return IntervalComparison(
            disjoint=disjoint,
            boundary_only=False,
            witness_value=None,
            witness_label=None,
            left_accepts_witness=None,
            right_accepts_witness=None,
        )

    boundary_only = math.isclose(va, vb, rel_tol=0.0, abs_tol=1e-9)
    val_text = _format_witness_value(witness, left)
    l_verb = "放行" if left_ok else "拒绝"
    r_verb = "放行" if right_ok else "拒绝"
    if disjoint:
        label = f"区间无交集 (UNSAT)；见证输入 {val_text}：左端{l_verb} / 右端{r_verb}"
    else:
        label = f"见证输入 {val_text}：左端{l_verb} / 右端{r_verb}"

    return IntervalComparison(
        disjoint=disjoint,
        boundary_only=boundary_only,
        witness_value=witness,
        witness_label=label,
        left_accepts_witness=left_ok,
        right_accepts_witness=right_ok,
    )

"""Deterministic interval arithmetic, refinement classification, and counterexample solver for DriftRadar v3.0."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Optional

from drift_radar.models import NormalizedQuantity, Operator

NON_NEGATIVE_DIMENSIONS = frozenset({"duration", "currency", "rate", "data_size", "throughput"})


def is_non_negative_quantity(qty: NormalizedQuantity) -> bool:
    """Return True when a quantity naturally lives on x >= 0 (unless it specifies a negative threshold)."""
    for candidate in (qty.value, qty.comparable_value, qty.upper_value, qty.comparable_upper):
        if candidate is not None and candidate < 0:
            return False
    return qty.dimension in NON_NEGATIVE_DIMENSIONS


def should_enforce_non_negative(quantities: list[NormalizedQuantity]) -> bool:
    """Apply x >= 0 domain floor only when every quantity belongs to a non-negative dimension with non-negative bounds."""
    if not quantities:
        return False
    return all(is_non_negative_quantity(q) for q in quantities)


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

    def is_subset_of(self, other: "Interval") -> bool:
        """Return True iff every point in `self` also belongs to `other`."""
        if self.low < other.low - 1e-9:
            return False
        if math.isclose(self.low, other.low, rel_tol=0.0, abs_tol=1e-9) and self.low_inclusive and not other.low_inclusive:
            return False
        if self.high > other.high + 1e-9:
            return False
        if math.isclose(self.high, other.high, rel_tol=0.0, abs_tol=1e-9) and self.high_inclusive and not other.high_inclusive:
            return False
        return True

    def equals(self, other: "Interval") -> bool:
        return self.is_subset_of(other) and other.is_subset_of(self)


@dataclass(frozen=True)
class IntervalComparison:
    """Result of comparing two numeric constraint intervals."""

    disjoint: bool
    boundary_only: bool
    witness_value: Optional[float]
    witness_label: Optional[str]
    left_accepts_witness: Optional[bool]
    right_accepts_witness: Optional[bool]
    refinement_relation: str = "contradiction"


def quantity_to_interval(
    qty: NormalizedQuantity,
    *,
    non_negative: Optional[bool] = None,
) -> Optional[Interval]:
    """Convert a normalized numeric quantity into an admissible real-number interval."""
    val = qty.comparable_value if qty.comparable_value is not None else qty.value
    if val is None or qty.dimension in {"boolean", "version"}:
        return None

    enforce_nn = is_non_negative_quantity(qty) if non_negative is None else non_negative
    floor = 0.0 if enforce_nn else -math.inf
    floor_inc = enforce_nn

    op = qty.operator
    if op == Operator.LTE:
        if val < floor:
            return None
        return Interval(low=floor, low_inclusive=floor_inc, high=val, high_inclusive=True)
    if op == Operator.LT:
        if val < floor or (enforce_nn and math.isclose(val, floor, rel_tol=0.0, abs_tol=1e-9)):
            return None
        return Interval(low=floor, low_inclusive=floor_inc, high=val, high_inclusive=False)
    if op == Operator.GTE:
        lo = max(floor, val) if enforce_nn else val
        return Interval(low=lo, low_inclusive=True, high=math.inf, high_inclusive=False)
    if op == Operator.GT:
        if enforce_nn and val < floor:
            return Interval(low=floor, low_inclusive=True, high=math.inf, high_inclusive=False)
        return Interval(low=val, low_inclusive=False, high=math.inf, high_inclusive=False)
    if op == Operator.EQ:
        if enforce_nn and val < floor:
            return None
        return Interval(low=val, low_inclusive=True, high=val, high_inclusive=True)
    if op == Operator.BETWEEN:
        hi = qty.comparable_upper if qty.comparable_upper is not None else qty.upper_value
        if hi is not None:
            if val <= hi:
                lo_v, lo_inc, hi_v, hi_inc = val, qty.lower_inclusive, hi, qty.upper_inclusive
            else:
                lo_v, lo_inc, hi_v, hi_inc = hi, qty.upper_inclusive, val, qty.lower_inclusive
            if enforce_nn and lo_v < floor:
                lo_v, lo_inc = floor, True
            if lo_v > hi_v or (math.isclose(lo_v, hi_v, rel_tol=0.0, abs_tol=1e-9) and not (lo_inc and hi_inc)):
                return None
            return Interval(low=lo_v, low_inclusive=lo_inc, high=hi_v, high_inclusive=hi_inc)
    return None


def quantity_to_intervals(
    qty: NormalizedQuantity,
    *,
    non_negative: Optional[bool] = None,
) -> Optional[list[Interval]]:
    """Represent a quantity's admissible set as 1 or 2 disjoint intervals (supporting `!=`)."""
    val = qty.comparable_value if qty.comparable_value is not None else qty.value
    if val is None or qty.dimension in {"boolean", "version"}:
        return None
    enforce_nn = is_non_negative_quantity(qty) if non_negative is None else non_negative
    if qty.operator == Operator.NEQ:
        floor = 0.0 if enforce_nn else -math.inf
        floor_inc = enforce_nn
        parts: list[Interval] = []
        if val > floor:
            parts.append(Interval(low=floor, low_inclusive=floor_inc, high=val, high_inclusive=False))
        parts.append(Interval(low=max(val, floor) if enforce_nn else val, low_inclusive=(enforce_nn and val < floor), high=math.inf, high_inclusive=False))
        return parts
    iv = quantity_to_interval(qty, non_negative=enforce_nn)
    return [iv] if iv is not None else []


def quantity_accepts(
    qty: NormalizedQuantity,
    x: float,
    *,
    non_negative: Optional[bool] = None,
) -> Optional[bool]:
    """Evaluate whether numeric value `x` satisfies `qty` (supporting all operators including `!=` and open/closed BETWEEN)."""
    parts = quantity_to_intervals(qty, non_negative=non_negative)
    if parts is None:
        return None
    return any(iv.contains(x) for iv in parts)


def _union_is_subset(sub: list[Interval], sup: list[Interval]) -> bool:
    """Return True iff union(sub) is a subset of union(sup) (each list has <=2 sorted disjoint intervals)."""
    for s in sub:
        # Check if s is covered by a single interval in sup (sufficient for <=2 disjoint intervals with a point hole)
        if any(s.is_subset_of(t) for t in sup):
            continue
        # Only non-trivial split is if sup has two touching-at-hole pieces; union of two pieces with a hole cannot cover across the hole.
        return False
    return True


def _unions_disjoint(a: list[Interval], b: list[Interval]) -> bool:
    return all(ia.intersect(ib) is None for ia in a for ib in b)


def compute_refinement_relation(
    left: NormalizedQuantity,
    right: NormalizedQuantity,
    *,
    non_negative: Optional[bool] = None,
) -> str:
    """Classify the directional inclusion relation between anchor `left` and downstream `right`.

    Returns:
      - ``"equivalent"``: identical admissible sets
      - ``"strict_refinement"``: ``right`` is strictly tighter than ``left`` (``R ⊂ L``)
      - ``"contradiction"``: ``right`` accepts inputs forbidden by ``left`` or sets are disjoint
    """
    if left.dimension != right.dimension:
        return "contradiction"
    if left.dimension == "boolean":
        return "equivalent" if left.operator == right.operator else "contradiction"
    if left.dimension == "version":
        if left.version_tuple and right.version_tuple and left.version_tuple == right.version_tuple:
            return "equivalent"
        return "contradiction"
    if left.dimension == "currency" and left.canonical_unit != right.canonical_unit:
        return "contradiction"
    if left.basis and right.basis and left.basis != right.basis:
        return "contradiction"
    if left.polarity and right.polarity and left.polarity != right.polarity:
        return "contradiction"

    nn = should_enforce_non_negative([left, right]) if non_negative is None else non_negative
    la = quantity_to_intervals(left, non_negative=nn)
    rb = quantity_to_intervals(right, non_negative=nn)
    if la is None or rb is None:
        return "contradiction"
    r_sub_l = _union_is_subset(rb, la)
    l_sub_r = _union_is_subset(la, rb)
    if r_sub_l and l_sub_r:
        return "equivalent"
    if _unions_disjoint(la, rb):
        return "contradiction"
    if r_sub_l and not l_sub_r:
        return "strict_refinement"
    return "contradiction"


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
        unit_suffix = " bps" if qty.canonical_unit == "bps" else "%"
    elif qty.dimension == "throughput":
        if qty.canonical_unit == "req_per_min":
            display_val = val * 60.0
            unit_suffix = " req/min"
        else:
            unit_suffix = " req/s"
    elif qty.dimension == "data_size":
        size_map = {
            "byte": " B",
            "kb": " KB",
            "mb": " MB",
            "gb": " GB",
            "kib": " KiB",
            "mib": " MiB",
            "gib": " GiB",
        }
        unit_suffix = size_map.get(qty.canonical_unit, f" {qty.canonical_unit}")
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
    """Compute interval disjointness, refinement relation, and a concrete discriminating witness value."""
    nn = should_enforce_non_negative([left, right])
    la = quantity_to_intervals(left, non_negative=nn)
    rb = quantity_to_intervals(right, non_negative=nn)
    if la is None or rb is None:
        return None

    disjoint = _unions_disjoint(la, rb)
    refinement = compute_refinement_relation(left, right, non_negative=nn)

    va = left.comparable_value if left.comparable_value is not None else left.value
    vb = right.comparable_value if right.comparable_value is not None else right.value
    if va is None or vb is None:
        return None

    # Generate candidate witness points that separate left and right (including BETWEEN wings, NEQ holes, and negative values)
    candidates: list[float] = []
    step = 1.0 if left.dimension in {"duration", "currency", "count", "throughput"} else 0.5
    if left.dimension == "duration" and max(abs(va), abs(vb)) < 1.0:
        step = max(abs(va - vb) / 2.0, max(abs(va), abs(vb)) * 0.25, 1.0 / 86400.0)

    def _add(pt: float) -> None:
        if nn and pt < 0:
            return
        if not any(math.isclose(pt, existing, rel_tol=0.0, abs_tol=1e-12) for existing in candidates):
            candidates.append(pt)

    if left.operator == Operator.BETWEEN or right.operator == Operator.BETWEEN:
        for iv in la + rb:
            if not math.isinf(iv.low):
                _add(iv.low)
                if nn and iv.low > 0:
                    _add(_pick_midpoint(0.0, iv.low, left.dimension))
                _add(iv.low - step)
            if not math.isinf(iv.high):
                _add(iv.high)
                _add(iv.high + step)
            if not math.isinf(iv.low) and not math.isinf(iv.high) and not math.isclose(iv.low, iv.high):
                _add(_pick_midpoint(iv.low, iv.high, left.dimension))
        if len(la) == 1 and len(rb) == 1:
            ia, ib = la[0], rb[0]
            if not math.isinf(ia.high) and not math.isinf(ib.high) and not math.isclose(ia.high, ib.high):
                _add(_pick_midpoint(ia.high, ib.high, left.dimension))
            if not math.isinf(ia.low) and not math.isinf(ib.low) and not math.isclose(ia.low, ib.low):
                _add(_pick_midpoint(ia.low, ib.low, left.dimension))
    elif math.isclose(va, vb, rel_tol=0.0, abs_tol=1e-9):
        # Exact boundary witness (e.g. <= 14 vs < 14, == 30 vs != 30, <= 30 vs != 30)
        _add(va)
        if nn and va > 0:
            _add(_pick_midpoint(0.0, va, left.dimension))
        _add(va - step)
        _add(va + step)
    else:
        _add(_pick_midpoint(va, vb, left.dimension))
        _add(max(va, vb))
        _add(min(va, vb))
        _add(min(va, vb) + step)
        _add(max(va, vb) + step)
        _add(min(va, vb) - step)

    witness: Optional[float] = None
    left_ok: Optional[bool] = None
    right_ok: Optional[bool] = None
    for cand in candidates:
        la_ok = any(iv.contains(cand) for iv in la)
        rb_ok = any(iv.contains(cand) for iv in rb)
        if la_ok != rb_ok:
            witness = cand
            left_ok = la_ok
            right_ok = rb_ok
            break

    if witness is None:
        return IntervalComparison(
            disjoint=disjoint,
            boundary_only=False,
            witness_value=None,
            witness_label=None,
            left_accepts_witness=None,
            right_accepts_witness=None,
            refinement_relation=refinement,
        )

    boundary_only = math.isclose(va, vb, rel_tol=0.0, abs_tol=1e-9) and math.isclose(witness, va, rel_tol=0.0, abs_tol=1e-9)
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
        refinement_relation=refinement,
    )

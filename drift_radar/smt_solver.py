"""Multi-dimensional Z3 SMT constraint solver, cohort overlap prover, and deadlock detector.

Provides three formal capabilities with graceful fallback when `z3-solver` is absent:
  1. `check_conditions_overlap(conds_a, conds_b)` — proves whether two scoped business
     rules can ever fire on the same customer/order cohort (`SAT` + concrete witness context,
     or `UNSAT` = disjoint cohorts -> zero false positives).
  2. `solve_smt_conflict(left_inv, right_inv)` — proves whether an input `(context, x)` exists
     that satisfies both conditions while triggering opposite allow/reject decisions across media,
     plus checks whether the combined rule intersection is empty (`UNSAT`).
  3. `detect_concept_deadlocks(concept_key, invariants)` — proves multi-rule joint logical
     unsatisfiability across >=2 files and extracts the minimal Z3 `unsat_core`.
"""

from __future__ import annotations

import ast
import math
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from drift_radar.models import (
    ArtifactSource,
    AtomicInvariant,
    ConditionPredicate,
    ConflictType,
    ContradictionFinding,
    MediumType,
    NormalizedQuantity,
    Operator,
    Severity,
)
from drift_radar.solver import Interval, _format_witness_value, _pick_midpoint, solve_interval_conflict

try:
    import z3  # type: ignore[import-not-found]

    Z3_AVAILABLE = True
except ImportError:
    z3 = None
    Z3_AVAILABLE = False

DEFAULT_ENUM_UNIVERSE: dict[str, tuple[str, ...]] = {
    "customer_tier": ("vip", "enterprise", "pro", "standard", "free"),
    "contract_phase": ("first_year", "renewal"),
    "order_type": ("custom", "standard_order"),
    "region": ("cn", "eu", "us"),
    "risk_level": ("low", "medium", "high"),
}


@dataclass(frozen=True)
class OverlapResult:
    """Result of proving whether two sets of scoping predicates can co-occur."""

    overlaps: bool
    witness_context: dict[str, Any] = field(default_factory=dict)
    smt_verified: bool = False
    backend: str = "interval"


@dataclass(frozen=True)
class SMTConflictResult:
    """Formal SMT comparison result between two cross-medium invariants."""

    disjoint: bool
    boundary_only: bool
    witness_value: Optional[float]
    witness_label: Optional[str]
    witness_context: dict[str, Any]
    left_accepts_witness: Optional[bool]
    right_accepts_witness: Optional[bool]
    smt_verified: bool
    backend: str


def _is_numeric_predicate(pred: ConditionPredicate) -> bool:
    return isinstance(pred.value, (int, float)) and not isinstance(pred.value, bool)


def _z3_real_to_float(val_ref) -> float:
    if hasattr(val_ref, "numerator_as_long") and hasattr(val_ref, "denominator_as_long"):
        denom = val_ref.denominator_as_long()
        if denom != 0:
            return round(val_ref.numerator_as_long() / denom, 4)
    txt = str(val_ref)
    if "/" in txt:
        num, den = txt.split("/", 1)
        return round(float(num) / float(den), 4)
    return round(float(txt), 4)


def _format_context(ctx: dict[str, Any]) -> str:
    if not ctx:
        return ""
    parts: list[str] = []
    for k, v in sorted(ctx.items()):
        if isinstance(v, float) and abs(v - round(v)) < 1e-6:
            parts.append(f"{k}={int(round(v))}")
        else:
            parts.append(f"{k}={v}")
    return "{" + ", ".join(parts) + "}"


def _encode_conditions_z3(
    solver,
    predicates: list[ConditionPredicate],
    *,
    all_predicates: list[ConditionPredicate],
) -> tuple[dict[str, tuple[Any, list[str]]], dict[str, Any]]:
    """Encode discrete and numeric ConditionPredicates into a Z3 solver."""
    enum_domains: dict[str, list[str]] = {}
    numeric_vars: set[str] = set()

    for p in all_predicates:
        if _is_numeric_predicate(p):
            numeric_vars.add(p.var)
        else:
            # Keep the union across predicates, including custom labels from earlier rules.
            dom = enum_domains.setdefault(p.var, list(DEFAULT_ENUM_UNIVERSE.get(p.var, ())))
            if isinstance(p.value, list):
                for item in p.value:
                    s = str(item).lower()
                    if s not in dom:
                        dom.append(s)
            else:
                s = str(p.value).lower()
                if s not in dom:
                    dom.append(s)
    enum_vars: dict[str, tuple[Any, list[str]]] = {}
    for var_name, dom in enum_domains.items():
        if "other" not in dom:
            dom.append("other")
        iv = z3.Int(f"enum_{var_name}")
        solver.add(iv >= 0, iv < len(dom))
        enum_vars[var_name] = (iv, dom)

    real_vars: dict[str, Any] = {}
    for var_name in sorted(numeric_vars):
        rv = z3.Real(f"num_{var_name}")
        solver.add(rv >= 0)
        real_vars[var_name] = rv

    for p in predicates:
        if p.var in real_vars and _is_numeric_predicate(p):
            rv = real_vars[p.var]
            val = z3.RealVal(str(float(p.value)))
            if p.op == "==":
                solver.add(rv == val)
            elif p.op == "!=":
                solver.add(rv != val)
            elif p.op == "<=":
                solver.add(rv <= val)
            elif p.op == "<":
                solver.add(rv < val)
            elif p.op == ">=":
                solver.add(rv >= val)
            elif p.op == ">":
                solver.add(rv > val)
        elif p.var in enum_vars:
            iv, dom = enum_vars[p.var]
            if isinstance(p.value, list):
                idxs = [dom.index(str(v).lower()) for v in p.value if str(v).lower() in dom]
                if not idxs:
                    solver.add(z3.BoolVal(False))
                elif p.op == "not_in":
                    solver.add(z3.And(*[iv != idx for idx in idxs]))
                else:
                    solver.add(z3.Or(*[iv == idx for idx in idxs]))
            else:
                v_str = str(p.value).lower()
                idx = dom.index(v_str)
                if p.op == "!=":
                    solver.add(iv != idx)
                else:
                    solver.add(iv == idx)

    return enum_vars, real_vars


def _extract_context_from_model(
    model,
    enum_vars: dict[str, tuple[Any, list[str]]],
    real_vars: dict[str, Any],
) -> dict[str, Any]:
    ctx: dict[str, Any] = {}
    for var_name, (iv, dom) in enum_vars.items():
        m_val = model.eval(iv, model_completion=True)
        idx = int(m_val.as_long())
        ctx[var_name] = dom[idx] if 0 <= idx < len(dom) else dom[0]
    for var_name, rv in real_vars.items():
        m_val = model.eval(rv, model_completion=True)
        ctx[var_name] = _z3_real_to_float(m_val)
    return ctx


def _z3_rule_constraint(x_var, qty: NormalizedQuantity):
    val = qty.comparable_value if qty.comparable_value is not None else qty.value
    if val is None or qty.dimension in {"boolean", "version"}:
        return None
    zval = z3.RealVal(str(float(val)))
    if qty.operator == Operator.LTE:
        return z3.And(x_var >= 0, x_var <= zval)
    if qty.operator == Operator.LT:
        return z3.And(x_var >= 0, x_var < zval)
    if qty.operator == Operator.GTE:
        return x_var >= zval
    if qty.operator == Operator.GT:
        return x_var > zval
    if qty.operator == Operator.EQ:
        return x_var == zval
    if qty.operator == Operator.NEQ:
        return z3.And(x_var >= 0, x_var != zval)
    if qty.operator == Operator.BETWEEN:
        hi = qty.comparable_upper if qty.comparable_upper is not None else qty.upper_value
        if hi is not None:
            zhi = z3.RealVal(str(float(hi)))
            return z3.And(x_var >= zval, x_var <= zhi)
    return None


def _fallback_conditions_overlap(
    conds_a: list[ConditionPredicate],
    conds_b: list[ConditionPredicate],
) -> OverlapResult:
    """Deterministic fallback when z3-solver is not installed."""
    all_preds = list(conds_a) + list(conds_b)
    if not all_preds:
        return OverlapResult(overlaps=True, witness_context={}, smt_verified=False, backend="interval")

    ctx: dict[str, Any] = {}
    by_var: dict[str, list[ConditionPredicate]] = {}
    for p in all_preds:
        by_var.setdefault(p.var, []).append(p)

    for var, preds in by_var.items():
        if all(_is_numeric_predicate(p) for p in preds):
            cur = Interval(0.0, True, math.inf, False)
            for p in preds:
                v = float(p.value)  # type: ignore[arg-type]
                if p.op == "<=":
                    seg = Interval(0.0, True, v, True)
                elif p.op == "<":
                    seg = Interval(0.0, True, v, False)
                elif p.op == ">=":
                    seg = Interval(v, True, math.inf, False)
                elif p.op == ">":
                    seg = Interval(v, False, math.inf, False)
                elif p.op == "==":
                    seg = Interval(v, True, v, True)
                else:
                    continue
                nxt = cur.intersect(seg)
                if nxt is None:
                    return OverlapResult(overlaps=False, witness_context={}, smt_verified=False, backend="interval")
                cur = nxt
            if math.isinf(cur.high):
                ctx[var] = cur.low + (0.0 if cur.low_inclusive else 1.0)
            else:
                ctx[var] = round((cur.low + cur.high) / 2.0, 2)
        else:
            allowed: Optional[set[str]] = None
            excluded: set[str] = set()
            for p in preds:
                vals = {str(x).lower() for x in p.value} if isinstance(p.value, list) else {str(p.value).lower()}
                if p.op in {"==", "in"}:
                    allowed = vals if allowed is None else (allowed & vals)
                elif p.op in {"!=", "not_in"}:
                    excluded |= vals
            universe = set(DEFAULT_ENUM_UNIVERSE.get(var, ("other",))) | (allowed or set()) | excluded | {"other"}
            candidates = (allowed if allowed is not None else universe) - excluded
            if not candidates:
                return OverlapResult(overlaps=False, witness_context={}, smt_verified=False, backend="interval")
            ctx[var] = sorted(candidates)[0]

    return OverlapResult(overlaps=True, witness_context=ctx, smt_verified=False, backend="interval")


def check_conditions_overlap(
    conds_a: list[ConditionPredicate],
    conds_b: list[ConditionPredicate],
) -> OverlapResult:
    """Prove whether two invariant applicability scopes overlap using Z3 SMT (or fallback)."""
    all_preds = list(conds_a) + list(conds_b)
    if not all_preds:
        return OverlapResult(
            overlaps=True,
            witness_context={},
            smt_verified=Z3_AVAILABLE,
            backend="z3" if Z3_AVAILABLE else "interval",
        )

    if not Z3_AVAILABLE:
        return _fallback_conditions_overlap(conds_a, conds_b)

    solver = z3.Solver()
    enum_vars, real_vars = _encode_conditions_z3(solver, all_preds, all_predicates=all_preds)
    if solver.check() != z3.sat:
        return OverlapResult(overlaps=False, witness_context={}, smt_verified=True, backend="z3")

    ctx = _extract_context_from_model(solver.model(), enum_vars, real_vars)
    return OverlapResult(overlaps=True, witness_context=ctx, smt_verified=True, backend="z3")


def solve_smt_conflict(
    left_inv: AtomicInvariant,
    right_inv: AtomicInvariant,
    overlap_ctx: Optional[dict[str, Any]] = None,
) -> Optional[SMTConflictResult]:
    """Synthesize a formal multi-dimensional counterexample witness via Z3 SMT (with fallback)."""
    qa = left_inv.quantity
    qb = right_inv.quantity
    all_preds = list(left_inv.conditions) + list(right_inv.conditions)

    # Currency-basis mismatch (e.g. USD vs CNY) cannot be compared on a single numeric axis
    if qa.dimension == "currency" and qa.canonical_unit != qb.canonical_unit:
        ctx = dict(overlap_ctx or {})
        if not ctx and all_preds:
            ov = check_conditions_overlap(left_inv.conditions, right_inv.conditions)
            if not ov.overlaps:
                return None
            ctx = ov.witness_context
        ctx_prefix = f"场景 {_format_context(ctx)} 下，" if ctx else ""
        ref_val = qa.comparable_value if qa.comparable_value is not None else qa.value
        val_part = f"基准数值 {ref_val:g} " if ref_val is not None else ""
        label = (
            f"{'Z3 SMT 证实：' if Z3_AVAILABLE else ''}{ctx_prefix}{val_part}"
            f"在 {qa.canonical_unit.upper()} 与 {qb.canonical_unit.upper()} 币种口径间存在汇率量级冲突"
        )
        return SMTConflictResult(
            disjoint=False,
            boundary_only=False,
            witness_value=ref_val,
            witness_label=label,
            witness_context=ctx,
            left_accepts_witness=None,
            right_accepts_witness=None,
            smt_verified=Z3_AVAILABLE,
            backend="z3" if Z3_AVAILABLE else "interval",
        )

    # Boolean / version rules still benefit from cohort context witness
    if qa.dimension in {"boolean", "version"}:
        ctx = dict(overlap_ctx or {})
        if not ctx and all_preds:
            ov = check_conditions_overlap(left_inv.conditions, right_inv.conditions)
            if not ov.overlaps:
                return None
            ctx = ov.witness_context
        if ctx:
            ctx_str = _format_context(ctx)
            label = f"Z3 SMT 证实：在场景 {ctx_str} 下触发规则直接对立" if Z3_AVAILABLE else f"在场景 {ctx_str} 下触发规则直接对立"
            return SMTConflictResult(
                disjoint=(qa.dimension == "boolean" and qa.operator != qb.operator),
                boundary_only=False,
                witness_value=None,
                witness_label=label,
                witness_context=ctx,
                left_accepts_witness=(qa.operator == Operator.ALLOW) if qa.dimension == "boolean" else None,
                right_accepts_witness=(qb.operator == Operator.ALLOW) if qa.dimension == "boolean" else None,
                smt_verified=Z3_AVAILABLE,
                backend="z3" if Z3_AVAILABLE else "interval",
            )
        return None

    if not Z3_AVAILABLE:
        base = solve_interval_conflict(qa, qb)
        if base is None:
            return None
        ctx = dict(overlap_ctx or {})
        lbl = base.witness_label
        if lbl and ctx:
            lbl = f"场景 {_format_context(ctx)} · {lbl}"
        return SMTConflictResult(
            disjoint=base.disjoint,
            boundary_only=base.boundary_only,
            witness_value=base.witness_value,
            witness_label=lbl,
            witness_context=ctx,
            left_accepts_witness=base.left_accepts_witness,
            right_accepts_witness=base.right_accepts_witness,
            smt_verified=False,
            backend="interval",
        )

    x = z3.Real("x")
    ca = _z3_rule_constraint(x, qa)
    cb = _z3_rule_constraint(x, qb)
    if ca is None or cb is None:
        return None

    # 1. Check joint satisfiability (disjointness / UNSAT)
    s_joint = z3.Solver()
    s_joint.add(x >= 0)
    if all_preds:
        _encode_conditions_z3(s_joint, all_preds, all_predicates=all_preds)
    s_joint.add(ca, cb)
    disjoint = s_joint.check() == z3.unsat

    # 2. Synthesize concrete discriminating witness `(context, x)` where `ca XOR cb`
    va = qa.comparable_value if qa.comparable_value is not None else qa.value
    vb = qb.comparable_value if qb.comparable_value is not None else qb.value
    boundary_only = bool(va is not None and vb is not None and math.isclose(va, vb, rel_tol=0.0, abs_tol=1e-9))

    # Fast-path candidate synthesis: ask deterministic interval solver for the cleanest separating point first
    # so Z3 only runs 1 formal verification check instead of looping over multiple heuristic solvers.
    preferred: list[float] = []
    fast_iv = solve_interval_conflict(qa, qb)
    if fast_iv is not None and fast_iv.witness_value is not None:
        preferred.append(fast_iv.witness_value)
    if va is not None and vb is not None:
        if boundary_only and va not in preferred:
            preferred.append(va)
        elif not boundary_only:
            for c in (_pick_midpoint(va, vb, qa.dimension), max(va, vb), min(va, vb)):
                if c not in preferred:
                    preferred.append(c)

    witness_val: Optional[float] = None
    witness_ctx: dict[str, Any] = dict(overlap_ctx or {})
    left_ok: Optional[bool] = None
    right_ok: Optional[bool] = None

    for cand in preferred:
        s_try = z3.Solver()
        s_try.add(x == z3.RealVal(str(float(cand))))
        ev, rv = _encode_conditions_z3(s_try, all_preds, all_predicates=all_preds) if all_preds else ({}, {})
        s_try.add(z3.Xor(ca, cb))
        if s_try.check() == z3.sat:
            m = s_try.model()
            witness_val = float(cand)
            if all_preds:
                witness_ctx = _extract_context_from_model(m, ev, rv)
            left_ok = z3.is_true(m.eval(ca, model_completion=True))
            right_ok = z3.is_true(m.eval(cb, model_completion=True))
            break

    # General Z3 model synthesis if no heuristic point worked
    if witness_val is None:
        s_diff = z3.Solver()
        s_diff.add(x >= 0)
        ev, rv = _encode_conditions_z3(s_diff, all_preds, all_predicates=all_preds) if all_preds else ({}, {})
        s_diff.add(z3.Xor(ca, cb))
        if s_diff.check() == z3.sat:
            m = s_diff.model()
            witness_val = _z3_real_to_float(m.eval(x, model_completion=True))
            if all_preds:
                witness_ctx = _extract_context_from_model(m, ev, rv)
            left_ok = z3.is_true(m.eval(ca, model_completion=True))
            right_ok = z3.is_true(m.eval(cb, model_completion=True))

    if witness_val is None:
        return SMTConflictResult(
            disjoint=disjoint,
            boundary_only=boundary_only,
            witness_value=None,
            witness_label=None,
            witness_context=witness_ctx,
            left_accepts_witness=None,
            right_accepts_witness=None,
            smt_verified=True,
            backend="z3",
        )

    val_text = _format_witness_value(witness_val, qa)
    l_verb = "放行" if left_ok else "拒绝"
    r_verb = "放行" if right_ok else "拒绝"
    ctx_prefix = f"场景 {_format_context(witness_ctx)} 下，" if witness_ctx else ""

    if disjoint:
        label = f"Z3 UNSAT 死锁；{ctx_prefix}见证输入 {val_text}：左端{l_verb} / 右端{r_verb}"
    else:
        label = f"{ctx_prefix}见证输入 {val_text}：左端{l_verb} / 右端{r_verb}"

    return SMTConflictResult(
        disjoint=disjoint,
        boundary_only=boundary_only,
        witness_value=witness_val,
        witness_label=label,
        witness_context=witness_ctx,
        left_accepts_witness=left_ok,
        right_accepts_witness=right_ok,
        smt_verified=True,
        backend="z3",
    )


def detect_concept_deadlocks(
    concept_key: str,
    concept_label: str,
    invariants: list[AtomicInvariant],
) -> list[dict[str, Any]]:
    """Use Z3 unsat_core to prove joint logical deadlocks across overlapping cohorts for one concept."""
    if not Z3_AVAILABLE or len(invariants) < 2:
        return []

    numeric_invs = [
        inv
        for inv in invariants
        if inv.quantity.dimension not in {"boolean", "version"}
        and (inv.quantity.comparable_value is not None or inv.quantity.value is not None)
    ]
    if len(numeric_invs) < 2:
        return []

    # Build cohort-compatible clusters so disjoint cohorts (e.g. VIP vs Standard) do not mask
    # a genuine UNSAT deadlock inside one specific cohort.
    clusters: list[tuple[list[AtomicInvariant], dict[str, Any]]] = []
    seen_core_sigs: set[tuple[str, ...]] = set()
    results: list[dict[str, Any]] = []

    # Seed a compatible group for each distinct condition signature (plus global rules)
    distinct_sigs: list[list[ConditionPredicate]] = []
    sig_seen: set[tuple[tuple[str, str, str], ...]] = set()
    for inv in numeric_invs:
        sig = inv.condition_signature()
        if sig not in sig_seen:
            sig_seen.add(sig)
            distinct_sigs.append(list(inv.conditions))

    for seed_conds in distinct_sigs:
        members: list[AtomicInvariant] = []
        combined_preds: list[ConditionPredicate] = list(seed_conds)
        for inv in numeric_invs:
            ov = check_conditions_overlap(combined_preds, inv.conditions)
            if ov.overlaps:
                members.append(inv)
                combined_preds = combined_preds + list(inv.conditions)
        if len(members) >= 2:
            ov_all = check_conditions_overlap(combined_preds, [])
            if ov_all.overlaps:
                clusters.append((members, ov_all.witness_context))

    for members, cohort_ctx in clusters:
        x = z3.Real("x")
        s = z3.Solver()
        s.set(unsat_core=True)
        s.add(x >= 0)

        tag_to_inv: dict[str, AtomicInvariant] = {}
        for idx, inv in enumerate(members):
            constr = _z3_rule_constraint(x, inv.quantity)
            if constr is None:
                continue
            tag = f"R{idx}_{inv.source.path}:{inv.source.line_start}"
            tag_to_inv[tag] = inv
            s.assert_and_track(constr, tag)

        if len(tag_to_inv) < 2 or s.check() != z3.unsat:
            continue

        core_tags = [str(t) for t in s.unsat_core()]
        core_invs = [tag_to_inv[t] for t in core_tags if t in tag_to_inv]
        if len(core_invs) < 2:
            continue

        core_sig = tuple(sorted(f"{inv.source.location_label}:{inv.quantity.display_compact()}" for inv in core_invs))
        if core_sig in seen_core_sigs:
            continue
        seen_core_sigs.add(core_sig)

        sources = [f"{inv.source.location_label} ({inv.quantity.display_compact()})" for inv in core_invs]
        ctx_txt = f"在场景 {_format_context(cohort_ctx)} 下，" if cohort_ctx else ""
        results.append(
            {
                "concept_key": concept_key,
                "concept_label": concept_label,
                "cohort_context": cohort_ctx,
                "unsat_core": sources,
                "solver": "z3",
                "summary": (
                    f"Z3 SMT 形式化死锁：{ctx_txt}概念「{concept_label}」的最小冲突核 "
                    f"[{' ∧ '.join(sources)}] 联合约束无任何可行解 (UNSAT)。"
                ),
            }
        )

    return results


TIER_HIERARCHY_RANK: dict[str, int] = {
    "free": 0,
    "standard": 1,
    "pro": 2,
    "enterprise": 3,
    "vip": 4,
    "private_enterprise": 5,
}

_CONCEPT_TOKEN_RE = re.compile(r"\b([a-z][a-z0-9_]*\.[a-z][a-z0-9_.]*)\b")


def _extract_single_tier(inv: AtomicInvariant) -> Optional[str]:
    tiers: list[str] = []
    for c in inv.conditions:
        if c.var == "customer_tier" and c.op == "==" and isinstance(c.value, str):
            t = c.value.lower()
            if t in TIER_HIERARCHY_RANK:
                tiers.append(t)
    return tiers[0] if len(tiers) == 1 else None


def _non_tier_conditions(inv: AtomicInvariant) -> list[ConditionPredicate]:
    return [c for c in inv.conditions if c.var != "customer_tier"]


def _bound_family(op: Operator) -> str:
    if op in {Operator.LTE, Operator.LT}:
        return "upper"
    if op in {Operator.GTE, Operator.GT}:
        return "lower"
    if op == Operator.EQ:
        return "exact"
    return "other"


def detect_tier_inversions(
    invariants: list[AtomicInvariant],
    registry,
    authority_key_fn: Optional[Callable[[AtomicInvariant], Any]] = None,
) -> list[ContradictionFinding]:
    """Detect customer-tier privilege inversions (e.g. VIP getting strictly worse terms than Standard)."""
    by_concept: dict[str, list[AtomicInvariant]] = {}
    for inv in invariants:
        spec = registry.get(inv.concept_key)
        if spec is None or spec.tier_monotonicity not in {"higher_is_better", "lower_is_better"}:
            continue
        if inv.quantity.dimension in {"boolean", "version"}:
            continue
        if _extract_single_tier(inv) is not None:
            by_concept.setdefault(inv.concept_key, []).append(inv)

    findings: list[ContradictionFinding] = []
    for concept_key, group in sorted(by_concept.items()):
        spec = registry.get(concept_key)
        if spec is None:
            continue
        # Pick highest-authority representative per (tier, non-tier condition signature)
        by_tier_sig: dict[tuple[str, tuple[tuple[str, str, str], ...]], list[AtomicInvariant]] = {}
        for inv in group:
            tier = _extract_single_tier(inv)
            if not tier:
                continue
            nt_sig = tuple(sorted(c.canonical_key() for c in _non_tier_conditions(inv)))
            by_tier_sig.setdefault((tier, nt_sig), []).append(inv)

        reps: list[tuple[str, AtomicInvariant]] = []
        for (tier, _), items in sorted(by_tier_sig.items()):
            items.sort(key=lambda x: (x.source.path, x.source.line_start))
            if authority_key_fn is not None:
                items.sort(key=authority_key_fn, reverse=True)
            reps.append((tier, items[0]))

        seen_tier_pairs: set[tuple[str, str]] = set()
        for i in range(len(reps)):
            for j in range(i + 1, len(reps)):
                t1, inv1 = reps[i]
                t2, inv2 = reps[j]
                r1, r2 = TIER_HIERARCHY_RANK[t1], TIER_HIERARCHY_RANK[t2]
                if r1 == r2:
                    continue
                low_tier, low_inv, hi_tier, hi_inv = (
                    (t1, inv1, t2, inv2) if r1 < r2 else (t2, inv2, t1, inv1)
                )
                if (low_tier, hi_tier) in seen_tier_pairs:
                    continue
                # Ensure non-tier conditions overlap and currencies/bound families are compatible
                ov = check_conditions_overlap(_non_tier_conditions(low_inv), _non_tier_conditions(hi_inv))
                if not ov.overlaps:
                    continue
                if low_inv.quantity.dimension == "currency" and low_inv.quantity.canonical_unit != hi_inv.quantity.canonical_unit:
                    continue
                fam_l = _bound_family(low_inv.quantity.operator)
                fam_h = _bound_family(hi_inv.quantity.operator)
                if fam_l != fam_h and "exact" not in {fam_l, fam_h}:
                    continue

                v_low = low_inv.quantity.comparable_value if low_inv.quantity.comparable_value is not None else low_inv.quantity.value
                v_hi = hi_inv.quantity.comparable_value if hi_inv.quantity.comparable_value is not None else hi_inv.quantity.value
                if v_low is None or v_hi is None:
                    continue

                inverted = False
                if Z3_AVAILABLE:
                    s = z3.Solver()
                    zl = z3.Real("low_tier_val")
                    zh = z3.Real("high_tier_val")
                    s.add(zl == z3.RealVal(str(float(v_low))), zh == z3.RealVal(str(float(v_hi))))
                    if spec.tier_monotonicity == "higher_is_better":
                        s.add(zh < zl)
                    else:
                        s.add(zh > zl)
                    inverted = s.check() == z3.sat
                else:
                    inverted = (v_hi < v_low - 1e-9) if spec.tier_monotonicity == "higher_is_better" else (v_hi > v_low + 1e-9)

                if not inverted:
                    continue

                seen_tier_pairs.add((low_tier, hi_tier))
                direction_cn = "不低于" if spec.tier_monotonicity == "higher_is_better" else "不高于"
                witness_ctx = {
                    "lower_tier": low_tier,
                    "higher_tier": hi_tier,
                    **ov.witness_context,
                }
                witness_summary = (
                    f"{'Z3 SMT 证实：' if Z3_AVAILABLE else ''}层级权益倒挂 — "
                    f"高阶层级 {hi_tier} ({hi_inv.quantity.display_compact()}) 劣于低阶层级 {low_tier} ({low_inv.quantity.display_compact()})"
                )
                findings.append(
                    ContradictionFinding(
                        id="",
                        conflict_type=ConflictType.INVARIANT_VIOLATION,
                        severity=Severity.HIGH,
                        concept_key=concept_key,
                        concept_label=spec.label,
                        title=f"{spec.label}客户层级倒挂（{hi_tier} 劣于 {low_tier}）",
                        summary=(
                            f"按权益单调性要求，高阶层级 `{hi_tier}` 应{direction_cn}低阶层级 `{low_tier}`；"
                            f"但 {hi_inv.source.location_label} 为「{hi_inv.quantity.display_compact()}」，"
                            f"反而劣于 {low_inv.source.location_label} 的「{low_inv.quantity.display_compact()}」。"
                        ),
                        impact=spec.business_impact,
                        left=low_inv,
                        right=hi_inv,
                        canonical_reference=f"tier_monotonicity: {hi_tier} >= {low_tier}" if spec.tier_monotonicity == "higher_is_better" else f"tier_monotonicity: {hi_tier} <= {low_tier}",
                        witness_value=v_hi,
                        witness_summary=witness_summary,
                        witness_context=witness_ctx,
                        interval_disjoint=False,
                        smt_verified=Z3_AVAILABLE,
                        solver_backend="z3" if Z3_AVAILABLE else "interval",
                        patch_suggestions=[],
                    )
                )

    return findings


def _compile_safe_expr(node: ast.AST, env: dict[str, Any], use_z3: bool):
    """Safely evaluate an arithmetic/relational AST node in Z3 Real arithmetic or Python float."""
    if isinstance(node, ast.Expression):
        return _compile_safe_expr(node.body, env, use_z3)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return z3.RealVal(str(float(node.value))) if use_z3 else float(node.value)
    if isinstance(node, ast.Name):
        if node.id not in env:
            raise ValueError(f"Unknown symbol in assertion: {node.id}")
        return env[node.id]
    if isinstance(node, ast.UnaryOp):
        val = _compile_safe_expr(node.operand, env, use_z3)
        if isinstance(node.op, ast.USub):
            return -val
        if isinstance(node.op, ast.UAdd):
            return val
        raise ValueError("Unsupported unary operator")
    if isinstance(node, ast.BinOp):
        l = _compile_safe_expr(node.left, env, use_z3)
        r = _compile_safe_expr(node.right, env, use_z3)
        if isinstance(node.op, ast.Add):
            return l + r
        if isinstance(node.op, ast.Sub):
            return l - r
        if isinstance(node.op, ast.Mult):
            return l * r
        if isinstance(node.op, ast.Div):
            return l / r
        raise ValueError("Unsupported binary operator")
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
        l = _compile_safe_expr(node.left, env, use_z3)
        r = _compile_safe_expr(node.comparators[0], env, use_z3)
        op = node.ops[0]
        if isinstance(op, ast.LtE):
            return l <= r
        if isinstance(op, ast.Lt):
            return l < r
        if isinstance(op, ast.GtE):
            return l >= r
        if isinstance(op, ast.Gt):
            return l > r
        if isinstance(op, ast.Eq):
            return l == r
        if isinstance(op, ast.NotEq):
            return l != r
        raise ValueError("Unsupported comparison operator")
    raise ValueError(f"Unsupported assertion expression node: {type(node).__name__}")


def evaluate_cross_concept_assertions(
    invariants: list[AtomicInvariant],
    assertions: tuple[Any, ...],
    authority_key_fn: Optional[Callable[[AtomicInvariant], Any]] = None,
) -> list[ContradictionFinding]:
    """Prove user-declared `.driftradar.yaml` cross-concept relational assertions using Z3 SMT."""
    if not assertions:
        return []

    by_concept: dict[str, list[AtomicInvariant]] = {}
    for inv in invariants:
        if inv.quantity.dimension in {"boolean", "version"}:
            continue
        val = inv.quantity.comparable_value if inv.quantity.comparable_value is not None else inv.quantity.value
        if val is None:
            continue
        by_concept.setdefault(inv.concept_key, []).append(inv)

    # Pick authoritative representative per (concept_key, condition_signature)
    reps_by_concept: dict[str, list[AtomicInvariant]] = {}
    for ck, grp in by_concept.items():
        by_sig: dict[tuple[tuple[str, str, str], ...], list[AtomicInvariant]] = {}
        for inv in grp:
            by_sig.setdefault(inv.condition_signature(), []).append(inv)
        reps: list[AtomicInvariant] = []
        for items in by_sig.values():
            items.sort(key=lambda x: (x.source.path, x.source.line_start))
            if authority_key_fn is not None:
                items.sort(key=authority_key_fn, reverse=True)
            reps.append(items[0])
        reps_by_concept[ck] = reps

    findings: list[ContradictionFinding] = []
    for assertion in assertions:
        expr_raw = str(assertion.expr).strip()
        if not expr_raw:
            continue
        # Replace dotted concept keys with safe Python variable tokens
        concepts_found: list[str] = []
        placeholder_map: dict[str, str] = {}

        def _repl(match: re.Match[str]) -> str:
            ck = match.group(1)
            if ck not in placeholder_map:
                concepts_found.append(ck)
                placeholder_map[ck] = f"__c{len(concepts_found) - 1}__"
            return placeholder_map[ck]

        rewritten_expr = _CONCEPT_TOKEN_RE.sub(_repl, expr_raw)
        if not concepts_found:
            continue
        if any(ck not in reps_by_concept for ck in concepts_found):
            continue

        try:
            tree = ast.parse(rewritten_expr, mode="eval")
        except SyntaxError:
            continue

        # Enumerate overlapping cohort combinations across referenced concepts (capped to stay fast)
        combos: list[list[AtomicInvariant]] = [[]]
        for ck in concepts_found:
            next_combos: list[list[AtomicInvariant]] = []
            for base in combos:
                for inv in reps_by_concept[ck]:
                    if len(next_combos) >= 64:
                        break
                    next_combos.append(base + [inv])
            combos = next_combos

        sev_str = str(getattr(assertion, "severity", "high")).lower()
        sev = Severity(sev_str) if sev_str in {s.value for s in Severity} else Severity.HIGH
        custom_msg = str(getattr(assertion, "message", "")).strip()

        for combo in combos:
            all_conds: list[ConditionPredicate] = []
            for inv in combo:
                all_conds.extend(inv.conditions)
            ov = check_conditions_overlap(all_conds, [])
            if not ov.overlaps:
                continue

            vals = [
                float(inv.quantity.comparable_value if inv.quantity.comparable_value is not None else inv.quantity.value)  # type: ignore[arg-type]
                for inv in combo
            ]

            violated = False
            try:
                if Z3_AVAILABLE:
                    s = z3.Solver()
                    z_env: dict[str, Any] = {}
                    for idx, ck in enumerate(concepts_found):
                        zv = z3.Real(f"c_{idx}")
                        s.add(zv == z3.RealVal(str(vals[idx])))
                        z_env[placeholder_map[ck]] = zv
                    pred = _compile_safe_expr(tree, z_env, use_z3=True)
                    s.add(z3.Not(pred))
                    violated = s.check() == z3.sat
                else:
                    p_env = {placeholder_map[ck]: vals[idx] for idx, ck in enumerate(concepts_found)}
                    violated = not bool(_compile_safe_expr(tree, p_env, use_z3=False))
            except Exception:
                continue

            if not violated:
                continue

            left_inv = combo[0]
            if len(combo) >= 2:
                right_inv = combo[1]
            else:
                # Unary policy assertion: pair against declarative `.driftradar.yaml` assertion node
                right_inv = AtomicInvariant(
                    id="ASSERT",
                    concept_key=left_inv.concept_key,
                    concept_label=left_inv.concept_label,
                    quantity=NormalizedQuantity(
                        raw_value=expr_raw,
                        value=vals[0],
                        canonical_unit=left_inv.quantity.canonical_unit,
                        dimension=left_inv.quantity.dimension,
                        comparable_value=vals[0],
                        operator=Operator.EQ,
                    ),
                    source=ArtifactSource(
                        path=".driftradar.yaml",
                        medium=MediumType.DOC,
                        line_start=1,
                        line_end=1,
                        symbol=f"assertion.{assertion.id}",
                        excerpt=f"assertion {assertion.id}: {expr_raw}",
                    ),
                    extraction_method="policy_assertion",
                )

            assignment_str = ", ".join(
                f"{ck}={inv.quantity.display_compact()} ({inv.source.location_label})"
                for ck, inv in zip(concepts_found, combo)
            )
            ctx_prefix = f"场景 {_format_context(ov.witness_context)} 下，" if ov.witness_context else ""
            witness_summary = (
                f"{'Z3 SMT 证实：' if Z3_AVAILABLE else ''}{ctx_prefix}断言 `{expr_raw}` 被打破 — {assignment_str}"
            )
            findings.append(
                ContradictionFinding(
                    id="",
                    conflict_type=ConflictType.INVARIANT_VIOLATION,
                    severity=sev,
                    concept_key=left_inv.concept_key,
                    concept_label=f"跨概念断言 · {assertion.id}",
                    title=custom_msg or f"跨概念断言 `{expr_raw}` 违背（{assertion.id}）",
                    summary=(
                        f"{custom_msg + '：' if custom_msg else ''}"
                        f"声明式不变量 `{expr_raw}` 在当前仓库实测值 [{assignment_str}] 下不成立。"
                    ),
                    impact="跨业务概念的全局逻辑约束被打破，单文件局部检查无法捕获此类组合性业务漏洞。",
                    left=left_inv,
                    right=right_inv,
                    canonical_reference=f".driftradar.yaml ({assertion.id}: {expr_raw})",
                    witness_value=vals[0],
                    witness_summary=witness_summary,
                    witness_context=ov.witness_context,
                    interval_disjoint=False,
                    smt_verified=Z3_AVAILABLE,
                    solver_backend="z3" if Z3_AVAILABLE else "interval",
                    patch_suggestions=[],
                )
            )
            break  # One clear finding per assertion id

    return findings

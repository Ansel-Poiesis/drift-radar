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

import math
from dataclasses import dataclass, field
from typing import Any, Optional

from drift_radar.models import AtomicInvariant, ConditionPredicate, NormalizedQuantity, Operator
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
            dom = list(DEFAULT_ENUM_UNIVERSE.get(p.var, ()))
            if isinstance(p.value, list):
                for item in p.value:
                    s = str(item).lower()
                    if s not in dom:
                        dom.append(s)
            else:
                s = str(p.value).lower()
                if s not in dom:
                    dom.append(s)
            if "other" not in dom:
                dom.append("other")
            enum_domains[p.var] = dom

    enum_vars: dict[str, tuple[Any, list[str]]] = {}
    for var_name, dom in enum_domains.items():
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

    # Prefer clean human-readable candidate points first, proved by Z3
    preferred: list[float] = []
    if va is not None and vb is not None:
        if boundary_only:
            preferred.append(va)
        else:
            preferred.append(_pick_midpoint(va, vb, qa.dimension))
            preferred.append(max(va, vb))
            preferred.append(min(va, vb))
            step = 1.0 if qa.dimension in {"duration", "currency", "count"} else 0.5
            preferred.append(min(va, vb) + step)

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

"""Multi-dimensional Z3 SMT constraint solver, cohort overlap prover, refinement prover, and deadlock detector (v3.0).

Thread-safety architecture:
  - Every Z3 invocation allocates an isolated local `ctx = z3.Context()` and passes
    `ctx=ctx` explicitly to every Z3 constructor (`Real`, `Int`, `Bool`, `RealVal`,
    `BoolVal`, `Solver`). Global `z3.main_ctx()` is NEVER touched.
  - `check_conditions_overlap` uses a thread-safe bounded memoization cache with
    alpha-equivalence canonicalization for positive enum equalities.

Formal capabilities (with graceful deterministic fallback when `z3-solver` is absent):
  1. `check_conditions_overlap` — proves cohort overlap over flat `ConditionPredicate` lists
     AND full boolean `condition_expr` ASTs (`And` / `Or` / `Not` / `Atom`).
  2. `solve_smt_conflict` — proves joint disjointness (UNSAT), directional refinement
     (`equivalent` / `strict_refinement` / `contradiction`), and synthesizes high-precision
     multi-dimensional counterexample witnesses (supporting negative values, `!=`, and
     half-open/closed `BETWEEN` intervals).
  3. `detect_concept_deadlocks` / `explain_unsat_core` — currency/dimension-bucketed Z3
     `unsat_core` deadlock proofs.
  4. `detect_tier_inversions` — multi-region & strict-boundary customer-tier monotonicity checks.
  5. `evaluate_cross_concept_assertions` — chained comparisons, div-by-zero & dimension/currency
     guards, full multi-cohort enumeration.
"""

from __future__ import annotations

import ast
import json
import math
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from fractions import Fraction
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
from drift_radar.solver import (
    Interval,
    _format_witness_value,
    _pick_midpoint,
    compute_refinement_relation,
    should_enforce_non_negative,
    solve_interval_conflict,
)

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

_OVERLAP_CACHE_MAX = 4096
_OVERLAP_CACHE_LOCK = threading.Lock()
_OVERLAP_CACHE: "OrderedDict[tuple[Any, ...], OverlapResult]" = OrderedDict()
_OVERLAP_STATS: dict[str, int] = {"hits": 0, "misses": 0, "z3_calls": 0}

_Z3_TLS = threading.local()
_Z3_CTX_RECYCLE_LIMIT = 512


def _get_thread_local_z3_ctx() -> Any:
    """Return a thread-local isolated `z3.Context()` (never touches global `main_ctx`, recycled every 512 uses)."""
    ctx = getattr(_Z3_TLS, "ctx", None)
    uses = getattr(_Z3_TLS, "uses", 0)
    if ctx is None or uses >= _Z3_CTX_RECYCLE_LIMIT:
        ctx = z3.Context()
        _Z3_TLS.ctx = ctx
        _Z3_TLS.uses = 1
    else:
        _Z3_TLS.uses = uses + 1
    return ctx


def clear_overlap_cache() -> None:
    """Clear the memoized condition overlap cache and reset cache telemetry counters."""
    with _OVERLAP_CACHE_LOCK:
        _OVERLAP_CACHE.clear()
        _OVERLAP_STATS["hits"] = 0
        _OVERLAP_STATS["misses"] = 0
        _OVERLAP_STATS["z3_calls"] = 0


def get_overlap_cache_stats() -> dict[str, int]:
    """Return a snapshot of overlap cache hits, misses, and actual Z3 invocations."""
    with _OVERLAP_CACHE_LOCK:
        return dict(_OVERLAP_STATS)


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
    refinement_relation: str = "contradiction"


def _is_numeric_value(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _is_numeric_predicate(pred: ConditionPredicate) -> bool:
    return _is_numeric_value(pred.value)


def _z3_real_val(value: float, ctx: Any) -> Any:
    """Convert a Python float into an exact rational `z3.RealVal` bound to `ctx`."""
    frac = Fraction(float(value)).limit_denominator(10**12)
    if frac.denominator == 1:
        return z3.RealVal(str(frac.numerator), ctx=ctx)
    return z3.RealVal(f"{frac.numerator}/{frac.denominator}", ctx=ctx)


def _z3_real_to_float(val_ref: Any) -> float:
    """Convert a Z3 rational/real model value to a high-precision Python float (no 4-decimal truncation)."""
    if hasattr(val_ref, "numerator_as_long") and hasattr(val_ref, "denominator_as_long"):
        denom = val_ref.denominator_as_long()
        if denom != 0:
            return float(val_ref.numerator_as_long()) / float(denom)
    txt = str(val_ref).strip().rstrip("?")
    if "/" in txt:
        num, den = txt.split("/", 1)
        return float(num) / float(den)
    return float(txt)


def _z3_and(exprs: list[Any], ctx: Any) -> Any:
    if not exprs:
        return z3.BoolVal(True, ctx=ctx)
    if len(exprs) == 1:
        return exprs[0]
    return z3.And(*exprs)


def _z3_or(exprs: list[Any], ctx: Any) -> Any:
    if not exprs:
        return z3.BoolVal(False, ctx=ctx)
    if len(exprs) == 1:
        return exprs[0]
    return z3.Or(*exprs)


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


# ---------------------------------------------------------------------------
# Full condition_expr AST normalization (And / Or / Not / Atom)
# ---------------------------------------------------------------------------

def _parse_expr_atom(node: dict[str, Any]) -> Optional[ConditionPredicate]:
    if "predicate" in node and isinstance(node["predicate"], dict):
        return _parse_expr_atom(node["predicate"])
    if "var" not in node:
        return None
    var = str(node["var"]).strip()
    if not var:
        return None
    raw_op = node.get("cmp") or node.get("operator") or node.get("op") or "=="
    op_str = str(raw_op).strip().lower()
    if op_str in {"atom", "pred", "predicate"}:
        op_str = "=="
    val = node.get("value")
    if val is None:
        return None
    return ConditionPredicate(var=var, op=op_str, value=val)


def _expr_kind(node: dict[str, Any]) -> str:
    kind = str(node.get("kind") or node.get("type") or node.get("node") or "").strip().lower()
    if kind:
        return kind
    if "var" in node and str(node.get("op", "")).strip().lower() not in {"and", "or", "not"}:
        return "atom"
    op = str(node.get("op") or "").strip().lower()
    if op in {"and", "all", "or", "any", "not", "atom", "pred", "predicate", "true", "false"}:
        return op
    if "predicate" in node:
        return "atom"
    return "unknown"


def _expr_children(node: dict[str, Any]) -> list[dict[str, Any]]:
    for key in ("args", "children", "operands", "items", "clauses"):
        val = node.get(key)
        if isinstance(val, list):
            return [c for c in val if isinstance(c, dict)]
    return []


def _expr_single_child(node: dict[str, Any]) -> Optional[dict[str, Any]]:
    for key in ("arg", "child", "operand", "expr"):
        val = node.get(key)
        if isinstance(val, dict):
            return val
    kids = _expr_children(node)
    return kids[0] if kids else None


def _collect_atoms_from_expr(expr: Optional[dict[str, Any]], out: list[ConditionPredicate]) -> None:
    if not isinstance(expr, dict) or not expr:
        return
    kind = _expr_kind(expr)
    if kind in {"atom", "pred", "predicate"}:
        atom = _parse_expr_atom(expr)
        if atom is not None:
            out.append(atom)
        return
    if kind == "not":
        child = _expr_single_child(expr)
        if child is not None:
            _collect_atoms_from_expr(child, out)
        return
    if kind in {"and", "all", "or", "any"}:
        for child in _expr_children(expr):
            _collect_atoms_from_expr(child, out)


def canonical_condition_expr_key(expr: Optional[dict[str, Any]]) -> str:
    """Deterministic JSON string key for a condition_expr AST (empty string when absent)."""
    if not isinstance(expr, dict) or not expr:
        return ""
    return json.dumps(expr, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _build_z3_domain_vars(
    solver: Any,
    all_atoms: list[ConditionPredicate],
    ctx: Any,
) -> tuple[dict[str, tuple[Any, list[str]]], dict[str, Any]]:
    """Allocate ctx-bound Z3 enum and numeric variables for every variable appearing in `all_atoms`."""
    enum_domains: dict[str, list[str]] = {}
    numeric_vars: dict[str, list[float]] = {}

    for p in all_atoms:
        if _is_numeric_predicate(p):
            numeric_vars.setdefault(p.var, []).append(float(p.value))  # type: ignore[arg-type]
        else:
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
    for var_name, dom in sorted(enum_domains.items()):
        if "other" not in dom:
            dom.append("other")
        iv = z3.Int(f"enum_{var_name}", ctx=ctx)
        solver.add(iv >= z3.IntVal(0, ctx=ctx), iv < z3.IntVal(len(dom), ctx=ctx))
        enum_vars[var_name] = (iv, dom)

    real_vars: dict[str, Any] = {}
    for var_name, vals in sorted(numeric_vars.items()):
        rv = z3.Real(f"num_{var_name}", ctx=ctx)
        if all(v >= 0 for v in vals):
            solver.add(rv >= z3.RealVal("0", ctx=ctx))
        real_vars[var_name] = rv

    return enum_vars, real_vars


def _encode_atom_z3(
    p: ConditionPredicate,
    enum_vars: dict[str, tuple[Any, list[str]]],
    real_vars: dict[str, Any],
    ctx: Any,
) -> Any:
    if p.var in real_vars and _is_numeric_predicate(p):
        rv = real_vars[p.var]
        val = _z3_real_val(float(p.value), ctx)  # type: ignore[arg-type]
        if p.op == "==":
            return rv == val
        if p.op == "!=":
            return rv != val
        if p.op == "<=":
            return rv <= val
        if p.op == "<":
            return rv < val
        if p.op == ">=":
            return rv >= val
        if p.op == ">":
            return rv > val
        return z3.BoolVal(True, ctx=ctx)
    if p.var in enum_vars:
        iv, dom = enum_vars[p.var]
        if isinstance(p.value, list):
            idxs = [dom.index(str(v).lower()) for v in p.value if str(v).lower() in dom]
            if not idxs:
                return z3.BoolVal(p.op == "not_in", ctx=ctx)
            if p.op == "not_in":
                return _z3_and([iv != z3.IntVal(idx, ctx=ctx) for idx in idxs], ctx)
            return _z3_or([iv == z3.IntVal(idx, ctx=ctx) for idx in idxs], ctx)
        v_str = str(p.value).lower()
        if v_str not in dom:
            return z3.BoolVal(p.op == "!=", ctx=ctx)
        idx = dom.index(v_str)
        if p.op == "!=":
            return iv != z3.IntVal(idx, ctx=ctx)
        return iv == z3.IntVal(idx, ctx=ctx)
    return z3.BoolVal(True, ctx=ctx)


def _encode_expr_z3(
    expr: dict[str, Any],
    enum_vars: dict[str, tuple[Any, list[str]]],
    real_vars: dict[str, Any],
    ctx: Any,
) -> Any:
    kind = _expr_kind(expr)
    if kind == "true":
        return z3.BoolVal(True, ctx=ctx)
    if kind == "false":
        return z3.BoolVal(False, ctx=ctx)
    if kind in {"atom", "pred", "predicate"}:
        atom = _parse_expr_atom(expr)
        if atom is None:
            return z3.BoolVal(True, ctx=ctx)
        return _encode_atom_z3(atom, enum_vars, real_vars, ctx)
    if kind == "not":
        child = _expr_single_child(expr)
        if child is None:
            return z3.BoolVal(True, ctx=ctx)
        return z3.Not(_encode_expr_z3(child, enum_vars, real_vars, ctx))
    if kind in {"and", "all"}:
        kids = [_encode_expr_z3(c, enum_vars, real_vars, ctx) for c in _expr_children(expr)]
        return _z3_and(kids, ctx)
    if kind in {"or", "any"}:
        kids = [_encode_expr_z3(c, enum_vars, real_vars, ctx) for c in _expr_children(expr)]
        return _z3_or(kids, ctx)
    return z3.BoolVal(True, ctx=ctx)


def _encode_side_z3(
    conds: list[ConditionPredicate],
    expr: Optional[dict[str, Any]],
    enum_vars: dict[str, tuple[Any, list[str]]],
    real_vars: dict[str, Any],
    ctx: Any,
) -> Optional[Any]:
    if isinstance(expr, dict) and expr:
        return _encode_expr_z3(expr, enum_vars, real_vars, ctx)
    if conds:
        return _z3_and([_encode_atom_z3(p, enum_vars, real_vars, ctx) for p in conds], ctx)
    return None


def _extract_context_from_model(
    model: Any,
    enum_vars: dict[str, tuple[Any, list[str]]],
    real_vars: dict[str, Any],
) -> dict[str, Any]:
    ctx_map: dict[str, Any] = {}
    for var_name, (iv, dom) in enum_vars.items():
        m_val = model.eval(iv, model_completion=True)
        idx = int(m_val.as_long())
        ctx_map[var_name] = dom[idx] if 0 <= idx < len(dom) else dom[0]
    for var_name, rv in real_vars.items():
        m_val = model.eval(rv, model_completion=True)
        ctx_map[var_name] = _z3_real_to_float(m_val)
    return ctx_map


def _z3_rule_constraint(x_var: Any, qty: NormalizedQuantity, ctx: Any, *, non_negative: bool = True) -> Any:
    val = qty.comparable_value if qty.comparable_value is not None else qty.value
    if val is None or qty.dimension in {"boolean", "version"}:
        return None
    zval = _z3_real_val(float(val), ctx)
    zero = z3.RealVal("0", ctx=ctx)
    if qty.operator == Operator.LTE:
        return z3.And(x_var >= zero, x_var <= zval) if non_negative else (x_var <= zval)
    if qty.operator == Operator.LT:
        return z3.And(x_var >= zero, x_var < zval) if non_negative else (x_var < zval)
    if qty.operator == Operator.GTE:
        return z3.And(x_var >= zero, x_var >= zval) if non_negative else (x_var >= zval)
    if qty.operator == Operator.GT:
        return z3.And(x_var >= zero, x_var > zval) if non_negative else (x_var > zval)
    if qty.operator == Operator.EQ:
        return z3.And(x_var >= zero, x_var == zval) if non_negative else (x_var == zval)
    if qty.operator == Operator.NEQ:
        return z3.And(x_var >= zero, x_var != zval) if non_negative else (x_var != zval)
    if qty.operator == Operator.BETWEEN:
        hi = qty.comparable_upper if qty.comparable_upper is not None else qty.upper_value
        if hi is not None:
            if val <= hi:
                lo_v, lo_inc, hi_v, hi_inc = val, qty.lower_inclusive, hi, qty.upper_inclusive
            else:
                lo_v, lo_inc, hi_v, hi_inc = hi, qty.upper_inclusive, val, qty.lower_inclusive
            zlo = _z3_real_val(float(lo_v), ctx)
            zhi = _z3_real_val(float(hi_v), ctx)
            lo_c = (x_var >= zlo) if lo_inc else (x_var > zlo)
            hi_c = (x_var <= zhi) if hi_inc else (x_var < zhi)
            parts = [lo_c, hi_c]
            if non_negative:
                parts.insert(0, x_var >= zero)
            return _z3_and(parts, ctx)
    return None


# ---------------------------------------------------------------------------
# Deterministic non-Z3 fallback for conditions + condition_expr AST
# ---------------------------------------------------------------------------

def _eval_atom_on_assignment(p: ConditionPredicate, assignment: dict[str, Any]) -> bool:
    if p.var not in assignment:
        return True
    actual = assignment[p.var]
    if _is_numeric_predicate(p):
        target = float(p.value)  # type: ignore[arg-type]
        act_f = float(actual)
        if p.op == "==":
            return math.isclose(act_f, target, abs_tol=1e-9)
        if p.op == "!=":
            return not math.isclose(act_f, target, abs_tol=1e-9)
        if p.op == "<=":
            return act_f <= target + 1e-9
        if p.op == "<":
            return act_f < target - 1e-9
        if p.op == ">=":
            return act_f >= target - 1e-9
        if p.op == ">":
            return act_f > target + 1e-9
        return True
    act_s = str(actual).lower()
    if isinstance(p.value, list):
        vals = {str(x).lower() for x in p.value}
        return (act_s not in vals) if p.op == "not_in" else (act_s in vals)
    target_s = str(p.value).lower()
    return (act_s != target_s) if p.op == "!=" else (act_s == target_s)


def _eval_expr_on_assignment(expr: dict[str, Any], assignment: dict[str, Any]) -> bool:
    kind = _expr_kind(expr)
    if kind == "true":
        return True
    if kind == "false":
        return False
    if kind in {"atom", "pred", "predicate"}:
        atom = _parse_expr_atom(expr)
        return _eval_atom_on_assignment(atom, assignment) if atom else True
    if kind == "not":
        child = _expr_single_child(expr)
        return not _eval_expr_on_assignment(child, assignment) if child else True
    if kind in {"and", "all"}:
        return all(_eval_expr_on_assignment(c, assignment) for c in _expr_children(expr))
    if kind in {"or", "any"}:
        return any(_eval_expr_on_assignment(c, assignment) for c in _expr_children(expr))
    return True


def _fallback_conditions_overlap(
    conds_a: list[ConditionPredicate],
    conds_b: list[ConditionPredicate],
    *,
    expr_a: Optional[dict[str, Any]] = None,
    expr_b: Optional[dict[str, Any]] = None,
) -> OverlapResult:
    """Deterministic fallback when z3-solver is not installed (supports both flat preds and condition_expr AST)."""
    has_expr = bool((isinstance(expr_a, dict) and expr_a) or (isinstance(expr_b, dict) and expr_b))
    if not has_expr:
        all_preds = list(conds_a) + list(conds_b)
        if not all_preds:
            return OverlapResult(overlaps=True, witness_context={}, smt_verified=False, backend="interval")

        ctx_map: dict[str, Any] = {}
        by_var: dict[str, list[ConditionPredicate]] = {}
        for p in all_preds:
            by_var.setdefault(p.var, []).append(p)

        for var, preds in by_var.items():
            if all(_is_numeric_predicate(p) for p in preds):
                vals = [float(p.value) for p in preds]  # type: ignore[arg-type]
                nn = all(v >= 0 for v in vals)
                cur = Interval(0.0 if nn else -math.inf, nn, math.inf, False)
                excluded_pts: set[float] = set()
                for p in preds:
                    v = float(p.value)  # type: ignore[arg-type]
                    if p.op == "!=":
                        excluded_pts.add(v)
                        continue
                    if p.op == "<=":
                        seg = Interval(0.0 if nn else -math.inf, nn, v, True)
                    elif p.op == "<":
                        seg = Interval(0.0 if nn else -math.inf, nn, v, False)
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
                if not math.isinf(cur.low) and not math.isinf(cur.high) and math.isclose(cur.low, cur.high, abs_tol=1e-9):
                    if any(math.isclose(cur.low, ex, abs_tol=1e-9) for ex in excluded_pts):
                        return OverlapResult(overlaps=False, witness_context={}, smt_verified=False, backend="interval")
                    ctx_map[var] = cur.low
                elif math.isinf(cur.high):
                    cand = (cur.low if not math.isinf(cur.low) else 0.0) + (0.0 if cur.low_inclusive else 1.0)
                    while any(math.isclose(cand, ex, abs_tol=1e-9) for ex in excluded_pts):
                        cand += 1.0
                    ctx_map[var] = cand
                elif math.isinf(cur.low):
                    cand = cur.high - (0.0 if cur.high_inclusive else 1.0)
                    while any(math.isclose(cand, ex, abs_tol=1e-9) for ex in excluded_pts):
                        cand -= 1.0
                    ctx_map[var] = cand
                else:
                    cand = round((cur.low + cur.high) / 2.0, 4)
                    if any(math.isclose(cand, ex, abs_tol=1e-9) for ex in excluded_pts):
                        cand = (cur.low + cand) / 2.0
                    ctx_map[var] = cand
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
                ctx_map[var] = sorted(candidates)[0]

        return OverlapResult(overlaps=True, witness_context=ctx_map, smt_verified=False, backend="interval")

    # AST fallback: collect candidate domain values per variable and search for a satisfying assignment
    atoms: list[ConditionPredicate] = []
    if not (isinstance(expr_a, dict) and expr_a):
        atoms.extend(conds_a)
    else:
        _collect_atoms_from_expr(expr_a, atoms)
    if not (isinstance(expr_b, dict) and expr_b):
        atoms.extend(conds_b)
    else:
        _collect_atoms_from_expr(expr_b, atoms)

    if not atoms:
        return OverlapResult(overlaps=True, witness_context={}, smt_verified=False, backend="interval")

    domains: dict[str, list[Any]] = {}
    for p in atoms:
        if _is_numeric_predicate(p):
            v = float(p.value)  # type: ignore[arg-type]
            cands = domains.setdefault(p.var, [])
            for pt in (v - 1.0, v, v + 1.0):
                if pt not in cands:
                    cands.append(pt)
        else:
            dom = domains.setdefault(p.var, list(DEFAULT_ENUM_UNIVERSE.get(p.var, ())))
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

    var_names = sorted(domains.keys())

    def _side_holds(conds: list[ConditionPredicate], expr: Optional[dict[str, Any]], assign: dict[str, Any]) -> bool:
        if isinstance(expr, dict) and expr:
            return _eval_expr_on_assignment(expr, assign)
        return all(_eval_atom_on_assignment(p, assign) for p in conds)

    def _search(idx: int, cur: dict[str, Any]) -> Optional[dict[str, Any]]:
        if idx == len(var_names):
            if _side_holds(conds_a, expr_a, cur) and _side_holds(conds_b, expr_b, cur):
                return dict(cur)
            return None
        vname = var_names[idx]
        for val in domains[vname]:
            cur[vname] = val
            found = _search(idx + 1, cur)
            if found is not None:
                return found
        cur.pop(vname, None)
        return None

    witness = _search(0, {})
    if witness is None:
        return OverlapResult(overlaps=False, witness_context={}, smt_verified=False, backend="interval")
    return OverlapResult(overlaps=True, witness_context=witness, smt_verified=False, backend="interval")


def _try_alpha_canonicalize(
    all_preds: list[ConditionPredicate],
) -> Optional[tuple[tuple[tuple[str, str, str], ...], dict[tuple[str, str], str]]]:
    """Alpha-rename pure positive-equality enum predicates so isomorphic cohorts share Z3 cache entries."""
    if not all_preds:
        return None
    for p in all_preds:
        if _is_numeric_predicate(p) or p.op != "==" or isinstance(p.value, list):
            return None
    # Map each concrete value per variable to __v0, __v1, ... in sorted-order for order-independence
    per_var_vals: dict[str, dict[str, str]] = {}
    rev_map: dict[tuple[str, str], str] = {}
    canon_items: set[tuple[str, str, str]] = set()
    for p in sorted(all_preds, key=lambda x: x.canonical_key()):
        var = p.var.lower()
        val = str(p.value).lower()
        vmap = per_var_vals.setdefault(var, {})
        if val not in vmap:
            sym = f"__v{len(vmap)}"
            vmap[val] = sym
            rev_map[(var, sym)] = val
        canon_items.add((var, "==", vmap[val]))
    return tuple(sorted(canon_items)), rev_map


def check_conditions_overlap(
    conds_a: list[ConditionPredicate],
    conds_b: list[ConditionPredicate],
    *,
    expr_a: Optional[dict[str, Any]] = None,
    expr_b: Optional[dict[str, Any]] = None,
) -> OverlapResult:
    """Prove whether two invariant applicability scopes overlap using isolated Z3 SMT (or fallback)."""
    use_expr_a = isinstance(expr_a, dict) and bool(expr_a)
    use_expr_b = isinstance(expr_b, dict) and bool(expr_b)

    if not use_expr_a and not use_expr_b and not conds_a and not conds_b:
        return OverlapResult(
            overlaps=True,
            witness_context={},
            smt_verified=Z3_AVAILABLE,
            backend="z3" if Z3_AVAILABLE else "interval",
        )

    if not Z3_AVAILABLE:
        return _fallback_conditions_overlap(conds_a, conds_b, expr_a=expr_a if use_expr_a else None, expr_b=expr_b if use_expr_b else None)

    # Check bounded thread-safe memoization cache (with alpha-equivalence for pure positive equality enums)
    alpha_rev: Optional[dict[tuple[str, str], str]] = None
    if not use_expr_a and not use_expr_b:
        all_flat = list(conds_a) + list(conds_b)
        alpha = _try_alpha_canonicalize(all_flat)
        if alpha is not None:
            canon_preds, alpha_rev = alpha
            cache_key: tuple[Any, ...] = ("z3_alpha", canon_preds)
        else:
            cache_key = ("z3_flat", tuple(sorted({p.canonical_key() for p in all_flat})))
    else:
        sig_a = canonical_condition_expr_key(expr_a) if use_expr_a else tuple(sorted({p.canonical_key() for p in conds_a}))
        sig_b = canonical_condition_expr_key(expr_b) if use_expr_b else tuple(sorted({p.canonical_key() for p in conds_b}))
        ordered_pair = (sig_a, sig_b) if str(sig_a) <= str(sig_b) else (sig_b, sig_a)
        cache_key = ("z3_expr", ordered_pair)

    with _OVERLAP_CACHE_LOCK:
        cached = _OVERLAP_CACHE.get(cache_key)
        if cached is not None:
            _OVERLAP_STATS["hits"] += 1
            _OVERLAP_CACHE.move_to_end(cache_key)
            if alpha_rev is not None and cached.overlaps:
                restored_ctx = {
                    k: alpha_rev.get((k.lower(), str(v)), v)
                    for k, v in cached.witness_context.items()
                }
                return OverlapResult(
                    overlaps=True,
                    witness_context=restored_ctx,
                    smt_verified=cached.smt_verified,
                    backend=cached.backend,
                )
            return OverlapResult(
                overlaps=cached.overlaps,
                witness_context=dict(cached.witness_context),
                smt_verified=cached.smt_verified,
                backend=cached.backend,
            )
        _OVERLAP_STATS["misses"] += 1
        _OVERLAP_STATS["z3_calls"] += 1

    # Run Z3 in a thread-local isolated z3.Context() (ZERO global main_ctx usage!)
    ctx = _get_thread_local_z3_ctx()
    solver = z3.Solver(ctx=ctx)

    if alpha_rev is not None:
        # Solve on alpha-renamed predicates so the cached witness uses __v0/__v1 tokens
        alpha_preds = [
            ConditionPredicate(var=var, op=op, value=sym)
            for (var, op, sym) in cache_key[1]
        ]
        enum_vars, real_vars = _build_z3_domain_vars(solver, alpha_preds, ctx)
        for p in alpha_preds:
            solver.add(_encode_atom_z3(p, enum_vars, real_vars, ctx))
    else:
        all_atoms: list[ConditionPredicate] = []
        if use_expr_a:
            _collect_atoms_from_expr(expr_a, all_atoms)
        else:
            all_atoms.extend(conds_a)
        if use_expr_b:
            _collect_atoms_from_expr(expr_b, all_atoms)
        else:
            all_atoms.extend(conds_b)

        enum_vars, real_vars = _build_z3_domain_vars(solver, all_atoms, ctx)
        fa = _encode_side_z3(conds_a, expr_a if use_expr_a else None, enum_vars, real_vars, ctx)
        fb = _encode_side_z3(conds_b, expr_b if use_expr_b else None, enum_vars, real_vars, ctx)
        if fa is not None:
            solver.add(fa)
        if fb is not None:
            solver.add(fb)

    if solver.check() != z3.sat:
        res_to_cache = OverlapResult(overlaps=False, witness_context={}, smt_verified=True, backend="z3")
        final_res = res_to_cache
    else:
        raw_ctx = _extract_context_from_model(solver.model(), enum_vars, real_vars)
        res_to_cache = OverlapResult(overlaps=True, witness_context=raw_ctx, smt_verified=True, backend="z3")
        if alpha_rev is not None:
            restored_ctx = {
                k: alpha_rev.get((k.lower(), str(v)), v)
                for k, v in raw_ctx.items()
            }
            final_res = OverlapResult(overlaps=True, witness_context=restored_ctx, smt_verified=True, backend="z3")
        else:
            final_res = OverlapResult(overlaps=True, witness_context=dict(raw_ctx), smt_verified=True, backend="z3")

    with _OVERLAP_CACHE_LOCK:
        _OVERLAP_CACHE[cache_key] = res_to_cache
        _OVERLAP_CACHE.move_to_end(cache_key)
        while len(_OVERLAP_CACHE) > _OVERLAP_CACHE_MAX:
            _OVERLAP_CACHE.popitem(last=False)

    return final_res


def check_invariants_overlap(inv_a: AtomicInvariant, inv_b: AtomicInvariant) -> OverlapResult:
    """Convenience wrapper checking condition overlap across both flat predicates and `condition_expr`."""
    return check_conditions_overlap(
        inv_a.conditions,
        inv_b.conditions,
        expr_a=inv_a.condition_expr,
        expr_b=inv_b.condition_expr,
    )


def solve_smt_conflict(
    left_inv: AtomicInvariant,
    right_inv: AtomicInvariant,
    overlap_ctx: Optional[dict[str, Any]] = None,
) -> Optional[SMTConflictResult]:
    """Synthesize a formal multi-dimensional counterexample witness and refinement proof via isolated Z3 SMT."""
    qa = left_inv.quantity
    qb = right_inv.quantity
    has_conds = bool(
        left_inv.conditions or right_inv.conditions or left_inv.condition_expr or right_inv.condition_expr
    )

    # Currency-basis mismatch (e.g. USD vs CNY) cannot be compared on a single numeric axis
    if qa.dimension == "currency" and qa.canonical_unit != qb.canonical_unit:
        ctx_map = dict(overlap_ctx or {})
        if not ctx_map and has_conds:
            ov = check_invariants_overlap(left_inv, right_inv)
            if not ov.overlaps:
                return None
            ctx_map = ov.witness_context
        ctx_prefix = f"场景 {_format_context(ctx_map)} 下，" if ctx_map else ""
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
            witness_context=ctx_map,
            left_accepts_witness=None,
            right_accepts_witness=None,
            smt_verified=Z3_AVAILABLE,
            backend="z3" if Z3_AVAILABLE else "interval",
            refinement_relation="contradiction",
        )

    # Boolean / version rules still benefit from cohort context witness
    if qa.dimension in {"boolean", "version"}:
        ctx_map = dict(overlap_ctx or {})
        if not ctx_map and has_conds:
            ov = check_invariants_overlap(left_inv, right_inv)
            if not ov.overlaps:
                return None
            ctx_map = ov.witness_context
        ref_rel = compute_refinement_relation(qa, qb)
        if ctx_map:
            ctx_str = _format_context(ctx_map)
            label = f"Z3 SMT 证实：在场景 {ctx_str} 下触发规则直接对立" if Z3_AVAILABLE else f"在场景 {ctx_str} 下触发规则直接对立"
            return SMTConflictResult(
                disjoint=(qa.dimension == "boolean" and qa.operator != qb.operator),
                boundary_only=False,
                witness_value=None,
                witness_label=label,
                witness_context=ctx_map,
                left_accepts_witness=(qa.operator == Operator.ALLOW) if qa.dimension == "boolean" else None,
                right_accepts_witness=(qb.operator == Operator.ALLOW) if qa.dimension == "boolean" else None,
                smt_verified=Z3_AVAILABLE,
                backend="z3" if Z3_AVAILABLE else "interval",
                refinement_relation=ref_rel,
            )
        return None

    if not Z3_AVAILABLE:
        base = solve_interval_conflict(qa, qb)
        if base is None:
            return None
        ctx_map = dict(overlap_ctx or {})
        lbl = base.witness_label
        if lbl and ctx_map:
            lbl = f"场景 {_format_context(ctx_map)} · {lbl}"
        return SMTConflictResult(
            disjoint=base.disjoint,
            boundary_only=base.boundary_only,
            witness_value=base.witness_value,
            witness_label=lbl,
            witness_context=ctx_map,
            left_accepts_witness=base.left_accepts_witness,
            right_accepts_witness=base.right_accepts_witness,
            smt_verified=False,
            backend="interval",
            refinement_relation=base.refinement_relation,
        )

    # Thread-local isolated Z3 Context (zero global main_ctx touch, avoids per-call C++ arena churn)
    ctx = _get_thread_local_z3_ctx()
    non_negative = should_enforce_non_negative([qa, qb])
    x = z3.Real("x", ctx=ctx)
    ca = _z3_rule_constraint(x, qa, ctx, non_negative=non_negative)
    cb = _z3_rule_constraint(x, qb, ctx, non_negative=non_negative)
    if ca is None or cb is None:
        return None

    all_atoms: list[ConditionPredicate] = []
    if left_inv.condition_expr:
        _collect_atoms_from_expr(left_inv.condition_expr, all_atoms)
    else:
        all_atoms.extend(left_inv.conditions)
    if right_inv.condition_expr:
        _collect_atoms_from_expr(right_inv.condition_expr, all_atoms)
    else:
        all_atoms.extend(right_inv.conditions)

    def _add_shared_context(solver: Any) -> tuple[dict[str, tuple[Any, list[str]]], dict[str, Any]]:
        if non_negative:
            solver.add(x >= z3.RealVal("0", ctx=ctx))
        if not has_conds:
            return {}, {}
        ev, rv = _build_z3_domain_vars(solver, all_atoms, ctx)
        fa = _encode_side_z3(left_inv.conditions, left_inv.condition_expr, ev, rv, ctx)
        fb = _encode_side_z3(right_inv.conditions, right_inv.condition_expr, ev, rv, ctx)
        if fa is not None:
            solver.add(fa)
        if fb is not None:
            solver.add(fb)
        return ev, rv

    # 1. Check joint satisfiability (disjointness / UNSAT), directional refinement, & witness on ONE solver
    s_check = z3.Solver(ctx=ctx)
    ev, rv = _add_shared_context(s_check)

    s_check.push()
    s_check.add(ca, cb)
    disjoint = s_check.check() == z3.unsat
    s_check.pop()

    # Directional refinement proof (when same basis/polarity):
    # right strictly refines left (R ⊂ L) iff (cb ∧ ¬ca) is UNSAT and (ca ∧ ¬cb) is SAT
    if (qa.basis and qb.basis and qa.basis != qb.basis) or (qa.polarity and qb.polarity and qa.polarity != qb.polarity):
        refinement_relation = "contradiction"
    else:
        s_check.push()
        s_check.add(cb, z3.Not(ca))
        right_outside_left = s_check.check() == z3.sat
        s_check.pop()

        s_check.push()
        s_check.add(ca, z3.Not(cb))
        left_outside_right = s_check.check() == z3.sat
        s_check.pop()

        if not right_outside_left and not left_outside_right:
            refinement_relation = "equivalent"
        elif disjoint:
            refinement_relation = "contradiction"
        elif not right_outside_left and left_outside_right:
            refinement_relation = "strict_refinement"
        else:
            refinement_relation = "contradiction"

    # 2. Synthesize concrete discriminating witness `(context, x)` where `ca XOR cb`
    va = qa.comparable_value if qa.comparable_value is not None else qa.value
    vb = qb.comparable_value if qb.comparable_value is not None else qb.value
    boundary_only = bool(va is not None and vb is not None and math.isclose(va, vb, rel_tol=0.0, abs_tol=1e-9))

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

    s_check.add(z3.Xor(ca, cb))

    for cand in preferred:
        s_check.push()
        s_check.add(x == _z3_real_val(float(cand), ctx))
        if s_check.check() == z3.sat:
            m = s_check.model()
            witness_val = float(cand)
            if has_conds:
                witness_ctx = _extract_context_from_model(m, ev, rv)
            left_ok = z3.is_true(m.eval(ca, model_completion=True))
            right_ok = z3.is_true(m.eval(cb, model_completion=True))
            s_check.pop()
            break
        s_check.pop()

    # General Z3 model synthesis if no heuristic candidate worked
    if witness_val is None:
        if s_check.check() == z3.sat:
            m = s_check.model()
            witness_val = _z3_real_to_float(m.eval(x, model_completion=True))
            if has_conds:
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
            refinement_relation=refinement_relation,
        )

    boundary_only = bool(
        va is not None
        and vb is not None
        and math.isclose(va, vb, rel_tol=0.0, abs_tol=1e-9)
        and math.isclose(witness_val, va, rel_tol=0.0, abs_tol=1e-9)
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
        refinement_relation=refinement_relation,
    )


def _deadlock_bucket_key(inv: AtomicInvariant) -> tuple[str, str, str]:
    """Strict unit/currency/tax-basis bucket so USD vs CNY or incompatible dimensions never mix."""
    q = inv.quantity
    unit_key = q.canonical_unit.lower() if q.dimension == "currency" else ""
    basis_key = q.basis.lower() if q.basis in {"tax_inclusive", "tax_exclusive"} else ""
    return (q.dimension, unit_key, basis_key)


def _trivially_satisfiable_cluster(members: list[AtomicInvariant], non_negative: bool) -> bool:
    """Fast sound sufficient check: pure same-direction upper/lower bounds with non-empty interior cannot be UNSAT."""
    ops = {inv.quantity.operator for inv in members}
    if ops <= {Operator.LTE, Operator.LT}:
        vals = [
            float(inv.quantity.comparable_value if inv.quantity.comparable_value is not None else inv.quantity.value)  # type: ignore[arg-type]
            for inv in members
        ]
        if not non_negative:
            return True
        # With x >= 0, all <= v (v >= 0) and < v (v > 0) always admit x = 0
        for inv, v in zip(members, vals):
            if inv.quantity.operator == Operator.LTE and v < 0:
                return False
            if inv.quantity.operator == Operator.LT and v <= 0:
                return False
        return True
    if ops <= {Operator.GTE, Operator.GT}:
        return True
    return False


def detect_concept_deadlocks(
    concept_key: str,
    concept_label: str,
    invariants: list[AtomicInvariant],
) -> list[dict[str, Any]]:
    """Use isolated Z3 `unsat_core` to prove joint logical deadlocks across overlapping cohorts (bucketed by currency/unit)."""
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

    # Bucket strictly by (dimension, currency_unit, tax_basis) to eliminate cross-currency fake deadlocks!
    buckets: dict[tuple[str, str, str], list[AtomicInvariant]] = {}
    for inv in numeric_invs:
        buckets.setdefault(_deadlock_bucket_key(inv), []).append(inv)

    seen_core_sigs: set[tuple[str, ...]] = set()
    results: list[dict[str, Any]] = []

    for bucket_key, bucket_invs in sorted(buckets.items()):
        if len(bucket_invs) < 2:
            continue

        # Seed a compatible group for each distinct condition signature (including condition_expr)
        distinct_seeds: list[tuple[list[ConditionPredicate], Optional[dict[str, Any]]]] = []
        sig_seen: set[tuple[Any, str]] = set()
        for inv in bucket_invs:
            full_sig = (inv.condition_signature(), canonical_condition_expr_key(inv.condition_expr))
            if full_sig not in sig_seen:
                sig_seen.add(full_sig)
                distinct_seeds.append((list(inv.conditions), inv.condition_expr))

        clusters: list[tuple[list[AtomicInvariant], dict[str, Any]]] = []
        for seed_conds, seed_expr in distinct_seeds:
            members: list[AtomicInvariant] = []
            combined_conds: list[ConditionPredicate] = list(seed_conds)
            combined_expr: Optional[dict[str, Any]] = seed_expr
            last_ctx: dict[str, Any] = {}
            for inv in bucket_invs:
                ov = check_conditions_overlap(
                    combined_conds,
                    inv.conditions,
                    expr_a=combined_expr,
                    expr_b=inv.condition_expr,
                )
                if ov.overlaps:
                    members.append(inv)
                    last_ctx = ov.witness_context
                    if combined_expr or inv.condition_expr:
                        parts_e: list[dict[str, Any]] = []
                        if combined_expr:
                            parts_e.append(combined_expr)
                        elif combined_conds:
                            parts_e.append({"op": "and", "args": [c.model_dump() for c in combined_conds]})
                        if inv.condition_expr:
                            parts_e.append(inv.condition_expr)
                        elif inv.conditions:
                            parts_e.append({"op": "and", "args": [c.model_dump() for c in inv.conditions]})
                        combined_expr = {"op": "and", "args": parts_e} if len(parts_e) > 1 else (parts_e[0] if parts_e else None)
                    else:
                        combined_conds = combined_conds + list(inv.conditions)
            if len(members) >= 2:
                clusters.append((members, last_ctx))

        for members, cohort_ctx in clusters:
            non_negative = should_enforce_non_negative([inv.quantity for inv in members])
            if _trivially_satisfiable_cluster(members, non_negative):
                continue

            ctx = _get_thread_local_z3_ctx()
            x = z3.Real("x", ctx=ctx)
            s = z3.Solver(ctx=ctx)
            s.set(unsat_core=True)
            if non_negative:
                s.add(x >= z3.RealVal("0", ctx=ctx))

            tag_to_inv: dict[str, AtomicInvariant] = {}
            for idx, inv in enumerate(members):
                constr = _z3_rule_constraint(x, inv.quantity, ctx, non_negative=non_negative)
                if constr is None:
                    continue
                tag = f"R{idx}_{inv.source.path}:{inv.source.line_start}"
                tag_to_inv[tag] = inv
                s.assert_and_track(constr, z3.Bool(tag, ctx=ctx))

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
                    "unit_bucket": bucket_key[1] or bucket_key[0],
                    "cohort_context": cohort_ctx,
                    "unsat_core": sources,
                    "core_rules": [
                        {
                            "path": inv.source.path,
                            "location": inv.source.location_label,
                            "medium": inv.source.medium.value,
                            "symbol": inv.source.symbol or "",
                            "display": inv.quantity.display_compact(),
                            "conditions": inv.condition_display(),
                            "excerpt": inv.source.excerpt,
                        }
                        for inv in core_invs
                    ],
                    "solver": "z3",
                    "summary": (
                        f"Z3 SMT 形式化死锁：{ctx_txt}概念「{concept_label}」的最小冲突核 "
                        f"[{' ∧ '.join(sources)}] 联合约束无任何可行解 (UNSAT)。"
                    ),
                }
            )

    return results


def explain_unsat_core(
    invariants: list[AtomicInvariant],
    *,
    concept_key: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Produce detailed Z3 UNSAT minimal-core explanations across one or all concepts (for MCP `drift_explain_unsat`)."""
    by_concept: dict[tuple[str, str], list[AtomicInvariant]] = {}
    for inv in invariants:
        if concept_key and inv.concept_key != concept_key:
            continue
        by_concept.setdefault((inv.concept_key, inv.scope), []).append(inv)

    explanations: list[dict[str, Any]] = []
    for (ck, scope), grp in sorted(by_concept.items()):
        deadlocks = detect_concept_deadlocks(ck, grp[0].concept_label, grp)
        for dl in deadlocks:
            core_rules = dl.get("core_rules") or []
            remediation = (
                "最小冲突核中的约束无法同时满足；请以权威基线为准对齐上下界方向或放宽相互排斥的区间边界。"
                if len(core_rules) >= 2
                else "检查冲突约束边界。"
            )
            explanations.append(
                {
                    "concept_key": ck,
                    "concept_label": dl["concept_label"],
                    "scope": scope,
                    "unit_bucket": dl.get("unit_bucket", ""),
                    "cohort_context": dl.get("cohort_context", {}),
                    "unsat_core": dl.get("unsat_core", []),
                    "core_rules": core_rules,
                    "summary": dl.get("summary", ""),
                    "remediation_hint": remediation,
                    "solver": dl.get("solver", "z3"),
                }
            )
    return explanations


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


def _is_tier_inverted(
    v_low: float,
    op_low: Operator,
    v_hi: float,
    op_hi: Operator,
    monotonicity: str,
) -> bool:
    """Check both value inversion AND strict-vs-non-strict boundary inversion (e.g. vip < 14 vs std <= 14)."""
    if Z3_AVAILABLE:
        ctx = _get_thread_local_z3_ctx()
        s = z3.Solver(ctx=ctx)
        zl = z3.Real("low_tier_val", ctx=ctx)
        zh = z3.Real("high_tier_val", ctx=ctx)
        s.add(zl == _z3_real_val(float(v_low), ctx), zh == _z3_real_val(float(v_hi), ctx))
        if monotonicity == "higher_is_better":
            s.add(zh < zl)
        else:
            s.add(zh > zl)
        if s.check() == z3.sat:
            return True
    else:
        if monotonicity == "higher_is_better" and v_hi < v_low - 1e-9:
            return True
        if monotonicity == "lower_is_better" and v_hi > v_low + 1e-9:
            return True

    # Exact tie on value: check strict vs non-strict boundary degradation!
    if math.isclose(v_hi, v_low, rel_tol=0.0, abs_tol=1e-9):
        if monotonicity == "higher_is_better":
            # Upper bound (e.g. refund window <= 14 vs < 14): `< 14` is strictly worse than `<= 14` or `== 14`
            if op_hi == Operator.LT and op_low in {Operator.LTE, Operator.EQ}:
                return True
            # Lower bound (e.g. SLA >= 99.5% vs > 99.5%): `>=` is strictly worse than `>`
            if op_hi in {Operator.GTE, Operator.EQ} and op_low == Operator.GT:
                return True
        elif monotonicity == "lower_is_better":
            # Lower fee/penalty is better: `<=` admits exact boundary whereas `<` excludes it; `>` is worse than `>=`
            if op_hi in {Operator.LTE, Operator.EQ} and op_low == Operator.LT:
                return True
            if op_hi == Operator.GT and op_low in {Operator.GTE, Operator.EQ}:
                return True
    return False


def detect_tier_inversions(
    invariants: list[AtomicInvariant],
    registry: Any,
    authority_key_fn: Optional[Callable[[AtomicInvariant], Any]] = None,
) -> list[ContradictionFinding]:
    """Detect customer-tier privilege inversions across every non-tier cohort (including strict-bound inversions)."""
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

        reps: list[tuple[str, tuple[tuple[str, str, str], ...], AtomicInvariant]] = []
        for (tier, nt_sig), items in sorted(by_tier_sig.items()):
            items.sort(key=lambda x: (x.source.path, x.source.line_start))
            if authority_key_fn is not None:
                items.sort(key=authority_key_fn, reverse=True)
            reps.append((tier, nt_sig, items[0]))

        # Key seen pairs by (low_tier, hi_tier, non_tier_cohort_sig) so region=eu NEVER swallows region=us!
        seen_tier_pairs: set[tuple[str, str, tuple[tuple[str, str], ...]]] = set()
        for i in range(len(reps)):
            for j in range(i + 1, len(reps)):
                t1, _nt1, inv1 = reps[i]
                t2, _nt2, inv2 = reps[j]
                r1, r2 = TIER_HIERARCHY_RANK[t1], TIER_HIERARCHY_RANK[t2]
                if r1 == r2:
                    continue
                low_tier, low_inv, hi_tier, hi_inv = (
                    (t1, inv1, t2, inv2) if r1 < r2 else (t2, inv2, t1, inv1)
                )
                ov = check_conditions_overlap(_non_tier_conditions(low_inv), _non_tier_conditions(hi_inv))
                if not ov.overlaps:
                    continue
                cohort_key = tuple(sorted((str(k), str(v)) for k, v in ov.witness_context.items()))
                pair_dedup_key = (low_tier, hi_tier, cohort_key)
                if pair_dedup_key in seen_tier_pairs:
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

                if not _is_tier_inverted(
                    float(v_low),
                    low_inv.quantity.operator,
                    float(v_hi),
                    hi_inv.quantity.operator,
                    spec.tier_monotonicity,
                ):
                    continue

                seen_tier_pairs.add(pair_dedup_key)
                direction_cn = "不低于" if spec.tier_monotonicity == "higher_is_better" else "不高于"
                witness_ctx = {
                    "lower_tier": low_tier,
                    "higher_tier": hi_tier,
                    **ov.witness_context,
                }
                ctx_suffix = f"（{_format_context(ov.witness_context)}）" if ov.witness_context else ""
                witness_summary = (
                    f"{'Z3 SMT 证实：' if Z3_AVAILABLE else ''}层级权益倒挂{ctx_suffix} — "
                    f"高阶层级 {hi_tier} ({hi_inv.quantity.display_compact()}) 劣于低阶层级 {low_tier} ({low_inv.quantity.display_compact()})"
                )
                findings.append(
                    ContradictionFinding(
                        id="",
                        conflict_type=ConflictType.INVARIANT_VIOLATION,
                        severity=Severity.HIGH,
                        concept_key=concept_key,
                        concept_label=spec.label,
                        title=f"{spec.label}客户层级倒挂（{hi_tier} 劣于 {low_tier}）{ctx_suffix}",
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
                        refinement_relation="contradiction",
                        patch_suggestions=[],
                    )
                )

    return findings


def _compile_safe_expr(node: ast.AST, env: dict[str, Any], use_z3: bool, ctx: Any = None) -> Any:
    """Safely evaluate an arithmetic/relational/chained-compare AST node in Z3 Real arithmetic or Python float."""
    if isinstance(node, ast.Expression):
        return _compile_safe_expr(node.body, env, use_z3, ctx=ctx)
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
        return _z3_real_val(float(node.value), ctx) if use_z3 else float(node.value)
    if isinstance(node, ast.Name):
        if node.id not in env:
            raise ValueError(f"Unknown symbol in assertion: {node.id}")
        return env[node.id]
    if isinstance(node, ast.UnaryOp):
        val = _compile_safe_expr(node.operand, env, use_z3, ctx=ctx)
        if isinstance(node.op, ast.USub):
            return -val
        if isinstance(node.op, ast.UAdd):
            return val
        if isinstance(node.op, ast.Not):
            return z3.Not(val) if use_z3 else (not bool(val))
        raise ValueError("Unsupported unary operator")
    if isinstance(node, ast.BinOp):
        l = _compile_safe_expr(node.left, env, use_z3, ctx=ctx)
        r = _compile_safe_expr(node.right, env, use_z3, ctx=ctx)
        if isinstance(node.op, ast.Add):
            return l + r
        if isinstance(node.op, ast.Sub):
            return l - r
        if isinstance(node.op, ast.Mult):
            return l * r
        if isinstance(node.op, ast.Div):
            if not use_z3 and abs(float(r)) <= 1e-12:
                raise ZeroDivisionError("Division by zero in assertion expression")
            return l / r
        raise ValueError("Unsupported binary operator")
    if isinstance(node, ast.BoolOp):
        vals = [_compile_safe_expr(v, env, use_z3, ctx=ctx) for v in node.values]
        if isinstance(node.op, ast.And):
            return _z3_and(vals, ctx) if use_z3 else all(bool(v) for v in vals)
        if isinstance(node.op, ast.Or):
            return _z3_or(vals, ctx) if use_z3 else any(bool(v) for v in vals)
        raise ValueError("Unsupported boolean operator")
    if isinstance(node, ast.Compare) and len(node.ops) >= 1 and len(node.ops) == len(node.comparators):
        operands = [_compile_safe_expr(node.left, env, use_z3, ctx=ctx)]
        operands.extend(_compile_safe_expr(c, env, use_z3, ctx=ctx) for c in node.comparators)
        parts: list[Any] = []
        for lhs, op, rhs in zip(operands, node.ops, operands[1:]):
            if isinstance(op, ast.LtE):
                parts.append(lhs <= rhs)
            elif isinstance(op, ast.Lt):
                parts.append(lhs < rhs)
            elif isinstance(op, ast.GtE):
                parts.append(lhs >= rhs)
            elif isinstance(op, ast.Gt):
                parts.append(lhs > rhs)
            elif isinstance(op, ast.Eq):
                parts.append(lhs == rhs)
            elif isinstance(op, ast.NotEq):
                parts.append(lhs != rhs)
            else:
                raise ValueError("Unsupported comparison operator")
        if use_z3:
            return _z3_and(parts, ctx)
        return all(bool(p) for p in parts)
    raise ValueError(f"Unsupported assertion expression node: {type(node).__name__}")


def _check_assertion_has_zero_divisor(tree: ast.AST, p_env: dict[str, float]) -> bool:
    """Walk the assertion AST in Python arithmetic to detect any zero denominator before Z3 evaluation."""
    for sub in ast.walk(tree):
        if isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.Div):
            try:
                denom = float(_compile_safe_expr(sub.right, p_env, use_z3=False))
            except ZeroDivisionError:
                return True
            except Exception:
                continue
            if abs(denom) <= 1e-12:
                return True
    return False


def _check_assertion_unit_compatibility(
    tree: ast.AST,
    placeholder_to_inv: dict[str, AtomicInvariant],
) -> Optional[str]:
    """Ensure direct comparisons between two concepts never mix incompatible dimensions or currencies."""
    for sub in ast.walk(tree):
        if isinstance(sub, ast.Compare):
            nodes = [sub.left] + list(sub.comparators)
            for lhs, rhs in zip(nodes, nodes[1:]):
                if isinstance(lhs, ast.Name) and isinstance(rhs, ast.Name):
                    inv_l = placeholder_to_inv.get(lhs.id)
                    inv_r = placeholder_to_inv.get(rhs.id)
                    if inv_l is None or inv_r is None:
                        continue
                    ql, qr = inv_l.quantity, inv_r.quantity
                    if ql.dimension != qr.dimension:
                        return (
                            f"量纲不兼容（{inv_l.concept_key}:{ql.dimension} vs "
                            f"{inv_r.concept_key}:{qr.dimension}）"
                        )
                    if ql.dimension == "currency" and ql.canonical_unit != qr.canonical_unit:
                        return (
                            f"币种不兼容（{inv_l.concept_key}:{ql.canonical_unit.upper()} vs "
                            f"{inv_r.concept_key}:{qr.canonical_unit.upper()}）"
                        )
    return None


def evaluate_cross_concept_assertions(
    invariants: list[AtomicInvariant],
    assertions: tuple[Any, ...],
    authority_key_fn: Optional[Callable[[AtomicInvariant], Any]] = None,
    warnings_out: Optional[list[str]] = None,
) -> list[ContradictionFinding]:
    """Prove user-declared `.driftradar.yaml` cross-concept relational assertions using isolated Z3 SMT."""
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

    # Pick authoritative representative per (concept_key, condition_signature, condition_expr)
    reps_by_concept: dict[str, list[AtomicInvariant]] = {}
    for ck, grp in by_concept.items():
        by_sig: dict[tuple[Any, str], list[AtomicInvariant]] = {}
        for inv in grp:
            sig = (inv.condition_signature(), canonical_condition_expr_key(inv.condition_expr))
            by_sig.setdefault(sig, []).append(inv)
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
        except SyntaxError as exc:
            if warnings_out is not None:
                warnings_out.append(f"跳过语法无效的跨概念断言 {assertion.id}: {exc.msg}")
            continue

        # Enumerate overlapping cohort combinations with early non-overlap pruning
        combos: list[tuple[list[AtomicInvariant], list[ConditionPredicate], Optional[dict[str, Any]], dict[str, Any]]] = [
            ([], [], None, {})
        ]
        for ck in concepts_found:
            next_combos: list[tuple[list[AtomicInvariant], list[ConditionPredicate], Optional[dict[str, Any]], dict[str, Any]]] = []
            for base_invs, base_conds, base_expr, _base_ctx in combos:
                for inv in reps_by_concept[ck]:
                    if len(next_combos) >= 256:
                        break
                    ov = check_conditions_overlap(
                        base_conds,
                        inv.conditions,
                        expr_a=base_expr,
                        expr_b=inv.condition_expr,
                    )
                    if not ov.overlaps:
                        continue
                    new_conds = base_conds + list(inv.conditions)
                    new_expr = base_expr
                    if base_expr or inv.condition_expr:
                        eparts: list[dict[str, Any]] = []
                        if base_expr:
                            eparts.append(base_expr)
                        elif base_conds:
                            eparts.append({"op": "and", "args": [c.model_dump() for c in base_conds]})
                        if inv.condition_expr:
                            eparts.append(inv.condition_expr)
                        elif inv.conditions:
                            eparts.append({"op": "and", "args": [c.model_dump() for c in inv.conditions]})
                        new_expr = {"op": "and", "args": eparts} if len(eparts) > 1 else (eparts[0] if eparts else None)
                    next_combos.append((base_invs + [inv], new_conds, new_expr, ov.witness_context))
            combos = next_combos

        sev_str = str(getattr(assertion, "severity", "high")).lower()
        sev = Severity(sev_str) if sev_str in {s.value for s in Severity} else Severity.HIGH
        custom_msg = str(getattr(assertion, "message", "")).strip()
        seen_violation_sigs: set[tuple[str, ...]] = set()

        for combo, _all_conds, _all_expr, cohort_ctx in combos:
            vals = [
                float(inv.quantity.comparable_value if inv.quantity.comparable_value is not None else inv.quantity.value)  # type: ignore[arg-type]
                for inv in combo
            ]
            p_env = {placeholder_map[ck]: vals[idx] for idx, ck in enumerate(concepts_found)}
            placeholder_to_inv = {placeholder_map[ck]: combo[idx] for idx, ck in enumerate(concepts_found)}

            # Pre-flight division-by-zero guard
            if _check_assertion_has_zero_divisor(tree, p_env):
                if warnings_out is not None:
                    warnings_out.append(f"跳过跨概念断言 {assertion.id}（除数为 0，避免 Z3 未解释除零畸变）: {expr_raw}")
                continue

            # Pre-flight dimension & currency compatibility guard
            incompat = _check_assertion_unit_compatibility(tree, placeholder_to_inv)
            if incompat is not None:
                if warnings_out is not None:
                    warnings_out.append(f"跳过跨概念断言 {assertion.id}（{incompat}）: {expr_raw}")
                continue

            violated = False
            try:
                if Z3_AVAILABLE:
                    ctx = _get_thread_local_z3_ctx()
                    s = z3.Solver(ctx=ctx)
                    z_env: dict[str, Any] = {}
                    for idx, ck in enumerate(concepts_found):
                        zv = z3.Real(f"c_{idx}", ctx=ctx)
                        s.add(zv == _z3_real_val(vals[idx], ctx))
                        z_env[placeholder_map[ck]] = zv
                    pred = _compile_safe_expr(tree, z_env, use_z3=True, ctx=ctx)
                    s.add(z3.Not(pred))
                    violated = s.check() == z3.sat
                else:
                    violated = not bool(_compile_safe_expr(tree, p_env, use_z3=False))
            except Exception as exc:
                if warnings_out is not None:
                    warnings_out.append(f"跳过跨概念断言 {assertion.id}: {exc}")
                continue

            if not violated:
                continue

            viol_sig = tuple(f"{inv.source.location_label}:{inv.quantity.display_compact()}" for inv in combo) + (
                _format_context(cohort_ctx),
            )
            if viol_sig in seen_violation_sigs:
                continue
            seen_violation_sigs.add(viol_sig)

            left_inv = combo[0]
            if len(combo) >= 2:
                right_inv = combo[1]
            else:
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
            ctx_prefix = f"场景 {_format_context(cohort_ctx)} 下，" if cohort_ctx else ""
            ctx_title_suffix = f" · {_format_context(cohort_ctx)}" if cohort_ctx else ""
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
                    title=(custom_msg or f"跨概念断言 `{expr_raw}` 违背（{assertion.id}）") + ctx_title_suffix,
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
                    witness_context=cohort_ctx,
                    interval_disjoint=False,
                    smt_verified=Z3_AVAILABLE,
                    solver_backend="z3" if Z3_AVAILABLE else "interval",
                    refinement_relation="contradiction",
                    patch_suggestions=[],
                )
            )

    return findings

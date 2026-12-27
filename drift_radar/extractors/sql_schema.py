"""SQL DDL, CHECK-constraint, and migration-sequence extractor powered by sqlglot AST (with regex fallback).

v3.0 upgrades:
  - Dual-bound CHECK range folding (`CHECK (a >= 100 AND a <= 5000)` -> `BETWEEN [100, 5000]`) instead
    of silently dropping the upper bound.
  - Full `BETWEEN a AND b`, `CHECK (NOT P OR Q)` logical implication, and `CASE WHEN ... THEN ... ELSE ... END`.
  - `ALTER TABLE ... ADD CONSTRAINT / DROP CONSTRAINT / ALTER COLUMN ... SET DEFAULT` & `DROP TABLE`.
  - Chronological SQL Migration Sequence Folding (`migrations/0001..0012`, `V1__..V2__`): resolves
    active constraints by table/constraint/column so historical migrations never self-contradict.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, Optional

from drift_radar.concepts import ConceptRegistry, ConceptSpec
from drift_radar.conditions import (
    condition_expr_signature,
    flatten_condition_expr,
    make_and_expr,
    make_atom_expr,
    make_not_expr,
    make_or_expr,
    normalize_code_condition,
)
from drift_radar.extractors.base import BaseExtractor, LineOffsetIndex, rel_posix_path
from drift_radar.models import (
    ArtifactSource,
    AtomicInvariant,
    MediumType,
    NormalizedQuantity,
    Operator,
)
from drift_radar.normalizer import (
    detect_tax_basis,
    detect_temporal_polarity,
    infer_unit_from_identifier,
    make_interval_quantity,
    normalize_boolean,
    normalize_currency,
    normalize_data_size,
    normalize_duration,
    normalize_operator,
    normalize_rate,
    normalize_throughput,
    normalize_version,
)
from drift_radar.redaction import is_sensitive_key, redact_secrets

SQL_VERSION_RE = re.compile(
    r"(?:policy[_\s-]*version|策略版本|制度版本)\s*[:：=]\s*['\"]?(v?\d+(?:\.\d+){1,3})['\"]?",
    re.IGNORECASE,
)
SQL_TABLE_RE = re.compile(
    r"(?:CREATE|ALTER)\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+[`\"']?(?P<table>[A-Za-z0-9_.]+)[`\"']?",
    re.IGNORECASE,
)
SQL_CHECK_BETWEEN_RE = re.compile(
    r"\b(?P<col>[A-Za-z_][A-Za-z0-9_]*)\s+BETWEEN\s+(?P<lo>-?\d+(?:\.\d+)?)\s+AND\s+(?P<hi>-?\d+(?:\.\d+)?)\b",
    re.IGNORECASE,
)
SQL_CHECK_CMP_RE = re.compile(
    r"\b(?P<col>[A-Za-z_][A-Za-z0-9_]*)\s*(?P<op><=|>=|<|>|=|!=|<>)\s*(?P<num>-?\d+(?:\.\d+)?)\b",
    re.IGNORECASE,
)
SQL_DEFAULT_RE = re.compile(
    r"^\s*[`\"']?(?P<col>[A-Za-z_][A-Za-z0-9_]*)[`\"']?\s+[A-Za-z0-9_().,\s]+?\bDEFAULT\s+(?P<val>TRUE|FALSE|'[^']*'|-?\d+(?:\.\d+)?)\b",
    re.IGNORECASE,
)
SQL_DROP_CONSTRAINT_RE = re.compile(
    r"ALTER\s+TABLE\s+[`\"']?(?P<table>[A-Za-z0-9_.]+)[`\"']?\s+DROP\s+CONSTRAINT(?:\s+IF\s+EXISTS)?\s+[`\"']?(?P<cname>[A-Za-z0-9_]+)[`\"']?",
    re.IGNORECASE,
)

# Migration filename version patterns: `0001_init.sql`, `0012-update.sql`, `V1__init.sql`, `V2.1__fix.sql`
_MIGRATION_FLYWAY_RE = re.compile(r"^[Vv](\d+(?:[._]\d+)*)__.+\.sql$")
_MIGRATION_NUMERIC_RE = re.compile(r"^(\d{2,14})[-_].+\.sql$")

# Bounded in-memory cache of folded migration directories keyed by (dir, mtime_sig, registry_sig)
_MIGRATION_DIR_CACHE: dict[tuple[str, tuple[tuple[str, int, int], ...], str], dict[str, list[AtomicInvariant]]] = {}


def parse_migration_version(filename: str) -> Optional[tuple[int, ...]]:
    """Parse a chronological version tuple from migration filenames (`0001_...sql`, `V2__...sql`, `V2.1__...sql`)."""
    m = _MIGRATION_FLYWAY_RE.match(filename)
    if m:
        return tuple(int(part) for part in re.split(r"[._]", m.group(1)))
    m2 = _MIGRATION_NUMERIC_RE.match(filename)
    if m2:
        return (int(m2.group(1)),)
    return None


@dataclass
class _SqlEvent:
    kind: str  # "invariant" | "drop_constraint" | "drop_table"
    table: str
    constraint_name: str = ""
    col: str = ""
    cond_sig: str = ""
    rule_kind: str = ""  # "check" | "default" | "metadata"
    invariant: Optional[AtomicInvariant] = None


def _quantity_for_sql(
    spec: ConceptSpec,
    val: bool | float | str,
    *,
    operator: Operator,
    col: str,
    line: str,
) -> Optional[NormalizedQuantity]:
    ctx = f"{col} {line}"
    if spec.dimension == "version":
        return normalize_version(str(val))
    if spec.dimension == "boolean":
        return normalize_boolean(val if isinstance(val, bool) else str(val), context_text=ctx)
    if not isinstance(val, (int, float)) or isinstance(val, bool):
        return None
    if spec.dimension == "duration":
        unit = infer_unit_from_identifier(col, line, "duration")
        explicit_basis = "business_day" if unit == "工作日" else None
        qty = normalize_duration(
            val,
            unit,
            operator=operator,
            context_text=ctx,
            explicit_basis=explicit_basis,
            raw_value=f"{val:g}",
        )
        pol = detect_temporal_polarity(ctx)
        if pol and not qty.polarity:
            qty.polarity = pol
        return qty
    if spec.dimension == "currency":
        unit = infer_unit_from_identifier(col, line, "currency")
        return normalize_currency(val, unit, operator=operator, context_text=ctx, raw_value=f"{val:g}")
    if spec.dimension == "rate":
        unit = infer_unit_from_identifier(col, line, "rate")
        return normalize_rate(
            val,
            unit,
            operator=operator,
            context_text=ctx,
            explicit_basis=detect_tax_basis(ctx),
            raw_value=f"{val:g}",
        )
    if spec.dimension == "throughput":
        unit = infer_unit_from_identifier(col, line, "throughput")
        return normalize_throughput(val, unit, operator=operator, context_text=ctx, raw_value=f"{val:g} {unit}")
    if spec.dimension == "data_size":
        unit = infer_unit_from_identifier(col, line, "data_size")
        return normalize_data_size(val, unit, operator=operator, context_text=ctx, raw_value=f"{val:g} {unit}")
    if spec.dimension == "count":
        low = col.lower()
        if any(low.endswith(s) for s in ("_qps", "_rps", "_rpm", "_rph", "_rpd")):
            unit = infer_unit_from_identifier(col, line, "throughput")
            return normalize_throughput(val, unit, operator=operator, context_text=ctx, raw_value=f"{val:g} {unit}")
        return NormalizedQuantity(
            raw_value=f"{val:g}",
            value=float(val),
            canonical_unit="count",
            dimension="count",
            comparable_value=float(val),
            operator=operator,
        )
    return None


def _find_line_for_token(lines: list[str], col: str, val_token: str, *, prefer_keyword: str = "") -> int:
    col_l = col.lower()
    val_l = val_token.lower()
    kw_l = prefer_keyword.lower()
    for idx, line in enumerate(lines, start=1):
        low = line.lower()
        if col_l in low and val_l in low and (not kw_l or kw_l in low):
            return idx
    for idx, line in enumerate(lines, start=1):
        low = line.lower()
        if col_l in low and val_l in low:
            return idx
    for idx, line in enumerate(lines, start=1):
        if col_l in line.lower():
            return idx
    return 1


def _sqlglot_literal(node) -> Optional[bool | float | str]:
    import sqlglot.expressions as exp

    if isinstance(node, exp.Boolean):
        return bool(node.this)
    if isinstance(node, exp.Literal):
        if node.is_string:
            return str(node.this)
        try:
            return float(node.this)
        except ValueError:
            return str(node.this)
    if isinstance(node, exp.Neg) and isinstance(node.this, exp.Literal):
        try:
            return -float(node.this.this)
        except ValueError:
            return None
    return None


def _fold_sql_events(events: list[_SqlEvent]) -> list[AtomicInvariant]:
    """Replay SQL DDL events chronologically, replacing dropped/superseded table constraints & defaults."""
    active: list[_SqlEvent] = []
    metadata_invs: list[AtomicInvariant] = []

    for ev in events:
        if ev.kind == "invariant" and ev.rule_kind == "metadata" and ev.invariant is not None:
            metadata_invs.append(ev.invariant)
            continue

        t_low = ev.table.lower()
        if ev.kind == "drop_table":
            active = [a for a in active if a.table.lower() != t_low]
            continue

        if ev.kind == "drop_constraint":
            c_low = ev.constraint_name.lower()
            if c_low:
                active = [
                    a for a in active
                    if not (a.table.lower() == t_low and a.constraint_name.lower() == c_low)
                ]
            continue

        if ev.kind == "invariant" and ev.invariant is not None:
            c_low = ev.constraint_name.lower()
            col_low = ev.col.lower()
            superseded_paths: list[str] = []
            next_active: list[_SqlEvent] = []
            for old in active:
                same_table = old.table.lower() == t_low
                same_constraint = bool(c_low and old.constraint_name and old.constraint_name.lower() == c_low)
                same_col_slot = (
                    same_table
                    and old.col.lower() == col_low
                    and old.cond_sig == ev.cond_sig
                    and old.rule_kind == ev.rule_kind
                )
                if same_table and (same_constraint or same_col_slot):
                    if old.invariant is not None and old.invariant.source.path != ev.invariant.source.path:
                        superseded_paths.append(old.invariant.source.path)
                    continue
                next_active.append(old)
            if superseded_paths:
                note = f"迁移折叠生效版本 (覆盖 {', '.join(sorted(set(superseded_paths)))})"
                ev.invariant.notes = f"{ev.invariant.notes}; {note}" if ev.invariant.notes else note
            next_active.append(ev)
            active = next_active

    return metadata_invs + [a.invariant for a in active if a.invariant is not None]


def _sql_lit_pattern(val: Any) -> str:
    if isinstance(val, bool):
        return r"(?:TRUE|FALSE|1|0)(?![A-Za-z0-9_])"
    if isinstance(val, (int, float)):
        fval = float(val)
        if abs(fval - round(fval)) < 1e-9:
            return rf"(?<!\d){int(round(fval))}(?:\.0+)?(?![0-9.])"
        s = f"{fval:g}"
        return rf"(?<!\d){re.escape(s)}0*(?![0-9.])"
    return rf"['\"]?{re.escape(str(val))}['\"]?"


def _find_sql_span(
    raw_text_exact: str,
    line_index: LineOffsetIndex,
    lineno: int,
    col_name: str,
    val: Any,
    kind: str,
    hi_val: Any = None,
) -> Optional[tuple[int, int]]:
    """Locate the exact `(start_char, end_char)` span in `raw_text_exact` for a SQL CHECK/DEFAULT rule."""
    if not raw_text_exact or lineno < 1 or lineno > len(line_index._lines):
        return None
    line_off = line_index.char_offset_from_line_byte_col(lineno, 0)
    line_str = line_index._lines[lineno - 1].rstrip("\r\n")
    col_pat = rf"[`\"']?{re.escape(col_name)}[`\"']?"
    val_pat = _sql_lit_pattern(val)

    patterns: list[str] = []
    if kind == "check_cmp":
        patterns = [
            rf"(?<![A-Za-z0-9_]){col_pat}\s*(?:<=|>=|<>|!=|=|<|>)\s*{val_pat}",
            rf"{val_pat}\s*(?:<=|>=|<>|!=|=|<|>)\s*{col_pat}(?![A-Za-z0-9_])",
        ]
    elif kind == "check_between" and hi_val is not None:
        hi_pat = _sql_lit_pattern(hi_val)
        patterns = [
            rf"(?<![A-Za-z0-9_]){col_pat}\s+BETWEEN\s+{val_pat}\s+AND\s+{hi_pat}",
            rf"(?<![A-Za-z0-9_]){col_pat}\s*(?:>=|>)\s*{val_pat}\s+AND\s+{col_pat}\s*(?:<=|<)\s*{hi_pat}",
            rf"(?<![A-Za-z0-9_]){col_pat}\s*(?:<=|<)\s*{hi_pat}\s+AND\s+{col_pat}\s*(?:>=|>)\s*{val_pat}",
        ]
    elif kind == "default":
        patterns = [
            rf"\bDEFAULT\s+{val_pat}",
        ]

    for pat in patterns:
        m = re.search(pat, line_str, re.IGNORECASE)
        if m:
            return (line_off + m.start(), line_off + m.end())
    # Multi-line fallback near `line_off`
    window_start = max(0, line_off - 120)
    window_end = min(len(raw_text_exact), line_off + len(line_str) + 240)
    window = raw_text_exact[window_start:window_end]
    for pat in patterns:
        m = re.search(pat, window, re.IGNORECASE | re.DOTALL)
        if m:
            return (window_start + m.start(), window_start + m.end())
    return None


def _extract_file_events(
    path: Path,
    root_dir: Path,
    registry: ConceptRegistry,
) -> list[_SqlEvent]:
    raw_bytes = path.read_bytes()
    raw_text_exact = raw_bytes.decode("utf-8", errors="replace")
    line_index = LineOffsetIndex(raw_text_exact)
    raw_text = raw_text_exact.removeprefix("\ufeff")
    lines = raw_text.splitlines()
    rel_path = rel_posix_path(path, root_dir)

    doc_version: Optional[str] = None
    events: list[_SqlEvent] = []

    for lineno, raw_line in enumerate(lines, start=1):
        vm = SQL_VERSION_RE.search(raw_line)
        if vm and doc_version is None:
            doc_version = vm.group(1)
            ver_spec = registry.get("policy.version")
            ver_qty = normalize_version(doc_version)
            if ver_spec and ver_qty:
                l_off = line_index.char_offset_from_line_byte_col(lineno, 0)
                l_exact = line_index._lines[lineno - 1].rstrip("\r\n")
                vm_exact = SQL_VERSION_RE.search(l_exact)
                ver_span = (l_off + vm_exact.start(), l_off + vm_exact.end()) if vm_exact else None
                events.append(
                    _SqlEvent(
                        kind="invariant",
                        table="",
                        rule_kind="metadata",
                        invariant=AtomicInvariant(
                            concept_key=ver_spec.key,
                            concept_label=ver_spec.label,
                            quantity=ver_qty,
                            source=ArtifactSource(
                                path=rel_path,
                                medium=MediumType.CODE,
                                line_start=lineno,
                                line_end=lineno,
                                symbol="sql.header.version",
                                excerpt=redact_secrets(raw_line.strip())[:240],
                                doc_version=doc_version,
                                span=ver_span,
                            ),
                            extraction_method="sql_metadata",
                        ),
                    )
                )

    ast_events = _extract_events_with_sqlglot(raw_text, raw_text_exact, line_index, lines, rel_path, doc_version, registry)
    if ast_events is not None:
        events.extend(ast_events)
        return events

    events.extend(_extract_events_regex_fallback(raw_text_exact, line_index, lines, rel_path, doc_version, registry))
    return events


def _extract_events_with_sqlglot(
    raw_text: str,
    raw_text_exact: str,
    line_index: LineOffsetIndex,
    lines: list[str],
    rel_path: str,
    doc_version: Optional[str],
    registry: ConceptRegistry,
) -> Optional[list[_SqlEvent]]:
    try:
        import sqlglot
        import sqlglot.expressions as exp
    except ImportError:
        return None

    try:
        statements = sqlglot.parse(raw_text)
    except Exception:
        return None

    op_map: dict[type, Operator] = {
        exp.LTE: Operator.LTE,
        exp.LT: Operator.LT,
        exp.GTE: Operator.GTE,
        exp.GT: Operator.GT,
        exp.EQ: Operator.EQ,
        exp.NEQ: Operator.NEQ,
    }
    flip_map: dict[Operator, Operator] = {
        Operator.LTE: Operator.GTE,
        Operator.LT: Operator.GT,
        Operator.GTE: Operator.LTE,
        Operator.GT: Operator.LT,
        Operator.EQ: Operator.EQ,
        Operator.NEQ: Operator.NEQ,
    }

    events: list[_SqlEvent] = []
    seen_in_stmt: set[tuple[int, str, str, str, str]] = set()

    def _unwrap_paren(node):
        while isinstance(node, exp.Paren) and node.this is not None:
            node = node.this
        return node

    def _split_and_terms(expr_node) -> list[Any]:
        node = _unwrap_paren(expr_node)
        if isinstance(node, exp.And):
            return _split_and_terms(node.this) + _split_and_terms(node.expression)
        return [node]

    def _split_or_terms(expr_node) -> list[Any]:
        node = _unwrap_paren(expr_node)
        if isinstance(node, exp.Or):
            return _split_or_terms(node.this) + _split_or_terms(node.expression)
        return [node]

    def _extract_sql_cond_expr(node, *, negated: bool = False) -> Optional[dict[str, Any]]:
        """Parse a pure scoping predicate (tier/region/phase/order_amount) from a SQL expression."""
        node = _unwrap_paren(node)
        if isinstance(node, exp.Not) and node.this is not None:
            return _extract_sql_cond_expr(node.this, negated=not negated)
        if isinstance(node, exp.And):
            l_e = _extract_sql_cond_expr(node.this, negated=False)
            r_e = _extract_sql_cond_expr(node.expression, negated=False)
            if l_e is None or r_e is None:
                return None
            inner = make_and_expr([l_e, r_e])
            return make_not_expr(inner) if negated else inner
        if isinstance(node, exp.Or):
            l_e = _extract_sql_cond_expr(node.this, negated=False)
            r_e = _extract_sql_cond_expr(node.expression, negated=False)
            if l_e is None or r_e is None:
                return None
            inner = make_or_expr([l_e, r_e])
            return make_not_expr(inner) if negated else inner
        if isinstance(node, exp.In) and isinstance(node.this, exp.Column):
            col_name = node.this.name
            if registry.match_code_identifier(col_name) is not None:
                return None
            vals = [_sqlglot_literal(e) for e in node.expressions]
            vals = [v for v in vals if v is not None]
            if vals:
                p = normalize_code_condition(col_name, "in", vals, negated=negated)
                return make_atom_expr(p) if p else None
            return None
        op = op_map.get(type(node))
        if op is None:
            return None
        left = node.this
        right = node.expression
        col_name = None
        lit_val = None
        eff_op = op
        if isinstance(left, exp.Column):
            col_name = left.name
            lit_val = _sqlglot_literal(right)
        elif isinstance(right, exp.Column):
            col_name = right.name
            lit_val = _sqlglot_literal(left)
            eff_op = flip_map.get(op, op)
        if not col_name or lit_val is None:
            return None
        if registry.match_code_identifier(col_name) is not None:
            return None
        p = normalize_code_condition(col_name, eff_op.value, lit_val, negated=negated)
        return make_atom_expr(p) if p else None

    def _emit_inv(
        *,
        table_name: str,
        constraint_name: str,
        col_name: str,
        spec: ConceptSpec,
        qty: NormalizedQuantity,
        cond_expr: Optional[dict[str, Any]],
        lineno: int,
        excerpt: str,
        method: str,
        rule_kind: str,
        confidence: float = 0.96,
        span: Optional[tuple[int, int]] = None,
    ) -> None:
        cond_sig = condition_expr_signature(cond_expr)
        sig = (lineno, table_name.lower(), spec.key, cond_sig, qty.operator.value)
        if sig in seen_in_stmt:
            return
        seen_in_stmt.add(sig)
        sym = f"{table_name}.CHECK({constraint_name or col_name})" if rule_kind == "check" else f"{table_name}.{col_name}"
        inv = AtomicInvariant(
            concept_key=spec.key,
            concept_label=spec.label,
            conditions=flatten_condition_expr(cond_expr),
            condition_expr=cond_expr,
            quantity=qty,
            source=ArtifactSource(
                path=rel_path,
                medium=MediumType.CODE,
                line_start=lineno,
                line_end=lineno,
                symbol=sym,
                excerpt=redact_secrets(excerpt)[:240],
                doc_version=doc_version,
                span=span,
            ),
            extraction_method=method,
            confidence=confidence,
        )
        events.append(
            _SqlEvent(
                kind="invariant",
                table=table_name,
                constraint_name=constraint_name,
                col=col_name,
                cond_sig=cond_sig,
                rule_kind=rule_kind,
                invariant=inv,
            )
        )

    def _extract_check_expr(
        check_expr,
        table_name: str,
        *,
        constraint_name: str = "",
        outer_expr: Optional[dict[str, Any]] = None,
    ) -> None:
        node = _unwrap_paren(check_expr)

        # 1. `CASE WHEN cond THEN rule ... ELSE default_rule END`
        if isinstance(node, exp.Case):
            prior_negs: list[Optional[dict[str, Any]]] = []
            for if_branch in node.args.get("ifs", []):
                cond_node = if_branch.this
                then_node = if_branch.args.get("true")
                c_expr = _extract_sql_cond_expr(cond_node, negated=False)
                branch_expr = make_and_expr([outer_expr, *prior_negs, c_expr])
                if then_node is not None:
                    _extract_check_expr(
                        then_node,
                        table_name,
                        constraint_name=constraint_name,
                        outer_expr=branch_expr,
                    )
                if c_expr is not None:
                    prior_negs.append(make_not_expr(c_expr))
            default_node = node.args.get("default")
            if default_node is not None:
                else_expr = make_and_expr([outer_expr, *prior_negs])
                _extract_check_expr(
                    default_node,
                    table_name,
                    constraint_name=constraint_name,
                    outer_expr=else_expr,
                )
            return

        # 2. Logical implication `NOT P OR Q` / `tier != 'vip' OR refund_window_days <= 30`
        if isinstance(node, exp.Or):
            disjuncts = _split_or_terms(node)
            guard_exprs: list[dict[str, Any]] = []
            rule_nodes: list[Any] = []
            for d in disjuncts:
                g_expr = _extract_sql_cond_expr(d, negated=False)
                if g_expr is not None:
                    guard_exprs.append(g_expr)
                else:
                    rule_nodes.append(d)
            if guard_exprs and len(rule_nodes) == 1:
                # Classical implication: (G1 OR G2 OR ... OR Q)  <=>  (NOT G1 AND NOT G2 ...) => Q
                neg_guards = [make_not_expr(g) for g in guard_exprs]
                implied_expr = make_and_expr([outer_expr, *neg_guards])
                _extract_check_expr(
                    rule_nodes[0],
                    table_name,
                    constraint_name=constraint_name,
                    outer_expr=implied_expr,
                )
            return

        # 3. Conjunction `cond AND rule1 AND rule2` (also handles `BETWEEN` and dual-bound ranges)
        terms = _split_and_terms(node)
        cond_exprs: list[Optional[dict[str, Any]]] = [outer_expr]
        rule_bounds_by_col: dict[str, list[tuple[Operator, float | bool | str]]] = defaultdict(list)
        between_rules: list[tuple[str, float, float]] = []

        for term in terms:
            term = _unwrap_paren(term)
            if isinstance(term, exp.Case) or isinstance(term, exp.Or):
                # Defer nested CASE / OR implications after collecting sibling scoping predicates
                continue
            if isinstance(term, exp.Between) and isinstance(term.this, exp.Column):
                col_name = term.this.name
                lo_lit = _sqlglot_literal(term.args.get("low"))
                hi_lit = _sqlglot_literal(term.args.get("high"))
                if isinstance(lo_lit, (int, float)) and isinstance(hi_lit, (int, float)) and not isinstance(lo_lit, bool) and not isinstance(hi_lit, bool):
                    between_rules.append((col_name, float(lo_lit), float(hi_lit)))
                continue

            # Check if pure scoping predicate first
            c_expr = _extract_sql_cond_expr(term, negated=False)
            if c_expr is not None:
                cond_exprs.append(c_expr)
                continue

            op = op_map.get(type(term))
            if op is None:
                continue
            left = term.this
            right = term.expression
            col_name = None
            lit_val = None
            eff_op = op
            if isinstance(left, exp.Column):
                col_name = left.name
                lit_val = _sqlglot_literal(right)
            elif isinstance(right, exp.Column):
                col_name = right.name
                lit_val = _sqlglot_literal(left)
                eff_op = flip_map.get(op, op)
            if col_name and lit_val is not None:
                rule_bounds_by_col[col_name].append((eff_op, lit_val))

        combined_expr = make_and_expr(cond_exprs)

        # Process any nested CASE / OR terms under the sibling scoping predicates
        for term in terms:
            term = _unwrap_paren(term)
            if isinstance(term, (exp.Case, exp.Or)):
                _extract_check_expr(term, table_name, constraint_name=constraint_name, outer_expr=combined_expr)

        # Emit explicit `BETWEEN lo AND hi` rules
        for col_name, lo_f, hi_f in between_rules:
            if is_sensitive_key(col_name):
                continue
            spec = registry.match_code_identifier(col_name)
            if spec is None or lo_f > hi_f:
                continue
            lineno = _find_line_for_token(lines, col_name, f"{lo_f:g}", prefer_keyword="between")
            excerpt = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else check_expr.sql()
            q_lo = _quantity_for_sql(spec, lo_f, operator=Operator.GTE, col=col_name, line=excerpt)
            q_hi = _quantity_for_sql(spec, hi_f, operator=Operator.LTE, col=col_name, line=excerpt)
            if q_lo and q_hi:
                iv_q = make_interval_quantity(q_lo, q_hi, lower_inclusive=True, upper_inclusive=True)
                if iv_q:
                    _emit_inv(
                        table_name=table_name,
                        constraint_name=constraint_name,
                        col_name=col_name,
                        spec=spec,
                        qty=iv_q,
                        cond_expr=combined_expr,
                        lineno=lineno,
                        excerpt=excerpt,
                        method="sql_check",
                        rule_kind="check",
                        span=_find_sql_span(raw_text_exact, line_index, lineno, col_name, lo_f, "check_between", hi_val=hi_f),
                    )

        # Emit per-column comparison rules, folding `col >= lo AND col <= hi` into a single interval!
        for col_name, bounds in rule_bounds_by_col.items():
            if is_sensitive_key(col_name):
                continue
            spec = registry.match_code_identifier(col_name)
            if spec is None:
                continue
            filtered = [
                (bop, bval)
                for bop, bval in bounds
                if not (isinstance(bval, (int, float)) and not isinstance(bval, bool) and bval <= 0.0 and bop in {Operator.GTE, Operator.GT})
            ]
            if not filtered:
                continue

            lowers = [(bop, bval) for bop, bval in filtered if bop in {Operator.GTE, Operator.GT} and isinstance(bval, (int, float)) and not isinstance(bval, bool)]
            uppers = [(bop, bval) for bop, bval in filtered if bop in {Operator.LTE, Operator.LT} and isinstance(bval, (int, float)) and not isinstance(bval, bool)]

            if len(lowers) == 1 and len(uppers) == 1:
                lo_op, lo_v = lowers[0]
                hi_op, hi_v = uppers[0]
                lineno = _find_line_for_token(lines, col_name, f"{hi_v:g}", prefer_keyword="check")
                excerpt = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else check_expr.sql()
                q_lo = _quantity_for_sql(spec, lo_v, operator=lo_op, col=col_name, line=excerpt)
                q_hi = _quantity_for_sql(spec, hi_v, operator=hi_op, col=col_name, line=excerpt)
                if q_lo and q_hi:
                    iv_q = make_interval_quantity(
                        q_lo,
                        q_hi,
                        lower_inclusive=(lo_op == Operator.GTE),
                        upper_inclusive=(hi_op == Operator.LTE),
                    )
                    if iv_q:
                        _emit_inv(
                            table_name=table_name,
                            constraint_name=constraint_name,
                            col_name=col_name,
                            spec=spec,
                            qty=iv_q,
                            cond_expr=combined_expr,
                            lineno=lineno,
                            excerpt=excerpt,
                            method="sql_check",
                            rule_kind="check",
                            span=_find_sql_span(raw_text_exact, line_index, lineno, col_name, lo_v, "check_between", hi_val=hi_v),
                        )
                        continue

            for eff_op, lit_val in filtered:
                val_token = f"{lit_val:g}" if isinstance(lit_val, float) else str(lit_val)
                lineno = _find_line_for_token(lines, col_name, val_token, prefer_keyword="check")
                excerpt = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else check_expr.sql()
                qty = _quantity_for_sql(spec, lit_val, operator=eff_op, col=col_name, line=excerpt)
                if qty is None:
                    continue
                _emit_inv(
                    table_name=table_name,
                    constraint_name=constraint_name,
                    col_name=col_name,
                    spec=spec,
                    qty=qty,
                    cond_expr=combined_expr,
                    lineno=lineno,
                    excerpt=excerpt,
                    method="sql_check",
                    rule_kind="check",
                    span=_find_sql_span(raw_text_exact, line_index, lineno, col_name, lit_val, "check_cmp"),
                )

    def _handle_constraint_node(c_node, table_name: str, default_cname: str = "") -> None:
        if isinstance(c_node, exp.Constraint):
            cname = c_node.name or default_cname
            for sub in c_node.expressions:
                if isinstance(sub, (exp.Check, exp.CheckColumnConstraint)) and sub.this is not None:
                    _extract_check_expr(sub.this, table_name, constraint_name=cname)
        elif isinstance(c_node, (exp.Check, exp.CheckColumnConstraint)) and c_node.this is not None:
            _extract_check_expr(c_node.this, table_name, constraint_name=default_cname)

    parsed_any = False
    for stmt in statements:
        if stmt is None:
            continue
        parsed_any = True

        # Top-level `DROP TABLE t;`
        if isinstance(stmt, exp.Drop):
            kind_str = str(stmt.args.get("kind") or "").upper()
            if kind_str == "TABLE":
                tbls = stmt.args.get("tables") or ([stmt.this] if stmt.this is not None else [])
                for t in tbls:
                    tname = getattr(t, "name", "")
                    if tname:
                        events.append(_SqlEvent(kind="drop_table", table=tname))
            continue

        # `ALTER TABLE t DROP CONSTRAINT c` / `ADD CONSTRAINT c CHECK (...)` / `ALTER COLUMN col SET DEFAULT ...`
        if isinstance(stmt, exp.Alter):
            table_name = stmt.this.name if isinstance(stmt.this, exp.Table) else "schema"
            for action in stmt.args.get("actions", []):
                if isinstance(action, exp.Drop):
                    kind_str = str(action.args.get("kind") or "").upper()
                    if kind_str == "CONSTRAINT":
                        targets = action.args.get("tables") or ([action.this] if action.this is not None else [])
                        for tgt in targets:
                            cname = getattr(tgt, "name", "")
                            if cname:
                                events.append(_SqlEvent(kind="drop_constraint", table=table_name, constraint_name=cname))
                elif isinstance(action, exp.AddConstraint):
                    for c_expr in action.expressions:
                        _handle_constraint_node(c_expr, table_name)
                elif isinstance(action, exp.AlterColumn):
                    col_name = action.name
                    def_node = action.args.get("default")
                    if col_name and def_node is not None and not is_sensitive_key(col_name):
                        spec = registry.match_code_identifier(col_name)
                        lit_val = _sqlglot_literal(def_node)
                        if spec is not None and lit_val is not None:
                            val_token = f"{lit_val:g}" if isinstance(lit_val, float) else str(lit_val)
                            lineno = _find_line_for_token(lines, col_name, val_token, prefer_keyword="default")
                            excerpt = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else action.sql()
                            qty = _quantity_for_sql(spec, lit_val, operator=spec.default_operator, col=col_name, line=excerpt)
                            if qty is not None:
                                _emit_inv(
                                    table_name=table_name,
                                    constraint_name="",
                                    col_name=col_name,
                                    spec=spec,
                                    qty=qty,
                                    cond_expr=None,
                                    lineno=lineno,
                                    excerpt=excerpt,
                                    method="sql_default",
                                    rule_kind="default",
                                    confidence=0.93,
                                    span=_find_sql_span(raw_text_exact, line_index, lineno, col_name, lit_val, "default"),
                                )
            continue

        if not isinstance(stmt, exp.Create):
            continue

        schema_node = stmt.this
        table_name = "schema"
        if isinstance(schema_node, exp.Schema):
            if isinstance(schema_node.this, exp.Table):
                table_name = schema_node.this.name or "schema"
            # Walk schema expressions in order: ColumnDef, Constraint, Check/CheckColumnConstraint
            for elem in schema_node.expressions:
                if isinstance(elem, exp.ColumnDef):
                    col_name = elem.name
                    for constraint in elem.constraints:
                        cname = constraint.name or ""
                        kind = constraint.kind
                        if isinstance(kind, (exp.Check, exp.CheckColumnConstraint)) and kind.this is not None:
                            _extract_check_expr(kind.this, table_name, constraint_name=cname)
                        elif isinstance(kind, exp.DefaultColumnConstraint) and kind.this is not None:
                            if is_sensitive_key(col_name):
                                continue
                            spec = registry.match_code_identifier(col_name)
                            if spec is None:
                                continue
                            lit_val = _sqlglot_literal(kind.this)
                            if lit_val is None:
                                continue
                            val_token = f"{lit_val:g}" if isinstance(lit_val, float) else str(lit_val)
                            lineno = _find_line_for_token(lines, col_name, val_token, prefer_keyword="default")
                            excerpt = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else elem.sql()
                            qty = _quantity_for_sql(
                                spec, lit_val, operator=spec.default_operator, col=col_name, line=excerpt
                            )
                            if qty is not None:
                                _emit_inv(
                                    table_name=table_name,
                                    constraint_name=cname,
                                    col_name=col_name,
                                    spec=spec,
                                    qty=qty,
                                    cond_expr=None,
                                    lineno=lineno,
                                    excerpt=excerpt,
                                    method="sql_default",
                                    rule_kind="default",
                                    confidence=0.92,
                                    span=_find_sql_span(raw_text_exact, line_index, lineno, col_name, lit_val, "default"),
                                )
                elif isinstance(elem, (exp.Constraint, exp.Check, exp.CheckColumnConstraint)):
                    _handle_constraint_node(elem, table_name)

    return events if parsed_any else None


def _extract_events_regex_fallback(
    raw_text_exact: str,
    line_index: LineOffsetIndex,
    lines: list[str],
    rel_path: str,
    doc_version: Optional[str],
    registry: ConceptRegistry,
) -> list[_SqlEvent]:
    current_table = "schema"
    events: list[_SqlEvent] = []
    seen_line_keys: set[tuple[int, str, str]] = set()

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("--"):
            continue
        line_off = line_index.char_offset_from_line_byte_col(lineno, 0)
        bom_shift = 1 if (lineno == 1 and raw_text_exact.startswith("\ufeff")) else 0

        dm_drop = SQL_DROP_CONSTRAINT_RE.search(raw_line)
        if dm_drop:
            events.append(
                _SqlEvent(kind="drop_constraint", table=dm_drop.group("table"), constraint_name=dm_drop.group("cname"))
            )
            continue

        tm = SQL_TABLE_RE.search(raw_line)
        if tm:
            current_table = tm.group("table")

        if "check" in raw_line.lower():
            for bm in SQL_CHECK_BETWEEN_RE.finditer(raw_line):
                col = bm.group("col")
                spec = registry.match_code_identifier(col)
                if spec is None:
                    continue
                lo_f, hi_f = float(bm.group("lo")), float(bm.group("hi"))
                q_lo = _quantity_for_sql(spec, lo_f, operator=Operator.GTE, col=col, line=raw_line)
                q_hi = _quantity_for_sql(spec, hi_f, operator=Operator.LTE, col=col, line=raw_line)
                if q_lo and q_hi:
                    iv_q = make_interval_quantity(q_lo, q_hi, lower_inclusive=True, upper_inclusive=True)
                    if iv_q and (lineno, spec.key, "between") not in seen_line_keys:
                        seen_line_keys.add((lineno, spec.key, "between"))
                        events.append(
                            _SqlEvent(
                                kind="invariant",
                                table=current_table,
                                col=col,
                                rule_kind="check",
                                invariant=AtomicInvariant(
                                    concept_key=spec.key,
                                    concept_label=spec.label,
                                    quantity=iv_q,
                                    source=ArtifactSource(
                                        path=rel_path,
                                        medium=MediumType.CODE,
                                        line_start=lineno,
                                        line_end=lineno,
                                        symbol=f"{current_table}.CHECK({col})",
                                        excerpt=redact_secrets(stripped)[:240],
                                        doc_version=doc_version,
                                        span=(line_off + bom_shift + bm.start(), line_off + bom_shift + bm.end()),
                                    ),
                                    extraction_method="sql_check",
                                    confidence=0.95,
                                ),
                            )
                        )
            for cm in SQL_CHECK_CMP_RE.finditer(raw_line):
                col = cm.group("col")
                spec = registry.match_code_identifier(col)
                if spec is None:
                    continue
                op_raw = cm.group("op")
                if op_raw == "=":
                    op_raw = "=="
                elif op_raw == "<>":
                    op_raw = "!="
                op = normalize_operator(op_raw, default=spec.default_operator)
                num = float(cm.group("num"))
                if num <= 0.0 and op in {Operator.GTE, Operator.GT}:
                    continue
                qty = _quantity_for_sql(spec, num, operator=op, col=col, line=raw_line)
                if qty is not None and (lineno, spec.key, op.value) not in seen_line_keys:
                    seen_line_keys.add((lineno, spec.key, op.value))
                    events.append(
                        _SqlEvent(
                            kind="invariant",
                            table=current_table,
                            col=col,
                            rule_kind="check",
                            invariant=AtomicInvariant(
                                concept_key=spec.key,
                                concept_label=spec.label,
                                quantity=qty,
                                source=ArtifactSource(
                                    path=rel_path,
                                    medium=MediumType.CODE,
                                    line_start=lineno,
                                    line_end=lineno,
                                    symbol=f"{current_table}.CHECK({col})",
                                    excerpt=redact_secrets(stripped)[:240],
                                    doc_version=doc_version,
                                    span=(line_off + bom_shift + cm.start(), line_off + bom_shift + cm.end()),
                                ),
                                extraction_method="sql_check",
                                confidence=0.95,
                            ),
                        )
                    )

        dm = SQL_DEFAULT_RE.match(raw_line)
        if dm:
            col = dm.group("col")
            spec = registry.match_code_identifier(col)
            if spec is None or (lineno, spec.key, "default") in seen_line_keys:
                continue
            raw_val = dm.group("val").strip()
            parsed: bool | float | str
            if raw_val.upper() == "TRUE":
                parsed = True
            elif raw_val.upper() == "FALSE":
                parsed = False
            elif raw_val.startswith("'") and raw_val.endswith("'"):
                parsed = raw_val[1:-1]
            else:
                parsed = float(raw_val)
            qty = _quantity_for_sql(spec, parsed, operator=spec.default_operator, col=col, line=raw_line)
            if qty is not None:
                seen_line_keys.add((lineno, spec.key, "default"))
                def_span = _find_sql_span(raw_text_exact, line_index, lineno, col, parsed, "default") or (
                    line_off + bom_shift + dm.start("val"),
                    line_off + bom_shift + dm.end("val"),
                )
                events.append(
                    _SqlEvent(
                        kind="invariant",
                        table=current_table,
                        col=col,
                        rule_kind="default",
                        invariant=AtomicInvariant(
                            concept_key=spec.key,
                            concept_label=spec.label,
                            quantity=qty,
                            source=ArtifactSource(
                                path=rel_path,
                                medium=MediumType.CODE,
                                line_start=lineno,
                                line_end=lineno,
                                symbol=f"{current_table}.{col}",
                                excerpt=redact_secrets(stripped)[:240],
                                doc_version=doc_version,
                                span=def_span,
                            ),
                            extraction_method="sql_default",
                            confidence=0.9,
                        ),
                    )
                )

    return events


def fold_sql_migrations(
    migration_files: list[Path],
    root_dir: Path,
    registry: ConceptRegistry,
) -> list[AtomicInvariant]:
    """Chronologically fold a sequence of SQL migration files (`0001..0012` / `V1__..V2__`) to active head constraints."""
    ordered = sorted(
        migration_files,
        key=lambda p: (parse_migration_version(p.name) or (0,), p.name.lower()),
    )
    all_events: list[_SqlEvent] = []
    for fp in ordered:
        all_events.extend(_extract_file_events(fp, root_dir, registry))
    return _fold_sql_events(all_events)


class SQLSchemaExtractor(BaseExtractor):
    """Extract business thresholds and defaults from SQL DDL CHECK constraints, ALTERs, and migration sequences."""

    medium = MediumType.CODE
    supported_extensions = (".sql",)

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        rel_path = rel_posix_path(path, root_dir)

        # Automatic migration sequence folding when `path` is part of a multi-file migration directory
        if parse_migration_version(path.name) is not None and path.parent.is_dir():
            siblings = [
                p
                for p in path.parent.iterdir()
                if p.is_file() and p.suffix.lower() == ".sql" and parse_migration_version(p.name) is not None
            ]
            if len(siblings) >= 2:
                siblings.sort(key=lambda p: (parse_migration_version(p.name) or (0,), p.name.lower()))
                dir_sig = tuple((p.name, p.stat().st_size, p.stat().st_mtime_ns) for p in siblings)
                reg_sig = ",".join(sorted(s.key for s in registry.all_specs()))
                cache_key = (str(path.parent.resolve()), dir_sig, reg_sig)
                by_file = _MIGRATION_DIR_CACHE.get(cache_key)
                if by_file is None:
                    folded = fold_sql_migrations(siblings, root_dir, registry)
                    by_file = defaultdict(list)
                    for inv in folded:
                        by_file[inv.source.path].append(inv)
                    if len(_MIGRATION_DIR_CACHE) > 64:
                        _MIGRATION_DIR_CACHE.clear()
                    _MIGRATION_DIR_CACHE[cache_key] = dict(by_file)
                return list(by_file.get(rel_path, []))

        events = _extract_file_events(path, root_dir, registry)
        return _fold_sql_events(events)

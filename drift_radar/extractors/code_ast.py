"""Python AST extractor for business constants, Pydantic Field bounds, and conditional guards.

v2.0 upgrades:
  - Propagates enclosing `if` / `elif` / `else` branch predicates into `AtomicInvariant.conditions`
    for multi-dimensional Z3 SMT solving.
  - Resolves references to module-level scalar constants inside comparison guards.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Optional

from drift_radar.concepts import ConceptRegistry, ConceptSpec
from drift_radar.conditions import deduplicate_conditions, normalize_code_condition
from drift_radar.extractors.base import BaseExtractor, rel_posix_path
from drift_radar.models import (
    ArtifactSource,
    AtomicInvariant,
    ConditionPredicate,
    MediumType,
    NormalizedQuantity,
    Operator,
)
from drift_radar.normalizer import (
    infer_unit_from_identifier,
    normalize_boolean,
    normalize_currency,
    normalize_duration,
    normalize_rate,
    normalize_version,
)
from drift_radar.symbol_table import ProjectSymbolTable

AST_COMPARE_OP_MAP: dict[type[ast.cmpop], Operator] = {
    ast.LtE: Operator.LTE,
    ast.Lt: Operator.LT,
    ast.GtE: Operator.GTE,
    ast.Gt: Operator.GT,
    ast.Eq: Operator.EQ,
    ast.NotEq: Operator.NEQ,
}

FLIPPED_OP_MAP: dict[Operator, Operator] = {
    Operator.LTE: Operator.GTE,
    Operator.LT: Operator.GT,
    Operator.GTE: Operator.LTE,
    Operator.GT: Operator.LT,
    Operator.EQ: Operator.EQ,
    Operator.NEQ: Operator.NEQ,
}

PYDANTIC_FIELD_BOUNDS: dict[str, Operator] = {
    "le": Operator.LTE,
    "lt": Operator.LT,
    "ge": Operator.GTE,
    "gt": Operator.GT,
}


def _extract_literal(node: ast.AST) -> Any:
    """Safely extract Python scalar literals including unary negative numbers."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        if isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, (int, float)):
            return -node.operand.value
    return None


def _parse_env_default_str(raw: Any) -> Any:
    if isinstance(raw, (bool, int, float)):
        return raw
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if s.lower() in {"true", "1", "yes", "on"}:
        return True
    if s.lower() in {"false", "0", "no", "off"}:
        return False
    try:
        return float(s) if "." in s else int(s)
    except ValueError:
        return s


def _extract_env_call(node: ast.AST) -> Optional[tuple[str, Any]]:
    """Extract `(env_key, fallback_literal)` from `int(os.getenv('K', '14'))` or `os.environ.get('K', 14)`."""
    # Unwrap casts like int(...), float(...), str(...), Decimal(...)
    if isinstance(node, ast.Call):
        fn_name = _get_name(node.func)
        if fn_name in {"int", "float", "Decimal", "bool"} and len(node.args) == 1:
            inner = _extract_env_call(node.args[0])
            if inner is not None:
                k, v = inner
                if fn_name == "int" and isinstance(v, (int, float, str)):
                    try:
                        return k, int(float(str(v)))
                    except ValueError:
                        return k, v
                if fn_name in {"float", "Decimal"} and isinstance(v, (int, float, str)):
                    try:
                        return k, float(str(v))
                    except ValueError:
                        return k, v
                return k, v

        # Direct `os.getenv("KEY", "14")` / `os.environ.get("KEY", "14")` / `getenv("KEY", "14")`
        if fn_name in {"getenv", "get"} and node.args:
            is_env_call = fn_name == "getenv"
            if fn_name == "get" and isinstance(node.func, ast.Attribute):
                parent = _get_name(node.func.value)
                is_env_call = parent == "environ"
            if is_env_call:
                key_lit = _extract_literal(node.args[0])
                if isinstance(key_lit, str):
                    default_node: Optional[ast.AST] = node.args[1] if len(node.args) >= 2 else None
                    if default_node is None:
                        for kw in node.keywords:
                            if kw.arg == "default":
                                default_node = kw.value
                                break
                    if default_node is not None:
                        d_lit = _extract_literal(default_node)
                        if d_lit is not None:
                            return key_lit, _parse_env_default_str(d_lit)

    # Pattern: `os.getenv("ALLOW_CUSTOM", "true").lower() == "true"`
    if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq) and len(node.comparators) == 1:
        rhs = _extract_literal(node.comparators[0])
        if isinstance(rhs, str) and rhs.lower() in {"true", "1", "yes"}:
            lhs = node.left
            if isinstance(lhs, ast.Call) and _get_name(lhs.func) == "lower" and isinstance(lhs.func, ast.Attribute):
                inner = _extract_env_call(lhs.func.value)
                if inner is not None:
                    return inner[0], bool(inner[1])
            inner = _extract_env_call(lhs)
            if inner is not None:
                return inner[0], bool(inner[1])

    # Pattern: `os.getenv("K") or "14"`
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or) and len(node.values) == 2:
        first, second = node.values
        if isinstance(first, ast.Call) and _get_name(first.func) in {"getenv", "get"} and first.args:
            key_lit = _extract_literal(first.args[0])
            sec_lit = _extract_literal(second)
            if isinstance(key_lit, str) and sec_lit is not None:
                return key_lit, _parse_env_default_str(sec_lit)

    return None


def _get_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _extract_conditions_from_test(test: ast.AST, *, negated: bool = False) -> list[ConditionPredicate]:
    """Extract normalized cohort/scope predicates from a Python `if` test expression."""
    preds: list[ConditionPredicate] = []

    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _extract_conditions_from_test(test.operand, negated=not negated)

    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) and not negated:
        for val in test.values:
            preds.extend(_extract_conditions_from_test(val, negated=False))
        return deduplicate_conditions(preds)

    if isinstance(test, ast.Name) or isinstance(test, ast.Attribute):
        name = _get_name(test)
        if name:
            p = normalize_code_condition(name, "==", True, negated=negated)
            if p:
                preds.append(p)
        return preds

    if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
        op_node = test.ops[0]
        left_name = _get_name(test.left)
        comp = test.comparators[0]

        if left_name and isinstance(op_node, (ast.In, ast.NotIn)):
            if isinstance(comp, (ast.List, ast.Tuple, ast.Set)):
                vals = [_extract_literal(el) for el in comp.elts]
                vals = [v for v in vals if v is not None]
                if vals:
                    p = normalize_code_condition(
                        left_name,
                        "not_in" if isinstance(op_node, ast.NotIn) else "in",
                        vals,
                        negated=negated,
                    )
                    if p:
                        preds.append(p)
            return preds

        cmp_op = AST_COMPARE_OP_MAP.get(type(op_node))
        if cmp_op is None:
            return preds
        right_lit = _extract_literal(comp)
        if left_name and right_lit is not None:
            p = normalize_code_condition(left_name, cmp_op.value, right_lit, negated=negated)
            if p:
                preds.append(p)
            return preds
        right_name = _get_name(comp)
        left_lit = _extract_literal(test.left)
        if right_name and left_lit is not None:
            flipped = FLIPPED_OP_MAP.get(cmp_op, cmp_op)
            p = normalize_code_condition(right_name, flipped.value, left_lit, negated=negated)
            if p:
                preds.append(p)

    return preds


def _stmt_is_rejection(stmts: list[ast.stmt]) -> bool:
    if len(stmts) != 1:
        return False
    stmt = stmts[0]
    if isinstance(stmt, ast.Raise):
        return True
    if isinstance(stmt, ast.Return) and stmt.value is not None:
        return _extract_literal(stmt.value) is False
    return False


class CodeASTExtractor(BaseExtractor):
    """Extract business invariants from Python source files via standard-library AST."""

    medium = MediumType.CODE
    supported_extensions = (".py",)

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
        symbol_table: Optional[ProjectSymbolTable] = None,
    ) -> list[AtomicInvariant]:
        source_text = path.read_text(encoding="utf-8-sig")
        lines = source_text.splitlines()
        rel_path = rel_posix_path(path, root_dir)

        try:
            tree = ast.parse(source_text, filename=rel_path)
        except SyntaxError:
            return []

        doc_version: Optional[str] = None
        effective_date: Optional[str] = None
        tax_flags: dict[str, str] = {}
        direction_flags: dict[str, str] = {}
        module_constants: dict[str, Any] = {}
        imported_symbols: dict[str, tuple[str, str]] = {}  # local_name -> (module_hint, orig_name)
        imported_modules: dict[str, str] = {}  # alias -> module_name

        # Collect imports for cross-file constant resolution
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.module:
                for alias in node.names:
                    local = alias.asname or alias.name
                    imported_symbols[local] = (node.module.split(".")[-1], alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[-1]
                    imported_modules[local] = alias.name.split(".")[-1]

        # First pass: collect module-level metadata, companion flags, and scalar constants
        for node in tree.body:
            target_name: Optional[str] = None
            value_node: Optional[ast.AST] = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                target_name = node.targets[0].id
                value_node = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                target_name = node.target.id
                value_node = node.value

            if not target_name or value_node is None:
                continue

            lit = _extract_literal(value_node)
            if lit is None:
                continue

            lowered = target_name.lower()
            module_constants[target_name] = lit

            if lowered in {"policy_version", "rules_version", "billing_policy_version"} and isinstance(lit, str):
                doc_version = lit.strip()
            elif lowered in {"effective_date", "policy_effective_date"} and isinstance(lit, str):
                effective_date = lit.strip()
            elif "tax_inclusive" in lowered and isinstance(lit, bool):
                prefix = lowered.replace("_tax_inclusive", "").replace("tax_inclusive", "").strip("_")
                tax_flags[prefix or "global"] = "tax_inclusive" if lit else "tax_exclusive"
            elif "tax_exclusive" in lowered and isinstance(lit, bool):
                prefix = lowered.replace("_tax_exclusive", "").replace("tax_exclusive", "").strip("_")
                tax_flags[prefix or "global"] = "tax_exclusive" if lit else "tax_inclusive"
            elif any(k in lowered for k in ("direction", "timing", "polarity")) and isinstance(lit, str):
                prefix = lowered.split("_direction")[0].split("_timing")[0].split("_polarity")[0]
                direction_flags[prefix] = lit.strip().lower()

        invariants: list[AtomicInvariant] = []

        def _line_excerpt(lineno: int, end_lineno: Optional[int] = None) -> str:
            start = max(1, lineno)
            end = max(start, end_lineno or start)
            snippet = " ".join(line.strip() for line in lines[start - 1 : min(end, start + 1)])
            return snippet[:240]

        def _lookup_companion_basis(var_name: str, spec: ConceptSpec) -> Optional[str]:
            lowered = var_name.lower()
            if spec.dimension in {"rate", "currency"}:
                for prefix, basis in tax_flags.items():
                    if prefix == "global" or prefix in lowered or prefix in spec.key:
                        return basis
            if spec.dimension == "duration":
                for prefix, direction in direction_flags.items():
                    if prefix and (prefix in lowered or prefix in spec.key):
                        return direction
            return None

        def _build_quantity(
            spec: ConceptSpec,
            var_name: str,
            raw_val: Any,
            op: Operator,
            context_line: str,
        ) -> Optional[NormalizedQuantity]:
            basis = _lookup_companion_basis(var_name, spec)
            lowered_name = var_name.lower()
            context = f"{var_name} {context_line}"

            if spec.dimension == "version":
                return normalize_version(str(raw_val))

            if spec.dimension == "boolean":
                if isinstance(raw_val, bool):
                    return normalize_boolean(raw_val, context_text=context)
                return None

            if not isinstance(raw_val, (int, float)) or isinstance(raw_val, bool):
                return None

            if spec.dimension == "duration":
                unit = infer_unit_from_identifier(var_name, context_line, "duration")
                if not basis and spec.key == "subscription.renewal_notice_days":
                    if "after" in lowered_name or "延后" in context_line:
                        basis = "after"
                    else:
                        basis = "before"
                return normalize_duration(
                    raw_val,
                    unit,
                    operator=op,
                    context_text=context,
                    explicit_basis=basis,
                    raw_value=f"{raw_val} ({var_name})",
                )

            if spec.dimension == "currency":
                unit = infer_unit_from_identifier(var_name, context_line, "currency")
                return normalize_currency(
                    raw_val,
                    unit,
                    operator=op,
                    context_text=context,
                    explicit_basis=basis,
                    raw_value=f"{raw_val} ({var_name})",
                )

            if spec.dimension == "rate":
                return normalize_rate(
                    raw_val,
                    "",
                    operator=op,
                    context_text=context,
                    explicit_basis=basis,
                    raw_value=str(raw_val),
                )

            if spec.dimension == "count":
                return NormalizedQuantity(
                    raw_value=f"{raw_val} ({var_name})",
                    value=float(raw_val),
                    canonical_unit="count",
                    dimension="count",
                    comparable_value=float(raw_val),
                    operator=op,
                )

            return None

        def _resolve_scalar(node: ast.AST) -> tuple[Any, Optional[str]]:
            lit = _extract_literal(node)
            if lit is not None:
                return lit, None
            if isinstance(node, ast.Name):
                if node.id in module_constants:
                    return module_constants[node.id], None
                if symbol_table is not None:
                    mod_hint, orig_name = imported_symbols.get(node.id, (None, node.id))
                    entry = symbol_table.lookup(orig_name, preferred_module=mod_hint, exclude_path=rel_path)
                    if entry is not None:
                        return entry.value, f"跨文件符号解析自 {entry.source_path}:{entry.line_start}"
            elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and symbol_table is not None:
                mod_hint = imported_modules.get(node.value.id, node.value.id)
                entry = symbol_table.lookup(node.attr, preferred_module=mod_hint, exclude_path=rel_path)
                if entry is not None:
                    return entry.value, f"跨文件符号解析自 {entry.source_path}:{entry.line_start}"
            return None, None

        def _extract_compares_in_expr(
            expr: ast.AST,
            *,
            func_symbol: str,
            active_conditions: list[ConditionPredicate],
            is_rejection: bool = False,
        ) -> None:
            # Handle compound `if tier == 'vip' and days <= 30:` by collecting sibling conditions
            extra_conds = _extract_conditions_from_test(expr, negated=False)
            combined_conds = deduplicate_conditions(list(active_conditions) + extra_conds)

            for sub in ast.walk(expr):
                if not isinstance(sub, ast.Compare) or len(sub.ops) != 1 or len(sub.comparators) != 1:
                    continue
                cmp_op = AST_COMPARE_OP_MAP.get(type(sub.ops[0]))
                if cmp_op is None:
                    continue

                left_name = _get_name(sub.left)
                right_name = _get_name(sub.comparators[0])
                left_val, left_note = _resolve_scalar(sub.left)
                right_val, right_note = _resolve_scalar(sub.comparators[0])

                var_name: Optional[str] = None
                const_val: Any = None
                sym_note: Optional[str] = None
                effective_op = cmp_op

                if left_name and right_val is not None:
                    var_name = left_name
                    const_val = right_val
                    sym_note = right_note
                elif right_name and left_val is not None:
                    var_name = right_name
                    const_val = left_val
                    sym_note = left_note
                    effective_op = FLIPPED_OP_MAP.get(cmp_op, cmp_op)

                if not var_name or const_val is None:
                    continue

                spec = registry.match_code_identifier(var_name)
                if spec is None:
                    continue

                lineno = getattr(sub, "lineno", 1)
                end_lineno = getattr(sub, "end_lineno", lineno)
                excerpt = _line_excerpt(lineno, end_lineno)

                if is_rejection and expr is sub:
                    inverse_map = {
                        Operator.GT: Operator.LTE,
                        Operator.GTE: Operator.LT,
                        Operator.LT: Operator.GTE,
                        Operator.LTE: Operator.GT,
                    }
                    effective_op = inverse_map.get(effective_op, effective_op)

                qty = _build_quantity(spec, var_name, const_val, effective_op, excerpt)
                if qty:
                    invariants.append(
                        AtomicInvariant(
                            concept_key=spec.key,
                            concept_label=spec.label,
                            conditions=combined_conds,
                            quantity=qty,
                            source=ArtifactSource(
                                path=rel_path,
                                medium=MediumType.CODE,
                                line_start=lineno,
                                line_end=end_lineno,
                                symbol=f"{func_symbol}::{var_name}",
                                excerpt=excerpt,
                                doc_version=doc_version,
                                effective_date=effective_date,
                            ),
                            extraction_method="ast_compare",
                            confidence=0.92,
                            notes=sym_note,
                        )
                    )

        def _visit_block(
            stmts: list[ast.stmt],
            *,
            func_symbol: str,
            active_conditions: list[ConditionPredicate],
        ) -> None:
            for stmt in stmts:
                if isinstance(stmt, ast.If):
                    is_rej = _stmt_is_rejection(stmt.body)
                    _extract_compares_in_expr(
                        stmt.test,
                        func_symbol=func_symbol,
                        active_conditions=active_conditions,
                        is_rejection=is_rej,
                    )
                    pos_conds = _extract_conditions_from_test(stmt.test, negated=False)
                    branch_conds = deduplicate_conditions(list(active_conditions) + pos_conds)
                    _visit_block(stmt.body, func_symbol=func_symbol, active_conditions=branch_conds)
                    if stmt.orelse:
                        neg_conds = _extract_conditions_from_test(stmt.test, negated=True)
                        else_conds = deduplicate_conditions(list(active_conditions) + neg_conds)
                        _visit_block(stmt.orelse, func_symbol=func_symbol, active_conditions=else_conds)
                elif isinstance(stmt, ast.Return) and stmt.value is not None:
                    _extract_compares_in_expr(
                        stmt.value,
                        func_symbol=func_symbol,
                        active_conditions=active_conditions,
                        is_rejection=False,
                    )
                elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                    target_name = None
                    val_node = stmt.value
                    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                        target_name = stmt.targets[0].id
                    elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                        target_name = stmt.target.id
                    if target_name and val_node is not None:
                        spec = registry.match_code_identifier(target_name)
                        lit = _extract_literal(val_node)
                        if spec is not None and lit is not None and active_conditions:
                            lineno = getattr(stmt, "lineno", 1)
                            end_lineno = getattr(stmt, "end_lineno", lineno)
                            excerpt = _line_excerpt(lineno, end_lineno)
                            qty = _build_quantity(spec, target_name, lit, spec.default_operator, excerpt)
                            if qty:
                                invariants.append(
                                    AtomicInvariant(
                                        concept_key=spec.key,
                                        concept_label=spec.label,
                                        conditions=list(active_conditions),
                                        quantity=qty,
                                        source=ArtifactSource(
                                            path=rel_path,
                                            medium=MediumType.CODE,
                                            line_start=lineno,
                                            line_end=end_lineno,
                                            symbol=f"{func_symbol}::{target_name}",
                                            excerpt=excerpt,
                                            doc_version=doc_version,
                                            effective_date=effective_date,
                                        ),
                                        extraction_method="ast_compare",
                                        confidence=0.92,
                                    )
                                )
                        elif val_node is not None:
                            _extract_compares_in_expr(
                                val_node,
                                func_symbol=func_symbol,
                                active_conditions=active_conditions,
                                is_rejection=False,
                            )
                elif isinstance(stmt, (ast.For, ast.While, ast.With, ast.Try)):
                    for sub_body in (getattr(stmt, "body", []), getattr(stmt, "orelse", [])):
                        if sub_body:
                            _visit_block(sub_body, func_symbol=func_symbol, active_conditions=active_conditions)

        # Second pass: module assignments, class Pydantic Field constraints, function conditions
        def _visit_assignments(stmts: list[ast.stmt], scope_prefix: str = "") -> None:
            for node in stmts:
                if isinstance(node, ast.ClassDef):
                    _visit_assignments(node.body, scope_prefix=f"{node.name}.")
                    continue

                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _visit_block(node.body, func_symbol=f"{scope_prefix}{node.name}", active_conditions=[])
                    continue

                target_name: Optional[str] = None
                value_node: Optional[ast.AST] = None
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    target_name = node.targets[0].id
                    value_node = node.value
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                    target_name = node.target.id
                    value_node = node.value

                if not target_name or value_node is None:
                    continue

                spec = registry.match_code_identifier(target_name)
                if spec is None:
                    continue

                lineno = getattr(node, "lineno", 1)
                end_lineno = getattr(node, "end_lineno", lineno)
                excerpt = _line_excerpt(lineno, end_lineno)

                # Case A: Pydantic Field(..., le=..., ge=...)
                if isinstance(value_node, ast.Call) and _get_name(value_node.func) == "Field":
                    field_desc = ""
                    for kw in value_node.keywords:
                        if kw.arg == "description":
                            d_val = _extract_literal(kw.value)
                            if isinstance(d_val, str):
                                field_desc = d_val
                    for kw in value_node.keywords:
                        if kw.arg in PYDANTIC_FIELD_BOUNDS:
                            bound_val, bound_note = _resolve_scalar(kw.value)
                            if bound_val is None:
                                continue
                            if kw.arg in {"ge", "gt"} and isinstance(bound_val, (int, float)) and bound_val <= 0:
                                continue
                            qty = _build_quantity(
                                spec,
                                target_name,
                                bound_val,
                                PYDANTIC_FIELD_BOUNDS[kw.arg],
                                f"{excerpt} {field_desc}",
                            )
                            if qty:
                                invariants.append(
                                    AtomicInvariant(
                                        concept_key=spec.key,
                                        concept_label=spec.label,
                                        quantity=qty,
                                        source=ArtifactSource(
                                            path=rel_path,
                                            medium=MediumType.CODE,
                                            line_start=lineno,
                                            line_end=end_lineno,
                                            symbol=f"{scope_prefix}{target_name} (Field.{kw.arg})",
                                            excerpt=excerpt,
                                            doc_version=doc_version,
                                            effective_date=effective_date,
                                        ),
                                        extraction_method="ast_pydantic_field",
                                        notes=bound_note,
                                    )
                                )
                    continue

                # Case B: os.getenv / os.environ.get fallback default
                env_pair = _extract_env_call(value_node)
                if env_pair is not None:
                    env_key, env_default = env_pair
                    inferred_op = spec.default_operator
                    lowered = target_name.lower()
                    if lowered.startswith("max_") or lowered.endswith("_limit"):
                        inferred_op = Operator.LTE
                    elif lowered.startswith("min_"):
                        inferred_op = Operator.GTE
                    qty = _build_quantity(spec, target_name, env_default, inferred_op, excerpt)
                    if qty:
                        invariants.append(
                            AtomicInvariant(
                                concept_key=spec.key,
                                concept_label=spec.label,
                                quantity=qty,
                                source=ArtifactSource(
                                    path=rel_path,
                                    medium=MediumType.CODE,
                                    line_start=lineno,
                                    line_end=end_lineno,
                                    symbol=f"{scope_prefix}{target_name} (env:{env_key})",
                                    excerpt=excerpt,
                                    doc_version=doc_version,
                                    effective_date=effective_date,
                                ),
                                extraction_method="ast_env_default",
                                notes=f"环境变量 {env_key} 代码默认回退值",
                            )
                        )
                    continue

                # Case C: Direct scalar constant assignment
                lit = _extract_literal(value_node)
                if lit is None:
                    continue

                inferred_op = spec.default_operator
                lowered = target_name.lower()
                if lowered.startswith("max_") or lowered.endswith("_limit"):
                    inferred_op = Operator.LTE
                elif lowered.startswith("min_"):
                    inferred_op = Operator.GTE

                qty = _build_quantity(spec, target_name, lit, inferred_op, excerpt)
                if qty:
                    invariants.append(
                        AtomicInvariant(
                            concept_key=spec.key,
                            concept_label=spec.label,
                            quantity=qty,
                            source=ArtifactSource(
                                path=rel_path,
                                medium=MediumType.CODE,
                                line_start=lineno,
                                line_end=end_lineno,
                                symbol=f"{scope_prefix}{target_name}",
                                excerpt=excerpt,
                                doc_version=doc_version,
                                effective_date=effective_date,
                            ),
                            extraction_method="ast_constant",
                        )
                    )

        _visit_assignments(tree.body)
        return invariants

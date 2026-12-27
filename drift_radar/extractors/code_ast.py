"""Python AST extractor for business constants, Pydantic/Annotated/conint/dataclass bounds, and conditional guards.

v3.0 upgrades:
  - Bounded-depth arithmetic constant folding (`7 * 24 * 3600`, `BASE_DAYS * 2`, `2_000 * 100`, `10_000 / 2`)
    plus `timedelta(...)`, `Decimal(...)`, and `IntEnum`/`Enum` member resolution.
  - Full boolean `condition_expr` JSON AST (`atom` / `and` / `or` / `not`) with De Morgan `else`
    negation and `OR` branch preservation, plus backward-compatible flat `conditions`.
  - Pydantic `Field(ge=..., le=...)` dual-bound interval folding, `Annotated[T, Field(...)]`,
    `conint`/`condecimal`/`confloat`/`constr`, `@dataclass` `field(default=...)`, and chained compares.
  - Exact source character `span` recording on `ArtifactSource` for Patcher 2.0.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Optional

from drift_radar.concepts import ConceptRegistry, ConceptSpec
from drift_radar.conditions import (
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
    infer_unit_from_identifier,
    make_interval_quantity,
    normalize_boolean,
    normalize_currency,
    normalize_data_size,
    normalize_duration,
    normalize_rate,
    normalize_throughput,
    normalize_version,
)
from drift_radar.redaction import is_sensitive_key, redact_secrets
from drift_radar.symbol_table import ProjectSymbolTable, eval_python_const_expr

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

PYDANTIC_LENGTH_BOUNDS: dict[str, Operator] = {
    "max_length": Operator.LTE,
    "min_length": Operator.GTE,
}

CONSTRAINED_TYPE_CALLS = {"conint", "confloat", "condecimal", "constr"}

ANNOTATED_METADATA_OPS: dict[str, Operator] = {
    "Ge": Operator.GTE,
    "Gt": Operator.GT,
    "Le": Operator.LTE,
    "Lt": Operator.LT,
}


def _extract_literal(node: ast.AST) -> Any:
    """Safely extract Python scalar literals including unary negative numbers."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        if isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, (int, float)) and not isinstance(node.operand.value, bool):
            return -node.operand.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.UAdd):
        if isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, (int, float)) and not isinstance(node.operand.value, bool):
            return +node.operand.value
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


def _get_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _get_dotted_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _extract_env_call(node: ast.AST) -> Optional[tuple[str, Any]]:
    """Extract `(env_key, fallback_literal)` from `int(os.getenv('K', '14'))` or `os.environ.get('K', 14)`."""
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

        if fn_name in {"getenv", "get"} and node.args:
            is_env_call = fn_name == "getenv"
            if fn_name == "get" and isinstance(node.func, ast.Attribute):
                parent = _get_name(node.func.value)
                is_env_call = parent == "environ"
            if is_env_call:
                key_lit = _extract_literal(node.args[0])
                if isinstance(key_lit, str) and not is_sensitive_key(key_lit):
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

    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or) and len(node.values) == 2:
        first, second = node.values
        if isinstance(first, ast.Call) and _get_name(first.func) in {"getenv", "get"} and first.args:
            key_lit = _extract_literal(first.args[0])
            sec_lit = _extract_literal(second)
            if isinstance(key_lit, str) and not is_sensitive_key(key_lit) and sec_lit is not None:
                return key_lit, _parse_env_default_str(sec_lit)

    return None


def _extract_condition_expr_from_test(test: ast.AST, *, negated: bool = False) -> Optional[dict[str, Any]]:
    """Extract a full boolean `condition_expr` JSON AST from a Python `if` test expression.

    - `if a == 1 and b == 2:` -> `{"op": "and", "args": [atom(a), atom(b)]}`
    - `else:` of `a and b` -> `{"op": "not", "arg": {"op": "and", "args": [atom(a), atom(b)]}}`
    - `if tier == 'vip' or tier == 'enterprise':` -> `{"op": "or", "args": [atom(vip), atom(enterprise)]}`
    - `if not is_enterprise:` -> `{"op": "atom", "var": "customer_tier", "cmp": "!=", "value": "enterprise"}`
    """
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _extract_condition_expr_from_test(test.operand, negated=not negated)

    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        parts: list[Optional[dict[str, Any]]] = [
            _extract_condition_expr_from_test(val, negated=False) for val in test.values
        ]
        inner = make_and_expr(parts)
        if inner is None:
            return None
        return make_not_expr(inner) if negated else inner

    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        parts = [_extract_condition_expr_from_test(val, negated=False) for val in test.values]
        # Only emit a disjunction when EVERY branch is a recognized scoping condition
        if not parts or any(p is None for p in parts):
            return None
        inner = make_or_expr(parts)
        if inner is None:
            return None
        return make_not_expr(inner) if negated else inner

    if isinstance(test, (ast.Name, ast.Attribute)):
        name = _get_name(test)
        if name:
            p = normalize_code_condition(name, "==", True, negated=negated)
            if p:
                return make_atom_expr(p)
        return None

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
                        return make_atom_expr(p)
            return None

        cmp_op = AST_COMPARE_OP_MAP.get(type(op_node))
        if cmp_op is None:
            return None
        right_lit = _extract_literal(comp)
        if left_name and right_lit is not None:
            p = normalize_code_condition(left_name, cmp_op.value, right_lit, negated=negated)
            return make_atom_expr(p) if p else None
        right_name = _get_name(comp)
        left_lit = _extract_literal(test.left)
        if right_name and left_lit is not None:
            flipped = FLIPPED_OP_MAP.get(cmp_op, cmp_op)
            p = normalize_code_condition(right_name, flipped.value, left_lit, negated=negated)
            return make_atom_expr(p) if p else None

    return None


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
        line_index = LineOffsetIndex(source_text)
        rel_path = rel_posix_path(path, root_dir)

        try:
            tree = ast.parse(source_text, filename=rel_path)
        except SyntaxError:
            return []

        doc_version: Optional[str] = None
        effective_date: Optional[str] = None
        tax_flags: dict[str, str] = {}
        direction_flags: dict[str, str] = {}
        module_ast_exprs: dict[str, ast.AST] = {}
        module_constants: dict[str, tuple[Any, Optional[str]]] = {}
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

        # Collect module-level raw AST expressions and IntEnum/Enum members first
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                base_names = {(_get_dotted_name(b) or "").split(".")[-1] for b in node.bases}
                if base_names & {"IntEnum", "Enum", "StrEnum", "IntFlag"}:
                    for item in node.body:
                        t_name = None
                        v_node = None
                        if isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
                            t_name, v_node = item.targets[0].id, item.value
                        elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name) and item.value is not None:
                            t_name, v_node = item.target.id, item.value
                        if t_name and v_node is not None and not t_name.startswith("_"):
                            module_ast_exprs[t_name] = v_node
                            module_ast_exprs[f"{node.name}.{t_name}"] = v_node
                continue

            target_name: Optional[str] = None
            value_node: Optional[ast.AST] = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                target_name = node.targets[0].id
                value_node = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                target_name = node.target.id
                value_node = node.value
            if target_name and value_node is not None and not is_sensitive_key(target_name):
                module_ast_exprs[target_name] = value_node

        def _const_lookup(dotted: str, *, note_sink: Optional[list[str]] = None) -> Any:
            if dotted in module_constants:
                return module_constants[dotted]
            if dotted in module_ast_exprs:
                return module_ast_exprs[dotted]
            if symbol_table is not None:
                if "." in dotted:
                    mod_alias, attr = dotted.rsplit(".", 1)
                    mod_hint = imported_modules.get(mod_alias, mod_alias)
                    entry = symbol_table.lookup(attr, preferred_module=mod_hint, exclude_path=rel_path)
                    if entry is not None:
                        if note_sink is not None:
                            note_sink.append(f"跨文件符号解析自 {entry.source_path}:{entry.line_start}")
                        return (entry.value, entry.unit_hint)
                else:
                    mod_hint, orig_name = imported_symbols.get(dotted, (None, dotted))
                    entry = symbol_table.lookup(orig_name, preferred_module=mod_hint, exclude_path=rel_path)
                    if entry is not None:
                        if note_sink is not None:
                            note_sink.append(f"跨文件符号解析自 {entry.source_path}:{entry.line_start}")
                        return (entry.value, entry.unit_hint)
            return None

        # First pass: resolve module-level constants, metadata, and companion flags
        for name, v_node in list(module_ast_exprs.items()):
            val, unit_hint = eval_python_const_expr(v_node, _const_lookup)
            if val is None:
                continue
            module_constants[name] = (val, unit_hint)
            lowered = name.lower()
            if lowered in {"policy_version", "rules_version", "billing_policy_version"} and isinstance(val, str):
                doc_version = val.strip()
            elif lowered in {"effective_date", "policy_effective_date"} and isinstance(val, str):
                effective_date = val.strip()
            elif "tax_inclusive" in lowered and isinstance(val, bool):
                prefix = lowered.replace("_tax_inclusive", "").replace("tax_inclusive", "").strip("_")
                tax_flags[prefix or "global"] = "tax_inclusive" if val else "tax_exclusive"
            elif "tax_exclusive" in lowered and isinstance(val, bool):
                prefix = lowered.replace("_tax_exclusive", "").replace("tax_exclusive", "").strip("_")
                tax_flags[prefix or "global"] = "tax_exclusive" if val else "tax_inclusive"
            elif any(k in lowered for k in ("direction", "timing", "polarity")) and isinstance(val, str):
                prefix = lowered.split("_direction")[0].split("_timing")[0].split("_polarity")[0]
                direction_flags[prefix] = val.strip().lower()

        invariants: list[AtomicInvariant] = []

        def _line_excerpt(lineno: int, end_lineno: Optional[int] = None) -> str:
            start = max(1, lineno)
            end = max(start, end_lineno or start)
            snippet = " ".join(line.strip() for line in lines[start - 1 : min(end, start + 1)])
            return redact_secrets(snippet)[:240]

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
            *,
            unit_hint: Optional[str] = None,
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
                unit = unit_hint or infer_unit_from_identifier(var_name, context_line, "duration")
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
                    raw_value=f"{raw_val:g} ({var_name})" if isinstance(raw_val, float) else f"{raw_val} ({var_name})",
                )

            if spec.dimension == "currency":
                unit = unit_hint or infer_unit_from_identifier(var_name, context_line, "currency")
                return normalize_currency(
                    raw_val,
                    unit,
                    operator=op,
                    context_text=context,
                    explicit_basis=basis,
                    raw_value=f"{raw_val:g} ({var_name})" if isinstance(raw_val, float) else f"{raw_val} ({var_name})",
                )

            if spec.dimension == "rate":
                unit = unit_hint or infer_unit_from_identifier(var_name, context_line, "rate")
                return normalize_rate(
                    raw_val,
                    unit,
                    operator=op,
                    context_text=context,
                    explicit_basis=basis,
                    raw_value=str(raw_val),
                )

            if spec.dimension == "throughput":
                unit = unit_hint or infer_unit_from_identifier(var_name, context_line, "throughput")
                return normalize_throughput(
                    raw_val,
                    unit,
                    operator=op,
                    context_text=context,
                    raw_value=f"{raw_val:g} {unit}".strip(),
                )

            if spec.dimension == "data_size":
                unit = unit_hint or infer_unit_from_identifier(var_name, context_line, "data_size")
                return normalize_data_size(
                    raw_val,
                    unit,
                    operator=op,
                    context_text=context,
                    raw_value=f"{raw_val:g} {unit}".strip(),
                )

            if spec.dimension == "count":
                if any(lowered_name.endswith(s) for s in ("_qps", "_rps", "_rpm", "_rph", "_rpd")):
                    unit = infer_unit_from_identifier(var_name, context_line, "throughput")
                    return normalize_throughput(
                        raw_val,
                        unit,
                        operator=op,
                        context_text=context,
                        raw_value=f"{raw_val:g} {unit}".strip(),
                    )
                return NormalizedQuantity(
                    raw_value=f"{raw_val} ({var_name})",
                    value=float(raw_val),
                    canonical_unit="count",
                    dimension="count",
                    comparable_value=float(raw_val),
                    operator=op,
                )

            return None

        def _resolve_scalar(node: ast.AST) -> tuple[Any, Optional[str], Optional[str]]:
            notes: list[str] = []
            val, unit = eval_python_const_expr(node, lambda d: _const_lookup(d, note_sink=notes))
            return val, unit, (notes[0] if notes else None)

        def _emit_bounds_folded(
            spec: ConceptSpec,
            target_name: str,
            bounds: list[tuple[str, Operator, Any, Optional[str], Optional[str]]],
            *,
            lineno: int,
            end_lineno: int,
            span: Optional[tuple[int, int]],
            scope_prefix: str,
            excerpt: str,
            field_desc: str,
            method: str,
        ) -> bool:
            """Fold a lower+upper bound pair on one field into a single open/closed interval, or emit individual bounds."""
            if not bounds:
                return False
            # Filter trivial non-positive lower bounds (e.g. `ge=0`, `gt=0`)
            filtered: list[tuple[str, Operator, Any, Optional[str], Optional[str]]] = []
            for bname, bop, bval, bunit, bnote in bounds:
                if bop in {Operator.GTE, Operator.GT} and isinstance(bval, (int, float)) and bval <= 0:
                    continue
                filtered.append((bname, bop, bval, bunit, bnote))
            if not filtered:
                return False

            lowers = [b for b in filtered if b[1] in {Operator.GTE, Operator.GT}]
            uppers = [b for b in filtered if b[1] in {Operator.LTE, Operator.LT}]

            if len(lowers) == 1 and len(uppers) == 1:
                lo_name, lo_op, lo_val, lo_unit, lo_note = lowers[0]
                hi_name, hi_op, hi_val, hi_unit, hi_note = uppers[0]
                q_lo = _build_quantity(spec, target_name, lo_val, lo_op, f"{excerpt} {field_desc}", unit_hint=lo_unit)
                q_hi = _build_quantity(spec, target_name, hi_val, hi_op, f"{excerpt} {field_desc}", unit_hint=hi_unit)
                if q_lo is not None and q_hi is not None:
                    interval_q = make_interval_quantity(
                        q_lo,
                        q_hi,
                        lower_inclusive=(lo_op == Operator.GTE),
                        upper_inclusive=(hi_op == Operator.LTE),
                    )
                    if interval_q is not None:
                        invariants.append(
                            AtomicInvariant(
                                concept_key=spec.key,
                                concept_label=spec.label,
                                quantity=interval_q,
                                source=ArtifactSource(
                                    path=rel_path,
                                    medium=MediumType.CODE,
                                    line_start=lineno,
                                    line_end=end_lineno,
                                    symbol=f"{scope_prefix}{target_name} (Field.{lo_name}..{hi_name})",
                                    excerpt=excerpt,
                                    doc_version=doc_version,
                                    effective_date=effective_date,
                                    span=span,
                                ),
                                extraction_method=method,
                                notes=lo_note or hi_note,
                            )
                        )
                        return True

            emitted = False
            for bname, bop, bval, bunit, bnote in filtered:
                qty = _build_quantity(spec, target_name, bval, bop, f"{excerpt} {field_desc}", unit_hint=bunit)
                if qty is not None:
                    emitted = True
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
                                symbol=f"{scope_prefix}{target_name} (Field.{bname})",
                                excerpt=excerpt,
                                doc_version=doc_version,
                                effective_date=effective_date,
                                span=span,
                            ),
                            extraction_method=method,
                            notes=bnote,
                        )
                    )
            return emitted

        def _collect_call_bounds(call_node: ast.Call, spec: ConceptSpec) -> tuple[list[tuple[str, Operator, Any, Optional[str], Optional[str]]], str]:
            """Extract bound kwargs (`ge/gt/le/lt` and `min_length/max_length`) + description from a Field/conint call."""
            field_desc = ""
            bounds: list[tuple[str, Operator, Any, Optional[str], Optional[str]]] = []
            allowed_map = dict(PYDANTIC_FIELD_BOUNDS)
            if spec.dimension == "count":
                allowed_map.update(PYDANTIC_LENGTH_BOUNDS)
            for kw in call_node.keywords:
                if kw.arg == "description":
                    d_val = _extract_literal(kw.value)
                    if isinstance(d_val, str):
                        field_desc = d_val
                elif kw.arg in allowed_map:
                    b_val, b_unit, b_note = _resolve_scalar(kw.value)
                    if b_val is not None:
                        bounds.append((kw.arg, allowed_map[kw.arg], b_val, b_unit, b_note))
            return bounds, field_desc

        def _extract_annotation_bounds(
            ann_node: Optional[ast.AST],
            spec: ConceptSpec,
        ) -> tuple[list[tuple[str, Operator, Any, Optional[str], Optional[str]]], str]:
            """Inspect `Annotated[T, Field(...)]`, `Annotated[T, Ge(1), Le(30)]`, and `conint/condecimal(...)`."""
            if ann_node is None:
                return [], ""
            bounds: list[tuple[str, Operator, Any, Optional[str], Optional[str]]] = []
            desc = ""

            if isinstance(ann_node, ast.Call):
                fn = _get_name(ann_node.func)
                if fn in CONSTRAINED_TYPE_CALLS:
                    return _collect_call_bounds(ann_node, spec)
                return [], ""

            if isinstance(ann_node, ast.Subscript) and _get_name(ann_node.value) == "Annotated":
                sl = ann_node.slice
                elems = list(sl.elts) if isinstance(sl, ast.Tuple) else [sl]
                for el in elems:
                    if isinstance(el, ast.Call):
                        fn = _get_name(el.func)
                        if fn == "Field" or fn in CONSTRAINED_TYPE_CALLS:
                            b, d = _collect_call_bounds(el, spec)
                            bounds.extend(b)
                            if d:
                                desc = d
                        elif fn in ANNOTATED_METADATA_OPS and el.args:
                            b_val, b_unit, b_note = _resolve_scalar(el.args[0])
                            if b_val is not None:
                                bounds.append((fn.lower(), ANNOTATED_METADATA_OPS[fn], b_val, b_unit, b_note))
            return bounds, desc

        def _extract_compares_in_expr(
            expr: ast.AST,
            *,
            func_symbol: str,
            active_expr: Optional[dict[str, Any]],
            is_rejection: bool = False,
        ) -> None:
            extra_expr = _extract_condition_expr_from_test(expr, negated=False)
            combined_expr = make_and_expr([active_expr, extra_expr])
            combined_conds = flatten_condition_expr(combined_expr)

            for sub in ast.walk(expr):
                if not isinstance(sub, ast.Compare):
                    continue

                # Handle chained interval comparison: `1 <= refund_window_days <= 30`
                if len(sub.ops) == 2 and len(sub.comparators) == 2:
                    op1 = AST_COMPARE_OP_MAP.get(type(sub.ops[0]))
                    op2 = AST_COMPARE_OP_MAP.get(type(sub.ops[1]))
                    mid_name = _get_name(sub.comparators[0])
                    if op1 in {Operator.LTE, Operator.LT} and op2 in {Operator.LTE, Operator.LT} and mid_name:
                        spec = registry.match_code_identifier(mid_name)
                        lo_val, lo_unit, lo_note = _resolve_scalar(sub.left)
                        hi_val, hi_unit, hi_note = _resolve_scalar(sub.comparators[1])
                        if spec is not None and lo_val is not None and hi_val is not None:
                            lineno = getattr(sub, "lineno", 1)
                            end_lineno = getattr(sub, "end_lineno", lineno)
                            excerpt = _line_excerpt(lineno, end_lineno)
                            q_lo = _build_quantity(spec, mid_name, lo_val, Operator.GTE if op1 == Operator.LTE else Operator.GT, excerpt, unit_hint=lo_unit)
                            q_hi = _build_quantity(spec, mid_name, hi_val, op2, excerpt, unit_hint=hi_unit)
                            if q_lo and q_hi:
                                iv_q = make_interval_quantity(
                                    q_lo,
                                    q_hi,
                                    lower_inclusive=(op1 == Operator.LTE),
                                    upper_inclusive=(op2 == Operator.LTE),
                                )
                                if iv_q is not None:
                                    invariants.append(
                                        AtomicInvariant(
                                            concept_key=spec.key,
                                            concept_label=spec.label,
                                            conditions=combined_conds,
                                            condition_expr=combined_expr,
                                            quantity=iv_q,
                                            source=ArtifactSource(
                                                path=rel_path,
                                                medium=MediumType.CODE,
                                                line_start=lineno,
                                                line_end=end_lineno,
                                                symbol=f"{func_symbol}::{mid_name}",
                                                excerpt=excerpt,
                                                doc_version=doc_version,
                                                effective_date=effective_date,
                                                span=line_index.ast_span(sub),
                                            ),
                                            extraction_method="ast_compare",
                                            confidence=0.94,
                                            notes=lo_note or hi_note,
                                        )
                                    )
                                    continue

                if len(sub.ops) != 1 or len(sub.comparators) != 1:
                    continue
                cmp_op = AST_COMPARE_OP_MAP.get(type(sub.ops[0]))
                if cmp_op is None:
                    continue

                left_name = _get_name(sub.left)
                right_name = _get_name(sub.comparators[0])
                left_val, left_unit, left_note = _resolve_scalar(sub.left)
                right_val, right_unit, right_note = _resolve_scalar(sub.comparators[0])

                var_name: Optional[str] = None
                const_val: Any = None
                const_unit: Optional[str] = None
                sym_note: Optional[str] = None
                effective_op = cmp_op

                if left_name and right_val is not None:
                    var_name = left_name
                    const_val = right_val
                    const_unit = right_unit
                    sym_note = right_note
                elif right_name and left_val is not None:
                    var_name = right_name
                    const_val = left_val
                    const_unit = left_unit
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

                qty = _build_quantity(spec, var_name, const_val, effective_op, excerpt, unit_hint=const_unit)
                if qty:
                    invariants.append(
                        AtomicInvariant(
                            concept_key=spec.key,
                            concept_label=spec.label,
                            conditions=combined_conds,
                            condition_expr=combined_expr,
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
                                span=line_index.ast_span(sub),
                            ),
                            extraction_method="ast_compare",
                            confidence=0.92,
                            notes=sym_note,
                        )
                    )

        def _analyze_function_locals(
            fn_node: ast.FunctionDef | ast.AsyncFunctionDef,
        ) -> tuple[set[str], set[str], dict[str, int]]:
            """Collect param names, branched/loop/augmented target names, and top-level assign counts."""
            params: set[str] = set()
            args = fn_node.args
            for a in (*args.posonlyargs, *args.args, *args.kwonlyargs):
                params.add(a.arg)
            if args.vararg:
                params.add(args.vararg.arg)
            if args.kwarg:
                params.add(args.kwarg.arg)

            mutated_in_branch_or_loop: set[str] = set()
            top_counts: dict[str, int] = {}

            def _scan(body: list[ast.stmt], *, nested: bool) -> None:
                for s in body:
                    if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        continue
                    if isinstance(s, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try)):
                        for attr in ("body", "orelse", "finalbody"):
                            sub = getattr(s, attr, None)
                            if sub:
                                _scan(sub, nested=True)
                        for h in getattr(s, "handlers", []) or []:
                            _scan(h.body, nested=True)
                    elif isinstance(s, (ast.With, ast.AsyncWith)):
                        _scan(s.body, nested=nested)
                    elif isinstance(s, ast.AugAssign) and isinstance(s.target, ast.Name):
                        mutated_in_branch_or_loop.add(s.target.id)
                    elif isinstance(s, (ast.Assign, ast.AnnAssign)):
                        t_names: list[str] = []
                        if isinstance(s, ast.Assign):
                            t_names = [t.id for t in s.targets if isinstance(t, ast.Name)]
                        elif isinstance(s.target, ast.Name):
                            t_names = [s.target.id]
                        for tn in t_names:
                            if nested:
                                mutated_in_branch_or_loop.add(tn)
                            else:
                                top_counts[tn] = top_counts.get(tn, 0) + 1

            _scan(fn_node.body, nested=False)
            return params, mutated_in_branch_or_loop, top_counts

        def _visit_block(
            stmts: list[ast.stmt],
            *,
            func_symbol: str,
            active_expr: Optional[dict[str, Any]],
            in_loop: bool = False,
            fn_params: set[str] | None = None,
            fn_branched_targets: set[str] | None = None,
            fn_top_counts: dict[str, int] | None = None,
        ) -> None:
            params_set = fn_params or set()
            branched_set = fn_branched_targets or set()
            top_counts = fn_top_counts or {}
            for stmt in stmts:
                if isinstance(stmt, ast.If):
                    is_rej = _stmt_is_rejection(stmt.body)
                    _extract_compares_in_expr(
                        stmt.test,
                        func_symbol=func_symbol,
                        active_expr=active_expr,
                        is_rejection=is_rej,
                    )
                    pos_expr = _extract_condition_expr_from_test(stmt.test, negated=False)
                    branch_expr = make_and_expr([active_expr, pos_expr])
                    _visit_block(
                        stmt.body,
                        func_symbol=func_symbol,
                        active_expr=branch_expr,
                        in_loop=in_loop,
                        fn_params=params_set,
                        fn_branched_targets=branched_set,
                        fn_top_counts=top_counts,
                    )
                    if stmt.orelse:
                        neg_expr = _extract_condition_expr_from_test(stmt.test, negated=True)
                        else_expr = make_and_expr([active_expr, neg_expr])
                        _visit_block(
                            stmt.orelse,
                            func_symbol=func_symbol,
                            active_expr=else_expr,
                            in_loop=in_loop,
                            fn_params=params_set,
                            fn_branched_targets=branched_set,
                            fn_top_counts=top_counts,
                        )
                elif isinstance(stmt, ast.Return) and stmt.value is not None:
                    _extract_compares_in_expr(
                        stmt.value,
                        func_symbol=func_symbol,
                        active_expr=active_expr,
                        is_rejection=False,
                    )
                elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                    target_name = None
                    val_node = stmt.value
                    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                        target_name = stmt.targets[0].id
                    elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                        target_name = stmt.target.id
                    if target_name and val_node is not None and not is_sensitive_key(target_name):
                        spec = registry.match_code_identifier(target_name)
                        val, unit, note = _resolve_scalar(val_node)
                        allow_unconditional = (
                            active_expr is None
                            and not in_loop
                            and target_name not in params_set
                            and target_name not in branched_set
                            and top_counts.get(target_name, 0) == 1
                            and (
                                target_name.isupper()
                                or (
                                    len(target_name) >= 8
                                    and not (isinstance(val, (int, float)) and not isinstance(val, bool) and val == 0)
                                )
                            )
                        )
                        if spec is not None and val is not None and (active_expr is not None or allow_unconditional):
                            lineno = getattr(stmt, "lineno", 1)
                            end_lineno = getattr(stmt, "end_lineno", lineno)
                            excerpt = _line_excerpt(lineno, end_lineno)
                            qty = _build_quantity(spec, target_name, val, spec.default_operator, excerpt, unit_hint=unit)
                            if qty:
                                invariants.append(
                                    AtomicInvariant(
                                        concept_key=spec.key,
                                        concept_label=spec.label,
                                        conditions=flatten_condition_expr(active_expr),
                                        condition_expr=active_expr,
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
                                            span=line_index.ast_span(stmt),
                                        ),
                                        extraction_method="ast_compare" if active_expr is not None else "ast_assign",
                                        confidence=0.92,
                                        notes=note,
                                    )
                                )
                        else:
                            _extract_compares_in_expr(
                                val_node,
                                func_symbol=func_symbol,
                                active_expr=active_expr,
                                is_rejection=False,
                            )
                elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)):
                    child_in_loop = in_loop or isinstance(stmt, (ast.For, ast.AsyncFor, ast.While))
                    for sub_body in (getattr(stmt, "body", []), getattr(stmt, "orelse", [])):
                        if sub_body:
                            _visit_block(
                                sub_body,
                                func_symbol=func_symbol,
                                active_expr=active_expr,
                                in_loop=child_in_loop,
                                fn_params=params_set,
                                fn_branched_targets=branched_set,
                                fn_top_counts=top_counts,
                            )

        # Second pass: module assignments, class Pydantic/Annotated/conint/dataclass/IntEnum fields, functions
        def _visit_assignments(stmts: list[ast.stmt], scope_prefix: str = "") -> None:
            for node in stmts:
                if isinstance(node, ast.ClassDef):
                    _visit_assignments(node.body, scope_prefix=f"{node.name}.")
                    continue

                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn_params, fn_branched, fn_top = _analyze_function_locals(node)
                    _visit_block(
                        node.body,
                        func_symbol=f"{scope_prefix}{node.name}",
                        active_expr=None,
                        in_loop=False,
                        fn_params=fn_params,
                        fn_branched_targets=fn_branched,
                        fn_top_counts=fn_top,
                    )
                    continue

                target_name: Optional[str] = None
                value_node: Optional[ast.AST] = None
                ann_node: Optional[ast.AST] = None
                if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                    target_name = node.targets[0].id
                    value_node = node.value
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                    target_name = node.target.id
                    value_node = node.value
                    ann_node = node.annotation

                if not target_name or is_sensitive_key(target_name):
                    continue

                spec = registry.match_code_identifier(target_name)
                if spec is None:
                    continue

                lineno = getattr(node, "lineno", 1)
                end_lineno = getattr(node, "end_lineno", lineno)
                excerpt = _line_excerpt(lineno, end_lineno)
                node_span = line_index.ast_span(node)

                # Case A0: `Annotated[int, Field(ge=1, le=30)]` or `conint(ge=1, le=30)` / `condecimal(...)`
                if ann_node is not None:
                    ann_bounds, ann_desc = _extract_annotation_bounds(ann_node, spec)
                    if ann_bounds:
                        if _emit_bounds_folded(
                            spec,
                            target_name,
                            ann_bounds,
                            lineno=lineno,
                            end_lineno=end_lineno,
                            span=node_span,
                            scope_prefix=scope_prefix,
                            excerpt=excerpt,
                            field_desc=ann_desc,
                            method="ast_pydantic_field",
                        ):
                            continue

                if value_node is None:
                    continue

                # Case A1: Pydantic `Field(..., le=..., ge=...)` with dual-bound interval folding
                if isinstance(value_node, ast.Call) and _get_name(value_node.func) == "Field":
                    field_bounds, field_desc = _collect_call_bounds(value_node, spec)
                    if _emit_bounds_folded(
                        spec,
                        target_name,
                        field_bounds,
                        lineno=lineno,
                        end_lineno=end_lineno,
                        span=node_span,
                        scope_prefix=scope_prefix,
                        excerpt=excerpt,
                        field_desc=field_desc,
                        method="ast_pydantic_field",
                    ):
                        continue
                    # Also check Field(default=14) when no bounds were provided
                    for kw in value_node.keywords:
                        if kw.arg == "default":
                            d_val, d_unit, d_note = _resolve_scalar(kw.value)
                            if d_val is not None:
                                qty = _build_quantity(spec, target_name, d_val, spec.default_operator, f"{excerpt} {field_desc}", unit_hint=d_unit)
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
                                                span=node_span,
                                            ),
                                            extraction_method="ast_pydantic_field",
                                            notes=d_note,
                                        )
                                    )
                    continue

                # Case A2: `@dataclass` `field(default=14)`
                if isinstance(value_node, ast.Call) and _get_name(value_node.func) == "field":
                    for kw in value_node.keywords:
                        if kw.arg == "default":
                            d_val, d_unit, d_note = _resolve_scalar(kw.value)
                            if d_val is not None:
                                inferred_op = spec.default_operator
                                lowered = target_name.lower()
                                if lowered.startswith("max_") or lowered.endswith("_limit"):
                                    inferred_op = Operator.LTE
                                elif lowered.startswith("min_"):
                                    inferred_op = Operator.GTE
                                qty = _build_quantity(spec, target_name, d_val, inferred_op, excerpt, unit_hint=d_unit)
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
                                                span=node_span,
                                            ),
                                            extraction_method="ast_constant",
                                            notes=d_note,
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
                                    span=node_span,
                                ),
                                extraction_method="ast_env_default",
                                notes=f"环境变量 {env_key} 代码默认回退值",
                            )
                        )
                    continue

                # Case C: Direct scalar constant or folded constant expression (`BASE_DAYS * 2`, `Decimal("0.05")`, `timedelta(days=30)`, `IntEnum`)
                val, unit, note = _resolve_scalar(value_node)
                if val is None:
                    continue

                inferred_op = spec.default_operator
                lowered = target_name.lower()
                if lowered.startswith("max_") or lowered.endswith("_limit"):
                    inferred_op = Operator.LTE
                elif lowered.startswith("min_"):
                    inferred_op = Operator.GTE

                qty = _build_quantity(spec, target_name, val, inferred_op, excerpt, unit_hint=unit)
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
                                span=node_span,
                            ),
                            extraction_method="ast_constant",
                            notes=note,
                        )
                    )

        _visit_assignments(tree.body)
        return invariants

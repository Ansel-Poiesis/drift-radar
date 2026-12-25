"""Python AST extractor for business constants, Pydantic Field bounds, and conditional thresholds."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Optional

from drift_radar.concepts import ConceptRegistry, ConceptSpec
from drift_radar.extractors.base import BaseExtractor, rel_posix_path
from drift_radar.models import ArtifactSource, AtomicInvariant, MediumType, NormalizedQuantity, Operator
from drift_radar.normalizer import (
    normalize_boolean,
    normalize_currency,
    normalize_duration,
    normalize_operator,
    normalize_rate,
    normalize_version,
)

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


def _get_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


class CodeASTExtractor(BaseExtractor):
    """Extract business invariants from Python source files via standard-library AST."""

    medium = MediumType.CODE
    supported_extensions = (".py",)

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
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
                unit = "business_day" if "business" in lowered_name or "working" in lowered_name else "days"
                # Default renewal_notice in code constants is advance-notice ('before') unless tagged otherwise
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
                unit = "万元" if "wan" in lowered_name else "CNY"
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

            return None

        # Second pass: module assignments, class Pydantic Field constraints, function conditions
        def _visit_assignments(stmts: list[ast.stmt], scope_prefix: str = "") -> None:
            for node in stmts:
                if isinstance(node, ast.ClassDef):
                    _visit_assignments(node.body, scope_prefix=f"{node.name}.")
                    continue

                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _visit_function(node, f"{scope_prefix}{node.name}")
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
                            bound_val = _extract_literal(kw.value)
                            if bound_val is None:
                                continue
                            # Skip trivial non-negativity validation guards (e.g. ge=0, gt=0)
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
                                    )
                                )
                    continue

                # Case B: Direct scalar constant assignment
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

        def _visit_function(func: ast.FunctionDef | ast.AsyncFunctionDef, func_symbol: str) -> None:
            for sub in ast.walk(func):
                if not isinstance(sub, ast.Compare) or len(sub.ops) != 1 or len(sub.comparators) != 1:
                    continue
                cmp_op = AST_COMPARE_OP_MAP.get(type(sub.ops[0]))
                if cmp_op is None:
                    continue

                left_name = _get_name(sub.left)
                right_name = _get_name(sub.comparators[0])
                left_lit = _extract_literal(sub.left)
                right_lit = _extract_literal(sub.comparators[0])

                var_name: Optional[str] = None
                const_val: Any = None
                effective_op = cmp_op

                if left_name and right_lit is not None:
                    var_name = left_name
                    const_val = right_lit
                elif right_name and left_lit is not None:
                    var_name = right_name
                    const_val = left_lit
                    effective_op = FLIPPED_OP_MAP.get(cmp_op, cmp_op)

                if not var_name or const_val is None:
                    continue

                spec = registry.match_code_identifier(var_name)
                if spec is None:
                    continue

                lineno = getattr(sub, "lineno", 1)
                end_lineno = getattr(sub, "end_lineno", lineno)
                excerpt = _line_excerpt(lineno, end_lineno)

                # If this branch is an early-rejection guard (e.g. `if notice_days < 3: return False`),
                # invert strict rejection inequality to the acceptance invariant (`>= 3`).
                if _is_rejection_guard(func, sub):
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
                        )
                    )

        _visit_assignments(tree.body)
        return invariants


def _is_rejection_guard(func: ast.AST, compare_node: ast.Compare) -> bool:
    """Detect guard clauses like `if x > 14: raise ValueError(...)` or `return False`."""
    for node in ast.walk(func):
        if isinstance(node, ast.If) and node.test is compare_node:
            if len(node.body) == 1:
                stmt = node.body[0]
                if isinstance(stmt, ast.Raise):
                    return True
                if isinstance(stmt, ast.Return):
                    val = _extract_literal(stmt.value) if stmt.value is not None else None
                    if val is False:
                        return True
    return False

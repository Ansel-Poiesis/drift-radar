"""Tree-sitter polyglot AST extractors for Go (`.go`) and Java (`.java`) enterprise services."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Optional

from drift_radar.concepts import ConceptRegistry, ConceptSpec
from drift_radar.conditions import deduplicate_conditions, normalize_code_condition
from drift_radar.extractors.base import BaseExtractor, rel_posix_path
from drift_radar.extractors.ts_js import (
    FLIPPED_OP_MAP,
    VERSION_COMMENT_RE,
    _build_quantity,
    _camel_to_snake,
    _node_text,
    _parse_literal,
)
from drift_radar.models import (
    ArtifactSource,
    AtomicInvariant,
    ConditionPredicate,
    MediumType,
    NormalizedQuantity,
    Operator,
)
from drift_radar.normalizer import normalize_operator

JAVA_ANNOTATION_OPS: dict[str, Operator] = {
    "max": Operator.LTE,
    "decimalmax": Operator.LTE,
    "min": Operator.GTE,
    "decimalmin": Operator.GTE,
}

_FALLBACK_ASSIGN_RE = re.compile(
    r"\b(?:const|var|final\s+[A-Za-z0-9_<>\[\]]+)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:[A-Za-z0-9_\[\]]+\s*)?=\s*(?P<val>true|false|\"[^\"]+\"|-?\d+(?:[_\d]*)(?:\.\d+)?)"
)


def _get_go_parser():
    try:
        import tree_sitter
        import tree_sitter_go as tsgo

        return tree_sitter.Parser(tree_sitter.Language(tsgo.language()))
    except Exception:
        return None


def _get_java_parser():
    try:
        import tree_sitter
        import tree_sitter_java as tsjava

        return tree_sitter.Parser(tree_sitter.Language(tsjava.language()))
    except Exception:
        return None


def _clean_numeric_literal(raw: str) -> Optional[bool | float | str]:
    cleaned = raw.strip()
    if cleaned.endswith(("L", "l", "F", "f", "D", "d")) and len(cleaned) > 1 and cleaned[:-1].replace(".", "", 1).replace("_", "").lstrip("-").isdigit():
        cleaned = cleaned[:-1]
    return _parse_literal(cleaned)


def _extract_generic_conditions(node, source_bytes: bytes, *, negated: bool = False) -> list[ConditionPredicate]:
    if node is None:
        return []
    if node.type in {"parenthesized_expression"} and node.named_children:
        return _extract_generic_conditions(node.named_children[0], source_bytes, negated=negated)
    if node.type == "unary_expression":
        txt = _node_text(node, source_bytes).strip()
        if txt.startswith("!") and node.named_children:
            return _extract_generic_conditions(node.named_children[0], source_bytes, negated=not negated)
    if node.type == "binary_expression":
        op_node = node.child_by_field_name("operator")
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if op_node is None or left is None or right is None:
            return []
        op_txt = _node_text(op_node, source_bytes).strip()
        if op_txt == "&&" and not negated:
            return deduplicate_conditions(
                _extract_generic_conditions(left, source_bytes, negated=False)
                + _extract_generic_conditions(right, source_bytes, negated=False)
            )
        l_txt = _node_text(left, source_bytes).strip().split(".")[-1]
        r_lit = _clean_numeric_literal(_node_text(right, source_bytes))
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", l_txt) and r_lit is not None:
            p = normalize_code_condition(l_txt, op_txt, r_lit, negated=negated)
            return [p] if p else []
        r_txt = _node_text(right, source_bytes).strip().split(".")[-1]
        l_lit = _clean_numeric_literal(_node_text(left, source_bytes))
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", r_txt) and l_lit is not None:
            op_map = {"<=": ">=", "<": ">", ">=": "<=", ">": "<", "==": "==", "!=": "!="}
            p = normalize_code_condition(r_txt, op_map.get(op_txt, op_txt), l_lit, negated=negated)
            return [p] if p else []
    # Java string equality: tier.equals("vip")
    if node.type == "method_invocation":
        txt = _node_text(node, source_bytes).strip()
        m = re.match(r"([A-Za-z_][A-Za-z0-9_.]*)\.equals(?:IgnoreCase)?\(\s*\"([^\"]+)\"\s*\)", txt)
        if m:
            var = m.group(1).split(".")[-1]
            p = normalize_code_condition(var, "==", m.group(2), negated=negated)
            return [p] if p else []
    return []


class GoCodeExtractor(BaseExtractor):
    """Extract business invariants from Go (`.go`) source files via Tree-sitter AST."""

    medium = MediumType.CODE
    supported_extensions = (".go",)

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        text = path.read_text(encoding="utf-8-sig")
        lines = text.splitlines()
        rel_path = rel_posix_path(path, root_dir)

        parser = _get_go_parser()
        if parser is None:
            return self._fallback_extract(lines, rel_path, registry, method="go_constant")

        source_bytes = text.encode("utf-8")
        root = parser.parse(source_bytes).root_node
        doc_version: Optional[str] = None
        companion_tax_basis: Optional[str] = None
        const_table: dict[str, bool | float | str] = {}

        for raw_line in lines:
            vm = VERSION_COMMENT_RE.search(raw_line)
            if vm and doc_version is None:
                doc_version = vm.group(1)

        def _collect_meta(node) -> None:
            nonlocal doc_version, companion_tax_basis
            if node.type in {"const_spec", "var_spec"}:
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                if name_node and val_node:
                    ident = _node_text(name_node, source_bytes).strip()
                    lit = _clean_numeric_literal(_node_text(val_node, source_bytes))
                    if lit is not None:
                        const_table[ident] = lit
                        snake = _camel_to_snake(ident)
                        if ("policy_version" in snake or "rules_version" in snake) and isinstance(lit, str):
                            if doc_version is None:
                                doc_version = lit
                        if "tax_inclusive" in snake and isinstance(lit, bool):
                            companion_tax_basis = "tax_inclusive" if lit else "tax_exclusive"
                        elif "tax_exclusive" in snake and isinstance(lit, bool):
                            companion_tax_basis = "tax_exclusive" if lit else "tax_inclusive"
            for child in node.children:
                _collect_meta(child)

        _collect_meta(root)
        invariants: list[AtomicInvariant] = []
        seen: set[tuple[int, str, str]] = set()

        def _line_excerpt(lineno: int) -> str:
            return lines[lineno - 1].strip()[:240] if 1 <= lineno <= len(lines) else ""

        def _emit(
            spec: ConceptSpec,
            qty: NormalizedQuantity,
            *,
            lineno: int,
            end_lineno: int,
            symbol: str,
            method: str,
            conditions: list[ConditionPredicate],
        ) -> None:
            sig = (lineno, spec.key, "|".join(c.display() for c in conditions))
            if sig in seen:
                return
            seen.add(sig)
            invariants.append(
                AtomicInvariant(
                    concept_key=spec.key,
                    concept_label=spec.label,
                    conditions=list(conditions),
                    quantity=qty,
                    source=ArtifactSource(
                        path=rel_path,
                        medium=MediumType.CODE,
                        line_start=lineno,
                        line_end=max(lineno, end_lineno),
                        symbol=symbol,
                        excerpt=_line_excerpt(lineno),
                        doc_version=doc_version,
                    ),
                    extraction_method=method,
                    confidence=0.95,
                )
            )

        def _resolve_val(node) -> Optional[bool | float | str]:
            txt = _node_text(node, source_bytes).strip()
            lit = _clean_numeric_literal(txt)
            if lit is not None:
                return lit
            return const_table.get(txt)

        def _visit(node, active_conditions: list[ConditionPredicate], *, in_rej: bool = False) -> None:
            if node.type == "if_statement":
                cond = node.child_by_field_name("condition")
                cons = node.child_by_field_name("consequence")
                alt = node.child_by_field_name("alternative")
                cons_txt = _node_text(cons, source_bytes) if cons else ""
                is_rej = bool(re.search(r"\breturn\s+(?:false|.*errors\.New|.*fmt\.Errorf)", cons_txt)) and len(cons_txt.splitlines()) <= 4
                cond_preds = _extract_generic_conditions(cond, source_bytes, negated=False)
                combined = deduplicate_conditions(list(active_conditions) + cond_preds)
                if cond:
                    _visit(cond, combined, in_rej=is_rej)
                if cons:
                    _visit(cons, combined, in_rej=False)
                if alt:
                    neg_preds = _extract_generic_conditions(cond, source_bytes, negated=True)
                    _visit(alt, deduplicate_conditions(list(active_conditions) + neg_preds), in_rej=False)
                return

            if node.type in {"const_spec", "var_spec"}:
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                if name_node and val_node:
                    ident = _node_text(name_node, source_bytes).strip()
                    lit = _clean_numeric_literal(_node_text(val_node, source_bytes))
                    snake = _camel_to_snake(ident)
                    spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                    if spec and lit is not None:
                        lineno = node.start_point[0] + 1
                        inferred_op = spec.default_operator
                        if snake.startswith("max_") or snake.endswith("_limit"):
                            inferred_op = Operator.LTE
                        elif snake.startswith("min_"):
                            inferred_op = Operator.GTE
                        qty = _build_quantity(
                            spec,
                            lit,
                            operator=inferred_op,
                            ident=snake,
                            comment=_line_excerpt(lineno),
                            companion_tax_basis=companion_tax_basis,
                        )
                        if qty:
                            _emit(
                                spec,
                                qty,
                                lineno=lineno,
                                end_lineno=node.end_point[0] + 1,
                                symbol=f"go.{ident}",
                                method="go_constant",
                                conditions=active_conditions,
                            )
                            return

            elif node.type == "binary_expression":
                op_node = node.child_by_field_name("operator")
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if op_node and left and right:
                    op_txt = _node_text(op_node, source_bytes).strip()
                    if op_txt in {"<=", ">=", "<", ">", "==", "!="}:
                        l_txt = _node_text(left, source_bytes).strip().split(".")[-1]
                        r_txt = _node_text(right, source_bytes).strip().split(".")[-1]
                        l_val = _resolve_val(left)
                        r_val = _resolve_val(right)
                        var_name: Optional[str] = None
                        const_val: Any = None
                        eff_op = normalize_operator(op_txt)
                        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", l_txt) and r_val is not None:
                            var_name, const_val = l_txt, r_val
                        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", r_txt) and l_val is not None:
                            var_name, const_val = r_txt, l_val
                            eff_op = FLIPPED_OP_MAP.get(eff_op, eff_op)
                        if var_name and isinstance(const_val, (int, float)) and not isinstance(const_val, bool):
                            snake = _camel_to_snake(var_name)
                            spec = registry.match_code_identifier(snake) or registry.match_code_identifier(var_name)
                            if spec:
                                if in_rej:
                                    eff_op = {
                                        Operator.GT: Operator.LTE,
                                        Operator.GTE: Operator.LT,
                                        Operator.LT: Operator.GTE,
                                        Operator.LTE: Operator.GT,
                                    }.get(eff_op, eff_op)
                                if not (const_val == 0.0 and eff_op in {Operator.GTE, Operator.GT}):
                                    lineno = node.start_point[0] + 1
                                    qty = _build_quantity(
                                        spec,
                                        float(const_val),
                                        operator=eff_op,
                                        ident=snake,
                                        comment=_line_excerpt(lineno),
                                        companion_tax_basis=companion_tax_basis,
                                    )
                                    if qty:
                                        _emit(
                                            spec,
                                            qty,
                                            lineno=lineno,
                                            end_lineno=node.end_point[0] + 1,
                                            symbol=f"go.guard.{var_name}",
                                            method="go_compare",
                                            conditions=active_conditions,
                                        )

            for child in node.children:
                _visit(child, active_conditions, in_rej=in_rej)

        _visit(root, [])
        return invariants

    def _fallback_extract(
        self, lines: list[str], rel_path: str, registry: ConceptRegistry, *, method: str
    ) -> list[AtomicInvariant]:
        out: list[AtomicInvariant] = []
        active_conds: list[ConditionPredicate] = []
        cond_re = re.compile(
            r"\bif\s*\(?\s*(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*(?P<op>==|!=|<=|>=|<|>)\s*(?:\"([^\"]+)\"|'([^']+)'|(-?\d+(?:\.\d+)?))"
        )
        cmp_re = re.compile(
            r"\b(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?P<op><=|>=|<|>|==|!=)\s*(?P<num>\d+(?:\.\d+)?)\b"
        )
        for lineno, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if stripped == "}":
                active_conds = []
                continue
            cm_if = cond_re.search(raw_line)
            if cm_if:
                c_val = cm_if.group(3) or cm_if.group(4) or (float(cm_if.group(5)) if cm_if.group(5) else None)
                if c_val is not None:
                    cp = normalize_code_condition(cm_if.group("var"), cm_if.group("op"), c_val)
                    if cp is not None:
                        active_conds = [cp]

            m = _FALLBACK_ASSIGN_RE.search(raw_line)
            if m:
                ident = m.group("name")
                snake = _camel_to_snake(ident)
                spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                lit = _clean_numeric_literal(m.group("val"))
                if spec and lit is not None:
                    qty = _build_quantity(
                        spec, lit, operator=spec.default_operator, ident=snake, comment=raw_line, companion_tax_basis=None
                    )
                    if qty:
                        out.append(
                            AtomicInvariant(
                                concept_key=spec.key,
                                concept_label=spec.label,
                                conditions=list(active_conds),
                                quantity=qty,
                                source=ArtifactSource(
                                    path=rel_path,
                                    medium=MediumType.CODE,
                                    line_start=lineno,
                                    line_end=lineno,
                                    symbol=ident,
                                    excerpt=stripped[:240],
                                ),
                                extraction_method=method,
                                confidence=0.88,
                            )
                        )
                        continue

            for cm in cmp_re.finditer(raw_line):
                ident = cm.group("name")
                snake = _camel_to_snake(ident)
                spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                if spec is None:
                    continue
                op = normalize_operator(cm.group("op"), default=spec.default_operator)
                num = float(cm.group("num"))
                if num == 0.0 and op in {Operator.GTE, Operator.GT}:
                    continue
                qty = _build_quantity(
                    spec, num, operator=op, ident=snake, comment=raw_line, companion_tax_basis=None
                )
                if qty:
                    out.append(
                        AtomicInvariant(
                            concept_key=spec.key,
                            concept_label=spec.label,
                            conditions=list(active_conds),
                            quantity=qty,
                            source=ArtifactSource(
                                path=rel_path,
                                medium=MediumType.CODE,
                                line_start=lineno,
                                line_end=lineno,
                                symbol=f"guard.{ident}",
                                excerpt=stripped[:240],
                            ),
                            extraction_method=method.replace("constant", "compare"),
                            confidence=0.88,
                        )
                    )
        return out


class JavaCodeExtractor(BaseExtractor):
    """Extract business invariants from Java (`.java`) constants, Bean Validation annotations, and guards."""

    medium = MediumType.CODE
    supported_extensions = (".java",)

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        text = path.read_text(encoding="utf-8-sig")
        lines = text.splitlines()
        rel_path = rel_posix_path(path, root_dir)

        parser = _get_java_parser()
        if parser is None:
            return GoCodeExtractor()._fallback_extract(lines, rel_path, registry, method="java_constant")

        source_bytes = text.encode("utf-8")
        root = parser.parse(source_bytes).root_node
        doc_version: Optional[str] = None
        companion_tax_basis: Optional[str] = None
        const_table: dict[str, bool | float | str] = {}

        for raw_line in lines:
            vm = VERSION_COMMENT_RE.search(raw_line)
            if vm and doc_version is None:
                doc_version = vm.group(1)

        def _collect_meta(node) -> None:
            nonlocal doc_version, companion_tax_basis
            if node.type == "variable_declarator":
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                if name_node and val_node:
                    ident = _node_text(name_node, source_bytes).strip()
                    lit = _clean_numeric_literal(_node_text(val_node, source_bytes))
                    if lit is not None:
                        const_table[ident] = lit
                        snake = _camel_to_snake(ident)
                        if ("policy_version" in snake or "rules_version" in snake) and isinstance(lit, str):
                            if doc_version is None:
                                doc_version = lit
                        if "tax_inclusive" in snake and isinstance(lit, bool):
                            companion_tax_basis = "tax_inclusive" if lit else "tax_exclusive"
                        elif "tax_exclusive" in snake and isinstance(lit, bool):
                            companion_tax_basis = "tax_exclusive" if lit else "tax_inclusive"
            for child in node.children:
                _collect_meta(child)

        _collect_meta(root)
        invariants: list[AtomicInvariant] = []
        seen: set[tuple[int, str, str]] = set()

        def _line_excerpt(lineno: int) -> str:
            return lines[lineno - 1].strip()[:240] if 1 <= lineno <= len(lines) else ""

        def _emit(
            spec: ConceptSpec,
            qty: NormalizedQuantity,
            *,
            lineno: int,
            end_lineno: int,
            symbol: str,
            method: str,
            conditions: list[ConditionPredicate],
        ) -> None:
            sig = (lineno, spec.key, "|".join(c.display() for c in conditions))
            if sig in seen:
                return
            seen.add(sig)
            invariants.append(
                AtomicInvariant(
                    concept_key=spec.key,
                    concept_label=spec.label,
                    conditions=list(conditions),
                    quantity=qty,
                    source=ArtifactSource(
                        path=rel_path,
                        medium=MediumType.CODE,
                        line_start=lineno,
                        line_end=max(lineno, end_lineno),
                        symbol=symbol,
                        excerpt=_line_excerpt(lineno),
                        doc_version=doc_version,
                    ),
                    extraction_method=method,
                    confidence=0.95,
                )
            )

        def _inspect_field_annotations(field_node, active_conditions: list[ConditionPredicate]) -> None:
            """Extract `@Max(14)` / `@DecimalMax("0.05")` annotations on Java DTO fields."""
            decl = None
            for child in field_node.children:
                if child.type == "variable_declarator":
                    decl = child
                    break
            if decl is None:
                return
            name_node = decl.child_by_field_name("name")
            if name_node is None:
                return
            ident = _node_text(name_node, source_bytes).strip()
            snake = _camel_to_snake(ident)
            spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
            if spec is None:
                return

            for child in field_node.children:
                if child.type != "modifiers":
                    continue
                for mod in child.children:
                    if mod.type == "annotation":
                        ann_txt = _node_text(mod, source_bytes)
                        m = re.match(r"@(Max|Min|DecimalMax|DecimalMin)\s*\(\s*(?:value\s*=\s*)?\"?(-?\d+(?:\.\d+)?)\"?", ann_txt)
                        if m:
                            op = JAVA_ANNOTATION_OPS[m.group(1).lower()]
                            num = float(m.group(2))
                            if num == 0.0 and op in {Operator.GTE, Operator.GT}:
                                continue
                            lineno = mod.start_point[0] + 1
                            qty = _build_quantity(
                                spec,
                                num,
                                operator=op,
                                ident=snake,
                                comment=f"{ann_txt} {_line_excerpt(decl.start_point[0] + 1)}",
                                companion_tax_basis=companion_tax_basis,
                            )
                            if qty:
                                _emit(
                                    spec,
                                    qty,
                                    lineno=lineno,
                                    end_lineno=decl.end_point[0] + 1,
                                    symbol=f"java.@{m.group(1)}.{ident}",
                                    method="java_annotation",
                                    conditions=active_conditions,
                                )

        def _resolve_val(node) -> Optional[bool | float | str]:
            txt = _node_text(node, source_bytes).strip()
            lit = _clean_numeric_literal(txt)
            if lit is not None:
                return lit
            return const_table.get(txt)

        def _visit(node, active_conditions: list[ConditionPredicate], *, in_rej: bool = False) -> None:
            if node.type == "if_statement":
                cond = node.child_by_field_name("condition")
                cons = node.child_by_field_name("consequence")
                alt = node.child_by_field_name("alternative")
                cons_txt = _node_text(cons, source_bytes) if cons else ""
                is_rej = bool(re.search(r"\b(?:throw\s+new|return\s+false)\b", cons_txt)) and len(cons_txt.splitlines()) <= 4
                cond_preds = _extract_generic_conditions(cond, source_bytes, negated=False)
                combined = deduplicate_conditions(list(active_conditions) + cond_preds)
                if cond:
                    _visit(cond, combined, in_rej=is_rej)
                if cons:
                    _visit(cons, combined, in_rej=False)
                if alt:
                    neg_preds = _extract_generic_conditions(cond, source_bytes, negated=True)
                    _visit(alt, deduplicate_conditions(list(active_conditions) + neg_preds), in_rej=False)
                return

            if node.type == "field_declaration":
                _inspect_field_annotations(node, active_conditions)

            if node.type == "variable_declarator":
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                if name_node and val_node:
                    ident = _node_text(name_node, source_bytes).strip()
                    lit = _clean_numeric_literal(_node_text(val_node, source_bytes))
                    snake = _camel_to_snake(ident)
                    spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                    if spec and lit is not None:
                        lineno = node.start_point[0] + 1
                        inferred_op = spec.default_operator
                        if snake.startswith("max_") or snake.endswith("_limit"):
                            inferred_op = Operator.LTE
                        elif snake.startswith("min_"):
                            inferred_op = Operator.GTE
                        qty = _build_quantity(
                            spec,
                            lit,
                            operator=inferred_op,
                            ident=snake,
                            comment=_line_excerpt(lineno),
                            companion_tax_basis=companion_tax_basis,
                        )
                        if qty:
                            _emit(
                                spec,
                                qty,
                                lineno=lineno,
                                end_lineno=node.end_point[0] + 1,
                                symbol=f"java.{ident}",
                                method="java_constant",
                                conditions=active_conditions,
                            )
                            return

            elif node.type == "binary_expression":
                op_node = node.child_by_field_name("operator")
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if op_node and left and right:
                    op_txt = _node_text(op_node, source_bytes).strip()
                    if op_txt in {"<=", ">=", "<", ">", "==", "!="}:
                        l_txt = _node_text(left, source_bytes).strip().split(".")[-1]
                        r_txt = _node_text(right, source_bytes).strip().split(".")[-1]
                        l_val = _resolve_val(left)
                        r_val = _resolve_val(right)
                        var_name: Optional[str] = None
                        const_val: Any = None
                        eff_op = normalize_operator(op_txt)
                        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", l_txt) and r_val is not None:
                            var_name, const_val = l_txt, r_val
                        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", r_txt) and l_val is not None:
                            var_name, const_val = r_txt, l_val
                            eff_op = FLIPPED_OP_MAP.get(eff_op, eff_op)
                        if var_name and isinstance(const_val, (int, float)) and not isinstance(const_val, bool):
                            snake = _camel_to_snake(var_name)
                            spec = registry.match_code_identifier(snake) or registry.match_code_identifier(var_name)
                            if spec:
                                if in_rej:
                                    eff_op = {
                                        Operator.GT: Operator.LTE,
                                        Operator.GTE: Operator.LT,
                                        Operator.LT: Operator.GTE,
                                        Operator.LTE: Operator.GT,
                                    }.get(eff_op, eff_op)
                                if not (const_val == 0.0 and eff_op in {Operator.GTE, Operator.GT}):
                                    lineno = node.start_point[0] + 1
                                    qty = _build_quantity(
                                        spec,
                                        float(const_val),
                                        operator=eff_op,
                                        ident=snake,
                                        comment=_line_excerpt(lineno),
                                        companion_tax_basis=companion_tax_basis,
                                    )
                                    if qty:
                                        _emit(
                                            spec,
                                            qty,
                                            lineno=lineno,
                                            end_lineno=node.end_point[0] + 1,
                                            symbol=f"java.guard.{var_name}",
                                            method="java_compare",
                                            conditions=active_conditions,
                                        )

            for child in node.children:
                _visit(child, active_conditions, in_rej=in_rej)

        _visit(root, [])
        return invariants

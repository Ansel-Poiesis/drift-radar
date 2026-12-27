"""Tree-sitter polyglot AST extractors for Go (`.go`) and Java (`.java`) enterprise services.

v3.0 upgrades:
  - Cross-file `ProjectSymbolTable` integration (`symbol_table=None` default for backward compatibility).
  - Constant folding & duration/decimal constructors: Go `14 * 24 * time.Hour`, Java `Duration.ofDays(14)` /
    `BigDecimal.valueOf(0.05)`, arithmetic expressions (`BASE * 2`, `7 * 24 * 3600`).
  - Full boolean `condition_expr` JSON AST (`&&`, `||`, `!`, De Morgan `else`) + flat `conditions`.
  - Java `@Min`/`@Max` dual-bound interval folding and exact source character `span` recording.
"""

from __future__ import annotations

import re
from pathlib import Path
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
from drift_radar.normalizer import make_interval_quantity, normalize_operator
from drift_radar.redaction import is_sensitive_key, redact_secrets
from drift_radar.symbol_table import ProjectSymbolTable, eval_text_const_expr

JAVA_ANNOTATION_OPS: dict[str, Operator] = {
    "max": Operator.LTE,
    "decimalmax": Operator.LTE,
    "min": Operator.GTE,
    "decimalmin": Operator.GTE,
}

_FALLBACK_ASSIGN_RE = re.compile(
    r"\b(?:const|var|final\s+[A-Za-z0-9_<>\[\].]+)\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:[A-Za-z0-9_\[\].]+\s*)?=\s*(?P<val>[^;\n]+)"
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
    if (
        cleaned.endswith(("L", "l", "F", "f", "D", "d"))
        and len(cleaned) > 1
        and cleaned[:-1].replace(".", "", 1).replace("_", "").lstrip("-").isdigit()
    ):
        cleaned = cleaned[:-1]
    return _parse_literal(cleaned)


def _extract_generic_condition_expr(node, source_bytes: bytes, *, negated: bool = False) -> Optional[dict[str, Any]]:
    """Extract full boolean `condition_expr` AST (`&&`, `||`, `!`, `.equals(...)`) for Go/Java."""
    if node is None:
        return None
    if node.type in {"parenthesized_expression"} and node.named_children:
        return _extract_generic_condition_expr(node.named_children[0], source_bytes, negated=negated)
    if node.type == "unary_expression":
        txt = _node_text(node, source_bytes).strip()
        if txt.startswith("!") and node.named_children:
            return _extract_generic_condition_expr(node.named_children[0], source_bytes, negated=not negated)
    if node.type == "binary_expression":
        op_node = node.child_by_field_name("operator")
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if op_node is None or left is None or right is None:
            return None
        op_txt = _node_text(op_node, source_bytes).strip()
        if op_txt == "&&":
            l_e = _extract_generic_condition_expr(left, source_bytes, negated=False)
            r_e = _extract_generic_condition_expr(right, source_bytes, negated=False)
            inner = make_and_expr([l_e, r_e])
            if inner is None:
                return None
            return make_not_expr(inner) if negated else inner
        if op_txt == "||":
            l_e = _extract_generic_condition_expr(left, source_bytes, negated=False)
            r_e = _extract_generic_condition_expr(right, source_bytes, negated=False)
            if l_e is None or r_e is None:
                return None
            inner = make_or_expr([l_e, r_e])
            if inner is None:
                return None
            return make_not_expr(inner) if negated else inner
        l_txt = _node_text(left, source_bytes).strip().split(".")[-1]
        r_lit = _clean_numeric_literal(_node_text(right, source_bytes))
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", l_txt) and r_lit is not None:
            p = normalize_code_condition(l_txt, op_txt, r_lit, negated=negated)
            return make_atom_expr(p) if p else None
        r_txt = _node_text(right, source_bytes).strip().split(".")[-1]
        l_lit = _clean_numeric_literal(_node_text(left, source_bytes))
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", r_txt) and l_lit is not None:
            op_map = {"<=": ">=", "<": ">", ">=": "<=", ">": "<", "==": "==", "!=": "!="}
            p = normalize_code_condition(r_txt, op_map.get(op_txt, op_txt), l_lit, negated=negated)
            return make_atom_expr(p) if p else None
    if node.type == "method_invocation":
        txt = _node_text(node, source_bytes).strip()
        m = re.match(r"([A-Za-z_][A-Za-z0-9_.]*)\.equals(?:IgnoreCase)?\(\s*\"([^\"]+)\"\s*\)", txt)
        if m:
            var = m.group(1).split(".")[-1]
            p = normalize_code_condition(var, "==", m.group(2), negated=negated)
            return make_atom_expr(p) if p else None
    if node.type == "identifier":
        ident = _node_text(node, source_bytes).strip()
        if ident:
            p = normalize_code_condition(ident, "==", True, negated=negated)
            return make_atom_expr(p) if p else None
    return None


class GoCodeExtractor(BaseExtractor):
    """Extract business invariants from Go (`.go`) source files via Tree-sitter AST."""

    medium = MediumType.CODE
    supported_extensions = (".go",)

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
        symbol_table: Optional[ProjectSymbolTable] = None,
    ) -> list[AtomicInvariant]:
        text = path.read_text(encoding="utf-8-sig")
        lines = text.splitlines()
        rel_path = rel_posix_path(path, root_dir)

        parser = _get_go_parser()
        if parser is None:
            return self._fallback_extract(lines, rel_path, registry, method="go_constant", lang="go", symbol_table=symbol_table)

        source_bytes = text.encode("utf-8")
        line_index = LineOffsetIndex(text)
        root = parser.parse(source_bytes).root_node
        doc_version: Optional[str] = None
        companion_tax_basis: Optional[str] = None
        const_table: dict[str, tuple[bool | float | int | str, Optional[str]]] = {}
        raw_expr_table: dict[str, str] = {}

        for raw_line in lines:
            vm = VERSION_COMMENT_RE.search(raw_line)
            if vm and doc_version is None:
                doc_version = vm.group(1)

        def _go_lookup(name: str, *, note_sink: Optional[list[str]] = None) -> Any:
            if name in const_table:
                return const_table[name]
            if name in raw_expr_table:
                return raw_expr_table[name]
            if symbol_table is not None:
                if "." in name:
                    pkg, sym = name.rsplit(".", 1)
                    entry = symbol_table.lookup(sym, preferred_module=pkg, exclude_path=rel_path)
                    if entry is None:
                        entry = symbol_table.lookup(sym, exclude_path=rel_path)
                else:
                    entry = symbol_table.lookup(name, exclude_path=rel_path)
                if entry is not None:
                    if note_sink is not None:
                        note_sink.append(f"跨文件符号解析自 {entry.source_path}:{entry.line_start}")
                    return (entry.value, entry.unit_hint)
            return None

        def _collect_meta(node) -> None:
            if node.type in {"const_spec", "var_spec"}:
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                if name_node and val_node:
                    ident = _node_text(name_node, source_bytes).strip()
                    if ident and not is_sensitive_key(ident):
                        val_txt = _node_text(val_node, source_bytes).strip()
                        lit = _clean_numeric_literal(val_txt)
                        if lit is not None:
                            const_table[ident] = (lit, None)
                        else:
                            raw_expr_table[ident] = val_txt
            for child in node.children:
                _collect_meta(child)

        _collect_meta(root)
        for ident, expr_s in list(raw_expr_table.items()):
            if ident in const_table:
                continue
            val, unit = eval_text_const_expr(expr_s, _go_lookup, lang="go")
            if val is not None and isinstance(val, (bool, int, float, str)):
                const_table[ident] = (val, unit)

        for ident, (val, _) in const_table.items():
            snake = _camel_to_snake(ident)
            if ("policy_version" in snake or "rules_version" in snake) and isinstance(val, str):
                if doc_version is None:
                    doc_version = val
            if "tax_inclusive" in snake and isinstance(val, bool):
                companion_tax_basis = "tax_inclusive" if val else "tax_exclusive"
            elif "tax_exclusive" in snake and isinstance(val, bool):
                companion_tax_basis = "tax_exclusive" if val else "tax_inclusive"

        invariants: list[AtomicInvariant] = []
        seen: set[tuple[int, str, str, str]] = set()

        def _line_excerpt(lineno: int) -> str:
            return redact_secrets(lines[lineno - 1].strip())[:240] if 1 <= lineno <= len(lines) else ""

        def _emit(
            spec: ConceptSpec,
            qty: NormalizedQuantity,
            *,
            lineno: int,
            end_lineno: int,
            symbol: str,
            method: str,
            active_expr: Optional[dict[str, Any]],
            span: Optional[tuple[int, int]] = None,
            notes: Optional[str] = None,
        ) -> None:
            sig = (lineno, spec.key, condition_expr_signature(active_expr), qty.operator.value)
            if sig in seen:
                return
            seen.add(sig)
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
                        line_end=max(lineno, end_lineno),
                        symbol=symbol,
                        excerpt=_line_excerpt(lineno),
                        doc_version=doc_version,
                        span=span,
                    ),
                    extraction_method=method,
                    confidence=0.95,
                    notes=notes,
                )
            )

        def _resolve_val(node) -> tuple[Optional[bool | float | int | str], Optional[str], Optional[str]]:
            txt = _node_text(node, source_bytes).strip()
            lit = _clean_numeric_literal(txt)
            if lit is not None:
                return lit, None, None
            notes: list[str] = []
            hit = _go_lookup(txt, note_sink=notes)
            if isinstance(hit, tuple) and len(hit) == 2:
                return hit[0], hit[1], (notes[0] if notes else None)
            val, unit = eval_text_const_expr(txt, lambda n: _go_lookup(n, note_sink=notes), lang="go")
            if val is not None:
                return val, unit, (notes[0] if notes else None)
            return None, None, None

        def _visit(node, active_expr: Optional[dict[str, Any]], *, in_rej: bool = False) -> None:
            if node.type == "if_statement":
                cond = node.child_by_field_name("condition")
                cons = node.child_by_field_name("consequence")
                alt = node.child_by_field_name("alternative")
                cons_txt = _node_text(cons, source_bytes) if cons else ""
                is_rej = (
                    bool(re.search(r"\breturn\s+(?:false|.*errors\.New|.*fmt\.Errorf)", cons_txt))
                    and len(cons_txt.splitlines()) <= 4
                )
                pos_expr = _extract_generic_condition_expr(cond, source_bytes, negated=False)
                combined = make_and_expr([active_expr, pos_expr])
                if cond:
                    _visit(cond, combined, in_rej=is_rej)
                if cons:
                    _visit(cons, combined, in_rej=False)
                if alt:
                    neg_expr = _extract_generic_condition_expr(cond, source_bytes, negated=True)
                    _visit(alt, make_and_expr([active_expr, neg_expr]), in_rej=False)
                return

            if node.type in {"const_spec", "var_spec"}:
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                if name_node and val_node:
                    ident = _node_text(name_node, source_bytes).strip()
                    if is_sensitive_key(ident):
                        return
                    snake = _camel_to_snake(ident)
                    spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                    if spec:
                        val, unit, note = _resolve_val(val_node)
                        if val is not None:
                            lineno = node.start_point[0] + 1
                            inferred_op = spec.default_operator
                            if snake.startswith("max_") or snake.endswith("_limit"):
                                inferred_op = Operator.LTE
                            elif snake.startswith("min_"):
                                inferred_op = Operator.GTE
                            qty = _build_quantity(
                                spec,
                                val,
                                operator=inferred_op,
                                ident=snake,
                                comment=_line_excerpt(lineno),
                                companion_tax_basis=companion_tax_basis,
                                unit_hint=unit,
                            )
                            if qty:
                                _emit(
                                    spec,
                                    qty,
                                    lineno=lineno,
                                    end_lineno=node.end_point[0] + 1,
                                    symbol=f"go.{ident}",
                                    method="go_constant",
                                    active_expr=active_expr,
                                    span=line_index.ts_span(node),
                                    notes=note,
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
                        l_val, l_unit, l_note = _resolve_val(left)
                        r_val, r_unit, r_note = _resolve_val(right)
                        var_name: Optional[str] = None
                        const_val: Any = None
                        const_unit: Optional[str] = None
                        sym_note: Optional[str] = None
                        eff_op = normalize_operator(op_txt)
                        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", l_txt) and r_val is not None:
                            var_name, const_val, const_unit, sym_note = l_txt, r_val, r_unit, r_note
                        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", r_txt) and l_val is not None:
                            var_name, const_val, const_unit, sym_note = r_txt, l_val, l_unit, l_note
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
                                        unit_hint=const_unit,
                                    )
                                    if qty:
                                        _emit(
                                            spec,
                                            qty,
                                            lineno=lineno,
                                            end_lineno=node.end_point[0] + 1,
                                            symbol=f"go.guard.{var_name}",
                                            method="go_compare",
                                            active_expr=active_expr,
                                            span=line_index.ts_span(node),
                                            notes=sym_note,
                                        )

            for child in node.children:
                _visit(child, active_expr, in_rej=in_rej)

        _visit(root, None)
        return invariants

    def _fallback_extract(
        self,
        lines: list[str],
        rel_path: str,
        registry: ConceptRegistry,
        *,
        method: str,
        lang: str = "generic",
        symbol_table: Optional[ProjectSymbolTable] = None,
    ) -> list[AtomicInvariant]:
        out: list[AtomicInvariant] = []
        active_conds: list[ConditionPredicate] = []
        local_vals: dict[str, tuple[Any, Optional[str]]] = {}
        cond_re = re.compile(
            r"\bif\s*\(?\s*(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*(?P<op>==|!=|<=|>=|<|>)\s*(?:\"([^\"]+)\"|'([^']+)'|(-?\d+(?:\.\d+)?))"
        )
        cmp_re = re.compile(
            r"\b(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?P<op><=|>=|<|>|==|!=)\s*(?P<rhs>[A-Za-z0-9_.\s*+\-/()]+?)(?:\s*(?:\)|&&|\|\||\{|;|$))"
        )

        def _fb_lookup(sym: str) -> Any:
            if sym in local_vals:
                return local_vals[sym]
            if symbol_table is not None:
                if "." in sym:
                    mod, attr = sym.rsplit(".", 1)
                    e = symbol_table.lookup(attr, preferred_module=mod, exclude_path=rel_path) or symbol_table.lookup(attr, exclude_path=rel_path)
                else:
                    e = symbol_table.lookup(sym, exclude_path=rel_path)
                if e is not None:
                    return (e.value, e.unit_hint)
            return None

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
                if is_sensitive_key(ident):
                    continue
                val, unit = eval_text_const_expr(m.group("val"), _fb_lookup, lang=lang)
                if val is not None:
                    local_vals[ident] = (val, unit)
                snake = _camel_to_snake(ident)
                spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                if spec and val is not None:
                    qty = _build_quantity(
                        spec, val, operator=spec.default_operator, ident=snake, comment=raw_line, companion_tax_basis=None, unit_hint=unit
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
                                    excerpt=redact_secrets(stripped)[:240],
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
                rhs_val, rhs_unit = eval_text_const_expr(cm.group("rhs").strip(), _fb_lookup, lang=lang)
                if not isinstance(rhs_val, (int, float)) or isinstance(rhs_val, bool):
                    continue
                if rhs_val == 0.0 and op in {Operator.GTE, Operator.GT}:
                    continue
                qty = _build_quantity(
                    spec, float(rhs_val), operator=op, ident=snake, comment=raw_line, companion_tax_basis=None, unit_hint=rhs_unit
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
                                excerpt=redact_secrets(stripped)[:240],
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
        symbol_table: Optional[ProjectSymbolTable] = None,
    ) -> list[AtomicInvariant]:
        text = path.read_text(encoding="utf-8-sig")
        lines = text.splitlines()
        rel_path = rel_posix_path(path, root_dir)

        parser = _get_java_parser()
        if parser is None:
            return GoCodeExtractor()._fallback_extract(
                lines, rel_path, registry, method="java_constant", lang="java", symbol_table=symbol_table
            )

        source_bytes = text.encode("utf-8")
        line_index = LineOffsetIndex(text)
        root = parser.parse(source_bytes).root_node
        doc_version: Optional[str] = None
        companion_tax_basis: Optional[str] = None
        const_table: dict[str, tuple[bool | float | int | str, Optional[str]]] = {}
        raw_expr_table: dict[str, str] = {}

        for raw_line in lines:
            vm = VERSION_COMMENT_RE.search(raw_line)
            if vm and doc_version is None:
                doc_version = vm.group(1)

        def _java_lookup(name: str, *, note_sink: Optional[list[str]] = None) -> Any:
            if name in const_table:
                return const_table[name]
            if name in raw_expr_table:
                return raw_expr_table[name]
            if symbol_table is not None:
                if "." in name:
                    cls_name, attr = name.rsplit(".", 1)
                    entry = symbol_table.lookup(attr, preferred_module=cls_name, exclude_path=rel_path)
                    if entry is None:
                        entry = symbol_table.lookup(attr, exclude_path=rel_path)
                else:
                    entry = symbol_table.lookup(name, exclude_path=rel_path)
                if entry is not None:
                    if note_sink is not None:
                        note_sink.append(f"跨文件符号解析自 {entry.source_path}:{entry.line_start}")
                    return (entry.value, entry.unit_hint)
            return None

        def _collect_meta(node) -> None:
            if node.type == "variable_declarator":
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                if name_node and val_node:
                    ident = _node_text(name_node, source_bytes).strip()
                    if ident and not is_sensitive_key(ident):
                        val_txt = _node_text(val_node, source_bytes).strip()
                        lit = _clean_numeric_literal(val_txt)
                        if lit is not None:
                            const_table[ident] = (lit, None)
                        else:
                            raw_expr_table[ident] = val_txt
            for child in node.children:
                _collect_meta(child)

        _collect_meta(root)
        for ident, expr_s in list(raw_expr_table.items()):
            if ident in const_table:
                continue
            val, unit = eval_text_const_expr(expr_s, _java_lookup, lang="java")
            if val is not None and isinstance(val, (bool, int, float, str)):
                const_table[ident] = (val, unit)

        for ident, (val, _) in const_table.items():
            snake = _camel_to_snake(ident)
            if ("policy_version" in snake or "rules_version" in snake) and isinstance(val, str):
                if doc_version is None:
                    doc_version = val
            if "tax_inclusive" in snake and isinstance(val, bool):
                companion_tax_basis = "tax_inclusive" if val else "tax_exclusive"
            elif "tax_exclusive" in snake and isinstance(val, bool):
                companion_tax_basis = "tax_exclusive" if val else "tax_inclusive"

        invariants: list[AtomicInvariant] = []
        seen: set[tuple[int, str, str, str]] = set()

        def _line_excerpt(lineno: int) -> str:
            return redact_secrets(lines[lineno - 1].strip())[:240] if 1 <= lineno <= len(lines) else ""

        def _emit(
            spec: ConceptSpec,
            qty: NormalizedQuantity,
            *,
            lineno: int,
            end_lineno: int,
            symbol: str,
            method: str,
            active_expr: Optional[dict[str, Any]],
            span: Optional[tuple[int, int]] = None,
            notes: Optional[str] = None,
        ) -> None:
            sig = (lineno, spec.key, condition_expr_signature(active_expr), qty.operator.value)
            if sig in seen:
                return
            seen.add(sig)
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
                        line_end=max(lineno, end_lineno),
                        symbol=symbol,
                        excerpt=_line_excerpt(lineno),
                        doc_version=doc_version,
                        span=span,
                    ),
                    extraction_method=method,
                    confidence=0.95,
                    notes=notes,
                )
            )

        def _inspect_field_annotations(field_node, active_expr: Optional[dict[str, Any]]) -> None:
            """Extract `@Min`/`@Max`/`@DecimalMin`/`@DecimalMax` annotations on Java DTO fields (with dual-bound folding)."""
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
            if is_sensitive_key(ident):
                return
            snake = _camel_to_snake(ident)
            spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
            if spec is None:
                return

            collected: list[tuple[str, Operator, float, int, Any, str]] = []
            for child in field_node.children:
                if child.type != "modifiers":
                    continue
                for mod in child.children:
                    if mod.type == "annotation":
                        ann_txt = _node_text(mod, source_bytes)
                        m = re.match(
                            r"@(Max|Min|DecimalMax|DecimalMin)\s*\(\s*(?:value\s*=\s*)?\"?(-?\d+(?:\.\d+)?)\"?",
                            ann_txt,
                        )
                        if m:
                            op = JAVA_ANNOTATION_OPS[m.group(1).lower()]
                            num = float(m.group(2))
                            if num <= 0.0 and op in {Operator.GTE, Operator.GT}:
                                continue
                            collected.append((m.group(1), op, num, mod.start_point[0] + 1, mod, ann_txt))

            if not collected:
                return
            lowers = [c for c in collected if c[1] in {Operator.GTE, Operator.GT}]
            uppers = [c for c in collected if c[1] in {Operator.LTE, Operator.LT}]
            if len(lowers) == 1 and len(uppers) == 1:
                lo_a, lo_op, lo_v, lo_lno, _, lo_txt = lowers[0]
                hi_a, hi_op, hi_v, hi_lno, _, hi_txt = uppers[0]
                q_lo = _build_quantity(spec, lo_v, operator=lo_op, ident=snake, comment=f"{lo_txt} {_line_excerpt(decl.start_point[0] + 1)}", companion_tax_basis=companion_tax_basis)
                q_hi = _build_quantity(spec, hi_v, operator=hi_op, ident=snake, comment=f"{hi_txt} {_line_excerpt(decl.start_point[0] + 1)}", companion_tax_basis=companion_tax_basis)
                if q_lo and q_hi:
                    iv_q = make_interval_quantity(q_lo, q_hi, lower_inclusive=True, upper_inclusive=True)
                    if iv_q:
                        _emit(
                            spec,
                            iv_q,
                            lineno=min(lo_lno, hi_lno),
                            end_lineno=decl.end_point[0] + 1,
                            symbol=f"java.@{lo_a}..@{hi_a}.{ident}",
                            method="java_annotation",
                            active_expr=active_expr,
                            span=line_index.ts_span(field_node),
                        )
                        return

            for ann_name, op, num, lno, mod_node, ann_txt in collected:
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
                        lineno=lno,
                        end_lineno=decl.end_point[0] + 1,
                        symbol=f"java.@{ann_name}.{ident}",
                        method="java_annotation",
                        active_expr=active_expr,
                        span=line_index.ts_span(mod_node),
                    )

        def _resolve_val(node) -> tuple[Optional[bool | float | int | str], Optional[str], Optional[str]]:
            txt = _node_text(node, source_bytes).strip()
            lit = _clean_numeric_literal(txt)
            if lit is not None:
                return lit, None, None
            notes: list[str] = []
            hit = _java_lookup(txt, note_sink=notes)
            if isinstance(hit, tuple) and len(hit) == 2:
                return hit[0], hit[1], (notes[0] if notes else None)
            val, unit = eval_text_const_expr(txt, lambda n: _java_lookup(n, note_sink=notes), lang="java")
            if val is not None:
                return val, unit, (notes[0] if notes else None)
            return None, None, None

        def _visit(node, active_expr: Optional[dict[str, Any]], *, in_rej: bool = False) -> None:
            if node.type == "if_statement":
                cond = node.child_by_field_name("condition")
                cons = node.child_by_field_name("consequence")
                alt = node.child_by_field_name("alternative")
                cons_txt = _node_text(cons, source_bytes) if cons else ""
                is_rej = (
                    bool(re.search(r"\b(?:throw\s+new|return\s+false)\b", cons_txt))
                    and len(cons_txt.splitlines()) <= 4
                )
                pos_expr = _extract_generic_condition_expr(cond, source_bytes, negated=False)
                combined = make_and_expr([active_expr, pos_expr])
                if cond:
                    _visit(cond, combined, in_rej=is_rej)
                if cons:
                    _visit(cons, combined, in_rej=False)
                if alt:
                    neg_expr = _extract_generic_condition_expr(cond, source_bytes, negated=True)
                    _visit(alt, make_and_expr([active_expr, neg_expr]), in_rej=False)
                return

            if node.type == "field_declaration":
                _inspect_field_annotations(node, active_expr)

            if node.type == "variable_declarator":
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                if name_node and val_node:
                    ident = _node_text(name_node, source_bytes).strip()
                    if is_sensitive_key(ident):
                        return
                    snake = _camel_to_snake(ident)
                    spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                    if spec:
                        val, unit, note = _resolve_val(val_node)
                        if val is not None:
                            lineno = node.start_point[0] + 1
                            inferred_op = spec.default_operator
                            if snake.startswith("max_") or snake.endswith("_limit"):
                                inferred_op = Operator.LTE
                            elif snake.startswith("min_"):
                                inferred_op = Operator.GTE
                            qty = _build_quantity(
                                spec,
                                val,
                                operator=inferred_op,
                                ident=snake,
                                comment=_line_excerpt(lineno),
                                companion_tax_basis=companion_tax_basis,
                                unit_hint=unit,
                            )
                            if qty:
                                _emit(
                                    spec,
                                    qty,
                                    lineno=lineno,
                                    end_lineno=node.end_point[0] + 1,
                                    symbol=f"java.{ident}",
                                    method="java_constant",
                                    active_expr=active_expr,
                                    span=line_index.ts_span(node),
                                    notes=note,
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
                        l_val, l_unit, l_note = _resolve_val(left)
                        r_val, r_unit, r_note = _resolve_val(right)
                        var_name: Optional[str] = None
                        const_val: Any = None
                        const_unit: Optional[str] = None
                        sym_note: Optional[str] = None
                        eff_op = normalize_operator(op_txt)
                        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", l_txt) and r_val is not None:
                            var_name, const_val, const_unit, sym_note = l_txt, r_val, r_unit, r_note
                        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", r_txt) and l_val is not None:
                            var_name, const_val, const_unit, sym_note = r_txt, l_val, l_unit, l_note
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
                                        unit_hint=const_unit,
                                    )
                                    if qty:
                                        _emit(
                                            spec,
                                            qty,
                                            lineno=lineno,
                                            end_lineno=node.end_point[0] + 1,
                                            symbol=f"java.guard.{var_name}",
                                            method="java_compare",
                                            active_expr=active_expr,
                                            span=line_index.ts_span(node),
                                            notes=sym_note,
                                        )

            for child in node.children:
                _visit(child, active_expr, in_rej=in_rej)

        _visit(root, None)
        return invariants

"""TypeScript and JavaScript rule extractor powered by Tree-sitter AST (with regex fallback).

Extracts:
  - Module constants (`export const ... = ...`) and object literal config properties
  - Zod schema validation bounds (`z.number().max(14)` / `.min(...)` / `.lte(...)`)
  - Conditional guard comparisons (`if (daysSincePurchase <= 14)`) with enclosing `if`
    cohort predicates (`customer_tier`, `contract_phase`, etc.) for Z3 SMT solving
  - Same-file constant propagation (`if (days <= MAX_REFUND_WINDOW_DAYS)`)
"""

from __future__ import annotations

import re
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
    detect_tax_basis,
    detect_temporal_polarity,
    normalize_boolean,
    normalize_currency,
    normalize_duration,
    normalize_operator,
    normalize_rate,
    normalize_version,
)
from drift_radar.symbol_table import ProjectSymbolTable

# Regex fallbacks (used when tree-sitter packages are not installed)
TS_CONST_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)"
    r"(?:\s*:\s*[^=]+)?\s*=\s*(?P<val>[^;]+?)\s*;?\s*(?://(?P<comment>.*))?$"
)
TS_PROP_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*(?P<val>(?:true|false|['\"][^'\"]+['\"]|-?\d+(?:\.\d+)?))\s*,?\s*(?://(?P<comment>.*))?$"
)
ZOD_BOUND_RE = re.compile(
    r"(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*z\.number\(\)[^;\n]*?\.(?P<method>max|min|lte|gte|lt|gt)\(\s*(?P<num>\d+(?:\.\d+)?)\s*\)"
)
TS_COMPARE_RE = re.compile(
    r"\b(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*(?P<op><=|>=|<|>|===|==|!==|!=)\s*(?P<num>\d+(?:\.\d+)?)\b"
)
VERSION_COMMENT_RE = re.compile(
    r"(?:policy[_\s-]*version|策略版本|制度版本)\s*[:：=]\s*['\"]?(v?\d+(?:\.\d+){1,3})['\"]?",
    re.IGNORECASE,
)

FLIPPED_OP_MAP: dict[Operator, Operator] = {
    Operator.LTE: Operator.GTE,
    Operator.LT: Operator.GT,
    Operator.GTE: Operator.LTE,
    Operator.GT: Operator.LT,
    Operator.EQ: Operator.EQ,
    Operator.NEQ: Operator.NEQ,
}

ZOD_BOUND_METHODS = {"max", "min", "lte", "gte", "lt", "gt"}


def _get_ts_parser(suffix: str):
    """Return a Tree-sitter Parser for .ts/.tsx/.js if available, else None."""
    try:
        import tree_sitter
    except ImportError:
        return None
    try:
        if suffix == ".tsx":
            import tree_sitter_typescript as tst

            return tree_sitter.Parser(tree_sitter.Language(tst.language_tsx()))
        if suffix in {".ts", ".mts", ".cts"}:
            import tree_sitter_typescript as tst

            return tree_sitter.Parser(tree_sitter.Language(tst.language_typescript()))
        import tree_sitter_javascript as tsj

        return tree_sitter.Parser(tree_sitter.Language(tsj.language()))
    except Exception:
        return None


def _camel_to_snake(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def _parse_literal(raw: str) -> Optional[bool | float | str]:
    cleaned = raw.strip()
    if cleaned.lower() == "true":
        return True
    if cleaned.lower() == "false":
        return False
    if (cleaned.startswith('"') and cleaned.endswith('"')) or (
        cleaned.startswith("'") and cleaned.endswith("'")
    ) or (cleaned.startswith("`") and cleaned.endswith("`")):
        return cleaned[1:-1]
    try:
        return float(cleaned.replace("_", ""))
    except ValueError:
        return None


def _build_quantity(
    spec: ConceptSpec,
    value: bool | float | str,
    *,
    operator: Operator,
    ident: str,
    comment: str,
    companion_tax_basis: Optional[str],
) -> Optional[NormalizedQuantity]:
    ctx = f"{ident} {comment}".strip()
    if spec.dimension == "version":
        return normalize_version(str(value))
    if spec.dimension == "boolean":
        if isinstance(value, bool):
            return normalize_boolean(value, context_text=ctx)
        return normalize_boolean(str(value), context_text=ctx)
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None

    if spec.dimension == "duration":
        unit = "工作日" if ("business" in ctx.lower() or "working" in ctx.lower() or "工作日" in ctx) else "自然日"
        explicit_basis = "business_day" if unit == "工作日" else None
        pol = detect_temporal_polarity(ctx)
        qty = normalize_duration(
            value,
            unit,
            operator=operator,
            context_text=ctx,
            explicit_basis=explicit_basis,
            raw_value=f"{value:g}",
        )
        if pol and not qty.polarity:
            qty.polarity = pol
        return qty

    if spec.dimension == "currency":
        unit = "万元" if ("wan" in ident.lower() or "万元" in comment) else "元"
        return normalize_currency(
            value,
            unit,
            operator=operator,
            context_text=ctx,
            explicit_basis=companion_tax_basis,
            raw_value=f"{value:g}",
        )

    if spec.dimension == "rate":
        explicit_tax = detect_tax_basis(ctx) or companion_tax_basis
        return normalize_rate(
            value,
            "",
            operator=operator,
            context_text=ctx,
            explicit_basis=explicit_tax,
            raw_value=f"{value:g}",
        )

    if spec.dimension == "count":
        return NormalizedQuantity(
            raw_value=f"{value:g}",
            value=float(value),
            canonical_unit="count",
            dimension="count",
            comparable_value=float(value),
            operator=operator,
        )
    return None


def _node_text(node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _extract_ts_identifier(node, source_bytes: bytes) -> Optional[str]:
    if node is None:
        return None
    if node.type in {"identifier", "property_identifier", "shorthand_property_identifier"}:
        return _node_text(node, source_bytes)
    if node.type == "member_expression":
        prop = node.child_by_field_name("property")
        if prop is not None:
            return _node_text(prop, source_bytes)
    return None


def _extract_ts_literal(node, source_bytes: bytes) -> Optional[bool | float | str]:
    if node is None:
        return None
    if node.type in {"number", "true", "false", "string"}:
        return _parse_literal(_node_text(node, source_bytes))
    if node.type == "unary_expression":
        text = _node_text(node, source_bytes).strip()
        if text.startswith("-"):
            inner = _parse_literal(text[1:].strip())
            if isinstance(inner, float):
                return -inner
    if node.type == "as_expression" and node.named_children:
        return _extract_ts_literal(node.named_children[0], source_bytes)
    return None


def _extract_ts_conditions(node, source_bytes: bytes, *, negated: bool = False) -> list[ConditionPredicate]:
    if node is None:
        return []
    if node.type == "parenthesized_expression" and node.named_children:
        return _extract_ts_conditions(node.named_children[0], source_bytes, negated=negated)
    if node.type == "unary_expression":
        txt = _node_text(node, source_bytes).strip()
        if txt.startswith("!") and node.named_children:
            return _extract_ts_conditions(node.named_children[0], source_bytes, negated=not negated)
    if node.type == "binary_expression":
        op_node = node.child_by_field_name("operator")
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if op_node is None or left is None or right is None:
            return []
        op_txt = _node_text(op_node, source_bytes).strip()
        if op_txt == "&&" and not negated:
            return deduplicate_conditions(
                _extract_ts_conditions(left, source_bytes, negated=False)
                + _extract_ts_conditions(right, source_bytes, negated=False)
            )
        l_name = _extract_ts_identifier(left, source_bytes)
        r_lit = _extract_ts_literal(right, source_bytes)
        if l_name and r_lit is not None:
            p = normalize_code_condition(l_name, op_txt, r_lit, negated=negated)
            return [p] if p else []
        r_name = _extract_ts_identifier(right, source_bytes)
        l_lit = _extract_ts_literal(left, source_bytes)
        if r_name and l_lit is not None:
            op_map = {"<=": ">=", "<": ">", ">=": "<=", ">": "<", "===": "==", "==": "==", "!==": "!=", "!=": "!="}
            p = normalize_code_condition(r_name, op_map.get(op_txt, op_txt), l_lit, negated=negated)
            return [p] if p else []
    if node.type in {"identifier", "member_expression"}:
        ident = _extract_ts_identifier(node, source_bytes)
        if ident:
            p = normalize_code_condition(ident, "==", True, negated=negated)
            return [p] if p else []
    return []


def _ts_consequence_is_rejection(node, source_bytes: bytes) -> bool:
    if node is None:
        return False
    txt = _node_text(node, source_bytes).strip()
    if "throw " in txt and len(txt.splitlines()) <= 3:
        return True
    if re.search(r"\breturn\s+false\b", txt) and len(txt.splitlines()) <= 3:
        return True
    return False


_TS_ENV_FALLBACK_RE = re.compile(
    r"(?:process\.env|import\.meta\.env)\.(?P<env>[A-Za-z_][A-Za-z0-9_]*)\s*(?:\?\?|\|\|)\s*(?P<val>true|false|'[^']*'|\"[^\"]*\"|-?\d+(?:[_\d]*)(?:\.\d+)?)"
)
_TS_IMPORT_RE = re.compile(
    r"import\s+\{([^}]+)\}\s+from\s+['\"]([^'\"]+)['\"]"
)


def _extract_ts_env_fallback(val_node, source_bytes: bytes) -> Optional[tuple[str, bool | float | str]]:
    """Extract `(env_key, fallback_val)` from `Number(process.env.X ?? 14)` or `process.env.X || '14'`."""
    if val_node is None:
        return None
    raw = _node_text(val_node, source_bytes)
    if "process.env" not in raw and "import.meta.env" not in raw:
        return None
    m = _TS_ENV_FALLBACK_RE.search(raw)
    if not m:
        return None
    lit = _parse_literal(m.group("val"))
    if isinstance(lit, str):
        # Convert numeric string defaults like `"14"` inside `Number(...)` or `parseInt(...)`
        parsed_num = _parse_literal(lit)
        if parsed_num is not None:
            lit = parsed_num
    if lit is None:
        return None
    return m.group("env"), lit


class TypeScriptCodeExtractor(BaseExtractor):
    """Extract business constants, object configs, Zod bounds, env fallbacks, and guards from TS/JS files."""

    medium = MediumType.CODE
    supported_extensions = (".ts", ".tsx", ".js", ".mjs", ".cjs")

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

        parser = _get_ts_parser(path.suffix.lower())
        if parser is not None:
            return self._extract_treesitter(parser, text, lines, rel_path, registry, symbol_table=symbol_table)
        return self._extract_regex_fallback(lines, rel_path, registry)

    def _extract_treesitter(
        self,
        parser,
        text: str,
        lines: list[str],
        rel_path: str,
        registry: ConceptRegistry,
        symbol_table: Optional[ProjectSymbolTable] = None,
    ) -> list[AtomicInvariant]:
        source_bytes = text.encode("utf-8")
        tree = parser.parse(source_bytes)
        root = tree.root_node

        doc_version: Optional[str] = None
        companion_tax_basis: Optional[str] = None
        const_table: dict[str, bool | float | str] = {}
        imported_symbols: dict[str, tuple[str, str]] = {}
        invariants: list[AtomicInvariant] = []
        seen: set[tuple[int, str, str]] = set()

        # Collect ES module named imports for cross-file symbol resolution
        for im in _TS_IMPORT_RE.finditer(text):
            mod_path = im.group(2)
            for part in im.group(1).split(","):
                part = part.strip()
                if not part:
                    continue
                if " as " in part:
                    orig, local = [x.strip() for x in part.split(" as ", 1)]
                else:
                    orig = local = part
                imported_symbols[local] = (mod_path, orig)

        # Pass 1: gather version comments, version constants, tax flags, and scalar const table
        for raw_line in lines:
            vm = VERSION_COMMENT_RE.search(raw_line)
            if vm and doc_version is None:
                doc_version = vm.group(1)

        def _collect_meta(node) -> None:
            nonlocal doc_version, companion_tax_basis
            if node.type == "variable_declarator":
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                ident = _extract_ts_identifier(name_node, source_bytes)
                lit = _extract_ts_literal(val_node, source_bytes)
                if ident and lit is not None:
                    const_table[ident] = lit
                    snake = _camel_to_snake(ident)
                    if ("policy_version" in snake or "rules_version" in snake) and isinstance(lit, str):
                        if doc_version is None:
                            doc_version = lit
                    if "tax_inclusive" in snake and isinstance(lit, bool):
                        companion_tax_basis = "tax_inclusive" if lit else "tax_exclusive"
                    elif "tax_exclusive" in snake and isinstance(lit, bool):
                        companion_tax_basis = "tax_exclusive" if lit else "tax_inclusive"
            elif node.type == "pair":
                key_node = node.child_by_field_name("key")
                val_node = node.child_by_field_name("value")
                ident = _extract_ts_identifier(key_node, source_bytes)
                lit = _extract_ts_literal(val_node, source_bytes)
                if ident and lit is not None:
                    snake = _camel_to_snake(ident)
                    if ("policy_version" in snake or "rules_version" in snake) and isinstance(lit, str):
                        if doc_version is None:
                            doc_version = lit
                    if "tax_inclusive" in snake and isinstance(lit, bool):
                        companion_tax_basis = "tax_inclusive" if lit else "tax_exclusive"
            for child in node.children:
                _collect_meta(child)

        _collect_meta(root)

        def _line_excerpt(lineno: int) -> str:
            if 1 <= lineno <= len(lines):
                return lines[lineno - 1].strip()[:240]
            return ""

        def _emit(
            spec: ConceptSpec,
            qty: NormalizedQuantity,
            *,
            lineno: int,
            end_lineno: int,
            symbol: str,
            method: str,
            conditions: list[ConditionPredicate],
            confidence: float = 0.96,
            notes: Optional[str] = None,
        ) -> None:
            cond_key = "|".join(c.display() for c in conditions)
            sig = (lineno, spec.key, cond_key)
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
                    confidence=confidence,
                    notes=notes,
                )
            )

        def _resolve_ts_val(node) -> tuple[Optional[bool | float | str], Optional[str]]:
            lit = _extract_ts_literal(node, source_bytes)
            if lit is not None:
                return lit, None
            ident = _extract_ts_identifier(node, source_bytes)
            if ident:
                if ident in const_table:
                    return const_table[ident], None
                if symbol_table is not None:
                    mod_hint, orig_name = imported_symbols.get(ident, (None, ident))
                    entry = symbol_table.lookup(orig_name, preferred_module=mod_hint, exclude_path=rel_path)
                    if entry is not None:
                        return entry.value, f"跨文件符号解析自 {entry.source_path}:{entry.line_start}"
            return None, None

        def _inspect_zod_chain(prop_name: str, expr_node, active_conditions: list[ConditionPredicate]) -> bool:
            """Extract `.max(N)` / `.min(N)` / `.lte(N)` / `.gte(N)` from Zod call chains (incl. imported consts)."""
            snake = _camel_to_snake(prop_name)
            spec = registry.match_code_identifier(snake) or registry.match_code_identifier(prop_name)
            if spec is None:
                return False
            found = False
            stack = [expr_node]
            while stack:
                cur = stack.pop()
                if cur.type == "call_expression":
                    fn = cur.child_by_field_name("function")
                    args = cur.child_by_field_name("arguments")
                    if fn is not None and fn.type == "member_expression" and args is not None:
                        method_node = fn.child_by_field_name("property")
                        method_name = _node_text(method_node, source_bytes).strip().lower() if method_node else ""
                        if method_name in ZOD_BOUND_METHODS and args.named_children:
                            arg_val, arg_note = _resolve_ts_val(args.named_children[0])
                            if isinstance(arg_val, (int, float)) and not isinstance(arg_val, bool):
                                op = normalize_operator(method_name, default=spec.default_operator)
                                if not (arg_val == 0.0 and op in {Operator.GTE, Operator.GT}):
                                    lineno = cur.start_point[0] + 1
                                    qty = _build_quantity(
                                        spec,
                                        float(arg_val),
                                        operator=op,
                                        ident=snake,
                                        comment=_line_excerpt(lineno),
                                        companion_tax_basis=companion_tax_basis,
                                    )
                                    if qty is not None:
                                        _emit(
                                            spec,
                                            qty,
                                            lineno=lineno,
                                            end_lineno=cur.end_point[0] + 1,
                                            symbol=f"zod.{prop_name}.{method_name}",
                                            method="ts_zod_schema",
                                            conditions=active_conditions,
                                            notes=arg_note,
                                        )
                                        found = True
                stack.extend(cur.children)
            return found

        def _visit(node, active_conditions: list[ConditionPredicate], *, in_rejection_cond: bool = False) -> None:
            ntype = node.type

            if ntype == "if_statement":
                cond_node = node.child_by_field_name("condition")
                cons_node = node.child_by_field_name("consequence")
                alt_node = node.child_by_field_name("alternative")

                is_rej = _ts_consequence_is_rejection(cons_node, source_bytes)
                cond_preds = _extract_ts_conditions(cond_node, source_bytes, negated=False)
                combined_cond = deduplicate_conditions(list(active_conditions) + cond_preds)

                if cond_node is not None:
                    _visit(cond_node, combined_cond, in_rejection_cond=is_rej)
                if cons_node is not None:
                    _visit(cons_node, combined_cond, in_rejection_cond=False)
                if alt_node is not None:
                    neg_preds = _extract_ts_conditions(cond_node, source_bytes, negated=True)
                    else_cond = deduplicate_conditions(list(active_conditions) + neg_preds)
                    _visit(alt_node, else_cond, in_rejection_cond=False)
                return

            if ntype == "variable_declarator":
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                ident = _extract_ts_identifier(name_node, source_bytes)
                if ident and val_node is not None:
                    snake = _camel_to_snake(ident)
                    spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                    env_fb = _extract_ts_env_fallback(val_node, source_bytes)
                    if spec is not None and env_fb is not None:
                        env_key, env_default = env_fb
                        lineno = node.start_point[0] + 1
                        inferred_op = spec.default_operator
                        if snake.startswith("max_") or snake.endswith("_limit"):
                            inferred_op = Operator.LTE
                        elif snake.startswith("min_"):
                            inferred_op = Operator.GTE
                        qty = _build_quantity(
                            spec,
                            env_default,
                            operator=inferred_op,
                            ident=snake,
                            comment=_line_excerpt(lineno),
                            companion_tax_basis=companion_tax_basis,
                        )
                        if qty is not None:
                            _emit(
                                spec,
                                qty,
                                lineno=lineno,
                                end_lineno=node.end_point[0] + 1,
                                symbol=f"{ident} (env:{env_key})",
                                method="ts_env_default",
                                conditions=active_conditions,
                                notes=f"环境变量 {env_key} 代码默认回退值",
                            )
                            return

                    lit = _extract_ts_literal(val_node, source_bytes)
                    if lit is not None and spec is not None:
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
                        if qty is not None:
                            _emit(
                                spec,
                                qty,
                                lineno=lineno,
                                end_lineno=node.end_point[0] + 1,
                                symbol=ident,
                                method="ts_constant",
                                conditions=active_conditions,
                            )
                            return

            elif ntype == "pair":
                key_node = node.child_by_field_name("key")
                val_node = node.child_by_field_name("value")
                ident = _extract_ts_identifier(key_node, source_bytes)
                if ident and val_node is not None:
                    if val_node.type == "call_expression":
                        if _inspect_zod_chain(ident, val_node, active_conditions):
                            return
                    lit = _extract_ts_literal(val_node, source_bytes)
                    if lit is not None:
                        snake = _camel_to_snake(ident)
                        spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                        if spec is not None:
                            lineno = node.start_point[0] + 1
                            qty = _build_quantity(
                                spec,
                                lit,
                                operator=spec.default_operator,
                                ident=snake,
                                comment=_line_excerpt(lineno),
                                companion_tax_basis=companion_tax_basis,
                            )
                            if qty is not None:
                                _emit(
                                    spec,
                                    qty,
                                    lineno=lineno,
                                    end_lineno=node.end_point[0] + 1,
                                    symbol=ident,
                                    method="ts_constant",
                                    conditions=active_conditions,
                                )
                                return

            elif ntype == "binary_expression":
                op_node = node.child_by_field_name("operator")
                left = node.child_by_field_name("left")
                right = node.child_by_field_name("right")
                if op_node is not None and left is not None and right is not None:
                    op_txt = _node_text(op_node, source_bytes).strip()
                    if op_txt in {"<=", ">=", "<", ">", "==", "===", "!=", "!=="}:
                        l_name = _extract_ts_identifier(left, source_bytes)
                        r_name = _extract_ts_identifier(right, source_bytes)
                        l_val, l_note = _resolve_ts_val(left)
                        r_val, r_note = _resolve_ts_val(right)
                        op_norm_raw = "==" if op_txt == "===" else ("!=" if op_txt == "!==" else op_txt)
                        var_name: Optional[str] = None
                        const_val: Any = None
                        sym_note: Optional[str] = None
                        eff_op = normalize_operator(op_norm_raw)
                        if l_name and r_val is not None:
                            var_name, const_val, sym_note = l_name, r_val, r_note
                        elif r_name and l_val is not None:
                            var_name, const_val, sym_note = r_name, l_val, l_note
                            eff_op = FLIPPED_OP_MAP.get(eff_op, eff_op)
                        if var_name and isinstance(const_val, (int, float)) and not isinstance(const_val, bool):
                            snake = _camel_to_snake(var_name)
                            spec = registry.match_code_identifier(snake) or registry.match_code_identifier(var_name)
                            if spec is not None:
                                if in_rejection_cond:
                                    inv_map = {
                                        Operator.GT: Operator.LTE,
                                        Operator.GTE: Operator.LT,
                                        Operator.LT: Operator.GTE,
                                        Operator.LTE: Operator.GT,
                                    }
                                    eff_op = inv_map.get(eff_op, eff_op)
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
                                    if qty is not None:
                                        _emit(
                                            spec,
                                            qty,
                                            lineno=lineno,
                                            end_lineno=node.end_point[0] + 1,
                                            symbol=f"guard.{var_name}",
                                            method="ts_compare",
                                            conditions=active_conditions,
                                            confidence=0.93,
                                            notes=sym_note,
                                        )

            for child in node.children:
                _visit(child, active_conditions, in_rejection_cond=in_rejection_cond)

        _visit(root, [])
        return invariants

    def _extract_regex_fallback(
        self,
        lines: list[str],
        rel_path: str,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        doc_version: Optional[str] = None
        companion_tax_basis: Optional[str] = None
        invariants: list[AtomicInvariant] = []

        for raw_line in lines:
            vm = VERSION_COMMENT_RE.search(raw_line)
            if vm and doc_version is None:
                doc_version = vm.group(1)
            cm = TS_CONST_RE.match(raw_line) or TS_PROP_RE.match(raw_line)
            if cm:
                snake = _camel_to_snake(cm.group("name"))
                lit = _parse_literal(cm.group("val"))
                if ("policy_version" in snake or "rules_version" in snake) and isinstance(lit, str) and doc_version is None:
                    doc_version = lit
                if "tax_inclusive" in snake and isinstance(lit, bool):
                    companion_tax_basis = "tax_inclusive" if lit else "tax_exclusive"

        seen_line_keys: set[tuple[int, str]] = set()
        for lineno, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("//") or stripped.startswith("*"):
                continue

            zm = ZOD_BOUND_RE.search(raw_line)
            if zm:
                ident = zm.group("name")
                snake = _camel_to_snake(ident)
                spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                if spec is not None:
                    method = zm.group("method").lower()
                    num = float(zm.group("num"))
                    op = normalize_operator(method, default=spec.default_operator)
                    if not (num == 0.0 and op in {Operator.GTE, Operator.GT}):
                        qty = _build_quantity(
                            spec, num, operator=op, ident=snake, comment=raw_line, companion_tax_basis=companion_tax_basis
                        )
                        if qty is not None and (lineno, spec.key) not in seen_line_keys:
                            seen_line_keys.add((lineno, spec.key))
                            invariants.append(
                                AtomicInvariant(
                                    concept_key=spec.key,
                                    concept_label=spec.label,
                                    quantity=qty,
                                    source=ArtifactSource(
                                        path=rel_path,
                                        medium=MediumType.CODE,
                                        line_start=lineno,
                                        line_end=lineno,
                                        symbol=f"zod.{ident}.{method}",
                                        excerpt=stripped[:240],
                                        doc_version=doc_version,
                                    ),
                                    extraction_method="ts_zod_schema",
                                    confidence=0.95,
                                )
                            )
                            continue

            am = TS_CONST_RE.match(raw_line) or TS_PROP_RE.match(raw_line)
            if am:
                ident = am.group("name")
                snake = _camel_to_snake(ident)
                comment = (am.group("comment") or "").strip()
                lit = _parse_literal(am.group("val"))
                spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                if spec is not None and lit is not None:
                    qty = _build_quantity(
                        spec, lit, operator=spec.default_operator, ident=snake, comment=comment, companion_tax_basis=companion_tax_basis
                    )
                    if qty is not None and (lineno, spec.key) not in seen_line_keys:
                        seen_line_keys.add((lineno, spec.key))
                        invariants.append(
                            AtomicInvariant(
                                concept_key=spec.key,
                                concept_label=spec.label,
                                quantity=qty,
                                source=ArtifactSource(
                                    path=rel_path,
                                    medium=MediumType.CODE,
                                    line_start=lineno,
                                    line_end=lineno,
                                    symbol=ident,
                                    excerpt=stripped[:240],
                                    doc_version=doc_version,
                                ),
                                extraction_method="ts_constant",
                                confidence=0.95,
                            )
                        )
                        continue

            for cmp_match in TS_COMPARE_RE.finditer(raw_line):
                ident = cmp_match.group("name")
                snake = _camel_to_snake(ident)
                spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                if spec is None:
                    continue
                op_raw = cmp_match.group("op")
                if op_raw == "===":
                    op_raw = "=="
                elif op_raw == "!==":
                    op_raw = "!="
                op = normalize_operator(op_raw, default=spec.default_operator)
                num = float(cmp_match.group("num"))
                if num == 0.0 and op in {Operator.GTE, Operator.GT}:
                    continue
                qty = _build_quantity(
                    spec, num, operator=op, ident=snake, comment=raw_line, companion_tax_basis=companion_tax_basis
                )
                if qty is not None and (lineno, spec.key) not in seen_line_keys:
                    seen_line_keys.add((lineno, spec.key))
                    invariants.append(
                        AtomicInvariant(
                            concept_key=spec.key,
                            concept_label=spec.label,
                            quantity=qty,
                            source=ArtifactSource(
                                path=rel_path,
                                medium=MediumType.CODE,
                                line_start=lineno,
                                line_end=lineno,
                                symbol=f"guard.{ident}",
                                excerpt=stripped[:240],
                                doc_version=doc_version,
                            ),
                            extraction_method="ts_compare",
                            confidence=0.9,
                        )
                    )

        return invariants

"""TypeScript and JavaScript rule extractor powered by Tree-sitter AST (with regex fallback).

v3.0 upgrades:
  - Constant folding (`BASE * 2`, `7 * 24 * 3600`, `2_000 * 100`), `as const`, `satisfies`, and `enum` support.
  - Top-level and nested Zod chains (`z.number().min(1).max(30)`, `z.coerce.number()`) with dual-bound
    interval folding (`lower_inclusive` / `upper_inclusive`) preventing intra-file FP.
  - Full boolean `condition_expr` JSON AST (`&&`, `||`, `!`, De Morgan `else`) + flat `conditions`.
  - Exact character `span` recording on `ArtifactSource`.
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
from drift_radar.symbol_table import ProjectSymbolTable, eval_text_const_expr

# Regex fallbacks (used when tree-sitter packages are not installed)
TS_CONST_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)"
    r"(?:\s*:\s*[^=]+)?\s*=\s*(?P<val>[^;]+?)\s*;?\s*(?://(?P<comment>.*))?$"
)
TS_PROP_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*(?P<val>(?:true|false|['\"][^'\"]+['\"]|-?\d+(?:[_\d]*)(?:\.\d+)?))\s*,?\s*(?://(?P<comment>.*))?$"
)
ZOD_CHAIN_LINE_RE = re.compile(
    r"(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*(?::|=)\s*z\.(?:coerce\.)?(?:number|string)\(\)(?P<chain>[^;\n,}]*)"
)
ZOD_METHOD_RE = re.compile(r"\.(?P<method>max|min|lte|gte|lt|gt)\(\s*(?P<num>-?\d+(?:[_\d]*)(?:\.\d+)?)\s*\)")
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
    unit_hint: Optional[str] = None,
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
        unit = unit_hint or infer_unit_from_identifier(ident, comment, "duration")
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
        unit = unit_hint or infer_unit_from_identifier(ident, comment, "currency")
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
        unit = unit_hint or infer_unit_from_identifier(ident, comment, "rate")
        return normalize_rate(
            value,
            unit,
            operator=operator,
            context_text=ctx,
            explicit_basis=explicit_tax,
            raw_value=f"{value:g}",
        )

    if spec.dimension == "throughput":
        unit = unit_hint or infer_unit_from_identifier(ident, comment, "throughput")
        return normalize_throughput(
            value,
            unit,
            operator=operator,
            context_text=ctx,
            raw_value=f"{value:g} {unit}".strip(),
        )

    if spec.dimension == "data_size":
        unit = unit_hint or infer_unit_from_identifier(ident, comment, "data_size")
        return normalize_data_size(
            value,
            unit,
            operator=operator,
            context_text=ctx,
            raw_value=f"{value:g} {unit}".strip(),
        )

    if spec.dimension == "count":
        low_id = ident.lower()
        if any(low_id.endswith(s) for s in ("_qps", "_rps", "_rpm", "_rph", "_rpd")):
            unit = infer_unit_from_identifier(ident, comment, "throughput")
            return normalize_throughput(
                value,
                unit,
                operator=operator,
                context_text=ctx,
                raw_value=f"{value:g} {unit}".strip(),
            )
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
    if node.type == "parenthesized_expression" and node.named_children:
        return _extract_ts_literal(node.named_children[0], source_bytes)
    if node.type == "unary_expression":
        text = _node_text(node, source_bytes).strip()
        if text.startswith("-"):
            inner = _parse_literal(text[1:].strip())
            if isinstance(inner, float):
                return -inner
    if node.type in {"as_expression", "satisfies_expression", "non_null_expression"} and node.named_children:
        return _extract_ts_literal(node.named_children[0], source_bytes)
    return None


def _extract_ts_condition_expr(node, source_bytes: bytes, *, negated: bool = False) -> Optional[dict[str, Any]]:
    """Extract a full boolean `condition_expr` JSON AST (`&&`, `||`, `!`, De Morgan `else`) from TS/JS."""
    if node is None:
        return None
    if node.type == "parenthesized_expression" and node.named_children:
        return _extract_ts_condition_expr(node.named_children[0], source_bytes, negated=negated)
    if node.type == "unary_expression":
        txt = _node_text(node, source_bytes).strip()
        if txt.startswith("!") and node.named_children:
            return _extract_ts_condition_expr(node.named_children[0], source_bytes, negated=not negated)
    if node.type == "binary_expression":
        op_node = node.child_by_field_name("operator")
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if op_node is None or left is None or right is None:
            return None
        op_txt = _node_text(op_node, source_bytes).strip()
        if op_txt == "&&":
            l_e = _extract_ts_condition_expr(left, source_bytes, negated=False)
            r_e = _extract_ts_condition_expr(right, source_bytes, negated=False)
            inner = make_and_expr([l_e, r_e])
            if inner is None:
                return None
            return make_not_expr(inner) if negated else inner
        if op_txt == "||":
            l_e = _extract_ts_condition_expr(left, source_bytes, negated=False)
            r_e = _extract_ts_condition_expr(right, source_bytes, negated=False)
            if l_e is None or r_e is None:
                return None
            inner = make_or_expr([l_e, r_e])
            if inner is None:
                return None
            return make_not_expr(inner) if negated else inner
        l_name = _extract_ts_identifier(left, source_bytes)
        r_lit = _extract_ts_literal(right, source_bytes)
        if l_name and r_lit is not None:
            p = normalize_code_condition(l_name, op_txt, r_lit, negated=negated)
            return make_atom_expr(p) if p else None
        r_name = _extract_ts_identifier(right, source_bytes)
        l_lit = _extract_ts_literal(left, source_bytes)
        if r_name and l_lit is not None:
            op_map = {"<=": ">=", "<": ">", ">=": "<=", ">": "<", "===": "==", "==": "==", "!==": "!=", "!=": "!="}
            p = normalize_code_condition(r_name, op_map.get(op_txt, op_txt), l_lit, negated=negated)
            return make_atom_expr(p) if p else None
    if node.type in {"identifier", "member_expression"}:
        ident = _extract_ts_identifier(node, source_bytes)
        if ident:
            p = normalize_code_condition(ident, "==", True, negated=negated)
            return make_atom_expr(p) if p else None
    return None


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
_TS_IMPORT_RE = re.compile(r"import\s+\{([^}]+)\}\s+from\s+['\"]([^'\"]+)['\"]")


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
    env_key = m.group("env")
    if is_sensitive_key(env_key):
        return None
    lit = _parse_literal(m.group("val"))
    if isinstance(lit, str):
        parsed_num = _parse_literal(lit)
        if parsed_num is not None:
            lit = parsed_num
    if lit is None:
        return None
    return env_key, lit


def _match_zod_spec(registry: ConceptRegistry, prop_name: str) -> tuple[Optional[ConceptSpec], str]:
    snake = _camel_to_snake(prop_name)
    candidates = [snake, prop_name]
    for suf in ("_schema", "_validator", "_rule", "_field"):
        if snake.endswith(suf) and len(snake) > len(suf) + 2:
            candidates.append(snake[: -len(suf)])
    for cand in candidates:
        spec = registry.match_code_identifier(cand)
        if spec is not None:
            return spec, cand
    return None, snake


class TypeScriptCodeExtractor(BaseExtractor):
    """Extract business constants, object configs, enums, Zod bounds, env fallbacks, and guards from TS/JS files."""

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
        line_index = LineOffsetIndex(text)
        tree = parser.parse(source_bytes)
        root = tree.root_node

        doc_version: Optional[str] = None
        companion_tax_basis: Optional[str] = None
        const_table: dict[str, tuple[bool | float | int | str, Optional[str]]] = {}
        raw_expr_table: dict[str, str] = {}
        imported_symbols: dict[str, tuple[str, str]] = {}
        invariants: list[AtomicInvariant] = []
        seen: set[tuple[int, str, str, str]] = set()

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

        for raw_line in lines:
            vm = VERSION_COMMENT_RE.search(raw_line)
            if vm and doc_version is None:
                doc_version = vm.group(1)

        def _ts_const_lookup(name: str, *, note_sink: Optional[list[str]] = None) -> Any:
            if name in const_table:
                return const_table[name]
            if name in raw_expr_table:
                return raw_expr_table[name]
            if symbol_table is not None:
                if "." in name:
                    mod_part, attr = name.rsplit(".", 1)
                    entry = symbol_table.lookup(attr, preferred_module=mod_part, exclude_path=rel_path)
                    if entry is not None:
                        if note_sink is not None:
                            note_sink.append(f"跨文件符号解析自 {entry.source_path}:{entry.line_start}")
                        return (entry.value, entry.unit_hint)
                mod_hint, orig_name = imported_symbols.get(name, (None, name))
                entry = symbol_table.lookup(orig_name, preferred_module=mod_hint, exclude_path=rel_path)
                if entry is not None:
                    if note_sink is not None:
                        note_sink.append(f"跨文件符号解析自 {entry.source_path}:{entry.line_start}")
                    return (entry.value, entry.unit_hint)
            return None

        def _collect_meta(node) -> None:
            nonlocal doc_version, companion_tax_basis
            if node.type == "enum_declaration":
                ename_node = node.child_by_field_name("name")
                ebody = node.child_by_field_name("body")
                ename = _node_text(ename_node, source_bytes).strip() if ename_node else ""
                if ebody is not None:
                    for child in ebody.named_children:
                        if child.type == "enum_assignment":
                            mname_node = child.child_by_field_name("name")
                            mval_node = child.child_by_field_name("value")
                            mname = _node_text(mname_node, source_bytes).strip() if mname_node else ""
                            if mname and mval_node is not None:
                                raw_s = _node_text(mval_node, source_bytes).strip()
                                raw_expr_table[mname] = raw_s
                                if ename:
                                    raw_expr_table[f"{ename}.{mname}"] = raw_s
            elif node.type == "variable_declarator":
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                ident = _extract_ts_identifier(name_node, source_bytes)
                if ident and val_node is not None and not is_sensitive_key(ident):
                    lit = _extract_ts_literal(val_node, source_bytes)
                    if lit is not None:
                        const_table[ident] = (lit, None)
                    else:
                        raw_s = _node_text(val_node, source_bytes).strip()
                        if len(raw_s) <= 200 and not any(ch in raw_s for ch in ("{", "}", "=>", "\n")):
                            raw_expr_table[ident] = raw_s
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
                    elif "tax_exclusive" in snake and isinstance(lit, bool):
                        companion_tax_basis = "tax_exclusive" if lit else "tax_inclusive"
            for child in node.children:
                _collect_meta(child)

        _collect_meta(root)

        # Resolve folded expressions in `raw_expr_table` into `const_table`
        for ident, expr_s in list(raw_expr_table.items()):
            if ident in const_table:
                continue
            val, unit = eval_text_const_expr(expr_s, _ts_const_lookup, lang="ts")
            if val is not None and isinstance(val, (bool, int, float, str)):
                const_table[ident] = (val, unit)

        for ident, (val, _) in const_table.items():
            snake = _camel_to_snake(ident.split(".")[-1])
            if ("policy_version" in snake or "rules_version" in snake) and isinstance(val, str):
                if doc_version is None:
                    doc_version = val
            if "tax_inclusive" in snake and isinstance(val, bool):
                companion_tax_basis = "tax_inclusive" if val else "tax_exclusive"
            elif "tax_exclusive" in snake and isinstance(val, bool):
                companion_tax_basis = "tax_exclusive" if val else "tax_inclusive"

        def _line_excerpt(lineno: int) -> str:
            if 1 <= lineno <= len(lines):
                return redact_secrets(lines[lineno - 1].strip())[:240]
            return ""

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
            confidence: float = 0.96,
            notes: Optional[str] = None,
        ) -> None:
            cond_key = condition_expr_signature(active_expr)
            sig = (lineno, spec.key, cond_key, qty.operator.value)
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
                    confidence=confidence,
                    notes=notes,
                )
            )

        def _resolve_ts_val(node) -> tuple[Optional[bool | float | int | str], Optional[str], Optional[str]]:
            lit = _extract_ts_literal(node, source_bytes)
            if lit is not None:
                return lit, None, None
            notes: list[str] = []
            ident = _extract_ts_identifier(node, source_bytes)
            if ident:
                full_txt = _node_text(node, source_bytes).strip()
                hit = _ts_const_lookup(full_txt, note_sink=notes) or _ts_const_lookup(ident, note_sink=notes)
                if isinstance(hit, tuple) and len(hit) == 2:
                    return hit[0], hit[1], (notes[0] if notes else None)
            raw_s = _node_text(node, source_bytes).strip()
            if raw_s and len(raw_s) <= 200 and not any(ch in raw_s for ch in ("{", "}", "=>", "\n")):
                val, unit = eval_text_const_expr(raw_s, lambda n: _ts_const_lookup(n, note_sink=notes), lang="ts")
                if val is not None:
                    return val, unit, (notes[0] if notes else None)
            return None, None, None

        def _inspect_zod_chain(
            prop_name: str,
            expr_node,
            active_expr: Optional[dict[str, Any]],
            *,
            outer_node: Any = None,
        ) -> bool:
            """Extract Zod chain bounds (`z.number().min(1).max(30)`, `z.coerce.number().max(5000)`, etc.) with dual-bound folding."""
            raw_chain = _node_text(expr_node, source_bytes)
            if "z." not in raw_chain:
                return False
            spec, snake = _match_zod_spec(registry, prop_name)
            if spec is None:
                return False

            collected: list[tuple[str, Operator, float, Optional[str], int, int, Any]] = []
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
                            arg_val, _unit, arg_note = _resolve_ts_val(args.named_children[0])
                            if isinstance(arg_val, (int, float)) and not isinstance(arg_val, bool):
                                op = normalize_operator(method_name, default=spec.default_operator)
                                if not (float(arg_val) <= 0.0 and op in {Operator.GTE, Operator.GT}):
                                    collected.append(
                                        (
                                            method_name,
                                            op,
                                            float(arg_val),
                                            arg_note,
                                            cur.start_point[0] + 1,
                                            cur.end_point[0] + 1,
                                            cur,
                                        )
                                    )
                stack.extend(cur.children)

            if not collected:
                return False

            lowers = [c for c in collected if c[1] in {Operator.GTE, Operator.GT}]
            uppers = [c for c in collected if c[1] in {Operator.LTE, Operator.LT}]
            span_target = outer_node if outer_node is not None else expr_node
            chain_start = expr_node.start_point[0] + 1
            chain_end = expr_node.end_point[0] + 1

            # Fold lower + upper bound in the same Zod chain into a single interval (eliminates E05 FP & bound drop!)
            if len(lowers) == 1 and len(uppers) == 1:
                lo_m, lo_op, lo_v, lo_n, _, _, _ = lowers[0]
                hi_m, hi_op, hi_v, hi_n, _, _, _ = uppers[0]
                q_lo = _build_quantity(spec, lo_v, operator=lo_op, ident=snake, comment=_line_excerpt(chain_start), companion_tax_basis=companion_tax_basis)
                q_hi = _build_quantity(spec, hi_v, operator=hi_op, ident=snake, comment=_line_excerpt(chain_start), companion_tax_basis=companion_tax_basis)
                if q_lo is not None and q_hi is not None:
                    iv_q = make_interval_quantity(
                        q_lo,
                        q_hi,
                        lower_inclusive=(lo_op == Operator.GTE),
                        upper_inclusive=(hi_op == Operator.LTE),
                    )
                    if iv_q is not None:
                        _emit(
                            spec,
                            iv_q,
                            lineno=chain_start,
                            end_lineno=chain_end,
                            symbol=f"zod.{prop_name}.{lo_m}..{hi_m}",
                            method="ts_zod_schema",
                            active_expr=active_expr,
                            span=line_index.ts_span(span_target),
                            notes=lo_n or hi_n,
                        )
                        return True

            found = False
            for method_name, op, arg_val, arg_note, lno, elno, cnode in collected:
                qty = _build_quantity(
                    spec,
                    arg_val,
                    operator=op,
                    ident=snake,
                    comment=_line_excerpt(lno),
                    companion_tax_basis=companion_tax_basis,
                )
                if qty is not None:
                    _emit(
                        spec,
                        qty,
                        lineno=lno,
                        end_lineno=elno,
                        symbol=f"zod.{prop_name}.{method_name}",
                        method="ts_zod_schema",
                        active_expr=active_expr,
                        span=line_index.ts_span(cnode),
                        notes=arg_note,
                    )
                    found = True
            return found

        def _visit(node, active_expr: Optional[dict[str, Any]], *, in_rejection_cond: bool = False) -> None:
            ntype = node.type

            if ntype == "if_statement":
                cond_node = node.child_by_field_name("condition")
                cons_node = node.child_by_field_name("consequence")
                alt_node = node.child_by_field_name("alternative")

                is_rej = _ts_consequence_is_rejection(cons_node, source_bytes)
                pos_expr = _extract_ts_condition_expr(cond_node, source_bytes, negated=False)
                combined_expr = make_and_expr([active_expr, pos_expr])

                if cond_node is not None:
                    _visit(cond_node, combined_expr, in_rejection_cond=is_rej)
                if cons_node is not None:
                    _visit(cons_node, combined_expr, in_rejection_cond=False)
                if alt_node is not None:
                    neg_expr = _extract_ts_condition_expr(cond_node, source_bytes, negated=True)
                    else_expr = make_and_expr([active_expr, neg_expr])
                    _visit(alt_node, else_expr, in_rejection_cond=False)
                return

            if ntype == "enum_declaration":
                ename_node = node.child_by_field_name("name")
                ebody = node.child_by_field_name("body")
                ename = _node_text(ename_node, source_bytes).strip() if ename_node else ""
                if ebody is not None:
                    for child in ebody.named_children:
                        if child.type == "enum_assignment":
                            mname_node = child.child_by_field_name("name")
                            mval_node = child.child_by_field_name("value")
                            mname = _node_text(mname_node, source_bytes).strip() if mname_node else ""
                            if not mname or mval_node is None or is_sensitive_key(mname):
                                continue
                            snake = _camel_to_snake(mname)
                            spec = registry.match_code_identifier(snake) or registry.match_code_identifier(mname)
                            if spec is None:
                                continue
                            val, unit, note = _resolve_ts_val(mval_node)
                            if val is not None:
                                lineno = child.start_point[0] + 1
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
                                if qty is not None:
                                    _emit(
                                        spec,
                                        qty,
                                        lineno=lineno,
                                        end_lineno=child.end_point[0] + 1,
                                        symbol=f"{ename}.{mname}" if ename else mname,
                                        method="ts_constant",
                                        active_expr=active_expr,
                                        span=line_index.ts_span(child),
                                        notes=note,
                                    )
                return

            if ntype == "variable_declarator":
                name_node = node.child_by_field_name("name")
                val_node = node.child_by_field_name("value")
                ident = _extract_ts_identifier(name_node, source_bytes)
                if ident and val_node is not None and not is_sensitive_key(ident):
                    # Top-level Zod chain: `export const refundWindowDays = z.number().min(1).max(30)`
                    if val_node.type == "call_expression":
                        if _inspect_zod_chain(ident, val_node, active_expr, outer_node=node):
                            return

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
                                active_expr=active_expr,
                                span=line_index.ts_span(node),
                                notes=f"环境变量 {env_key} 代码默认回退值",
                            )
                            return

                    if spec is not None:
                        val, unit, note = _resolve_ts_val(val_node)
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
                            if qty is not None:
                                _emit(
                                    spec,
                                    qty,
                                    lineno=lineno,
                                    end_lineno=node.end_point[0] + 1,
                                    symbol=ident,
                                    method="ts_constant",
                                    active_expr=active_expr,
                                    span=line_index.ts_span(node),
                                    notes=note,
                                )
                                return

            elif ntype == "pair":
                key_node = node.child_by_field_name("key")
                val_node = node.child_by_field_name("value")
                ident = _extract_ts_identifier(key_node, source_bytes)
                if ident and val_node is not None and not is_sensitive_key(ident):
                    if val_node.type == "call_expression":
                        if _inspect_zod_chain(ident, val_node, active_expr, outer_node=node):
                            return
                    snake = _camel_to_snake(ident)
                    spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                    if spec is not None:
                        val, unit, note = _resolve_ts_val(val_node)
                        if val is not None:
                            lineno = node.start_point[0] + 1
                            qty = _build_quantity(
                                spec,
                                val,
                                operator=spec.default_operator,
                                ident=snake,
                                comment=_line_excerpt(lineno),
                                companion_tax_basis=companion_tax_basis,
                                unit_hint=unit,
                            )
                            if qty is not None:
                                _emit(
                                    spec,
                                    qty,
                                    lineno=lineno,
                                    end_lineno=node.end_point[0] + 1,
                                    symbol=ident,
                                    method="ts_constant",
                                    active_expr=active_expr,
                                    span=line_index.ts_span(node),
                                    notes=note,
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
                        l_val, l_unit, l_note = _resolve_ts_val(left)
                        r_val, r_unit, r_note = _resolve_ts_val(right)
                        op_norm_raw = "==" if op_txt == "===" else ("!=" if op_txt == "!==" else op_txt)
                        var_name: Optional[str] = None
                        const_val: Any = None
                        const_unit: Optional[str] = None
                        sym_note: Optional[str] = None
                        eff_op = normalize_operator(op_norm_raw)
                        if l_name and r_val is not None:
                            var_name, const_val, const_unit, sym_note = l_name, r_val, r_unit, r_note
                        elif r_name and l_val is not None:
                            var_name, const_val, const_unit, sym_note = r_name, l_val, l_unit, l_note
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
                                        unit_hint=const_unit,
                                    )
                                    if qty is not None:
                                        _emit(
                                            spec,
                                            qty,
                                            lineno=lineno,
                                            end_lineno=node.end_point[0] + 1,
                                            symbol=f"guard.{var_name}",
                                            method="ts_compare",
                                            active_expr=active_expr,
                                            span=line_index.ts_span(node),
                                            confidence=0.93,
                                            notes=sym_note,
                                        )

            for child in node.children:
                _visit(child, active_expr, in_rejection_cond=in_rejection_cond)

        _visit(root, None)
        return invariants

    def _extract_regex_fallback(
        self,
        lines: list[str],
        rel_path: str,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        doc_version: Optional[str] = None
        companion_tax_basis: Optional[str] = None
        local_vals: dict[str, tuple[Any, Optional[str]]] = {}
        invariants: list[AtomicInvariant] = []

        for raw_line in lines:
            vm = VERSION_COMMENT_RE.search(raw_line)
            if vm and doc_version is None:
                doc_version = vm.group(1)
            cm = TS_CONST_RE.match(raw_line) or TS_PROP_RE.match(raw_line)
            if cm:
                name = cm.group("name")
                snake = _camel_to_snake(name)
                val, unit = eval_text_const_expr(cm.group("val"), lambda n: local_vals.get(n), lang="ts")
                if val is not None:
                    local_vals[name] = (val, unit)
                if ("policy_version" in snake or "rules_version" in snake) and isinstance(val, str) and doc_version is None:
                    doc_version = val
                if "tax_inclusive" in snake and isinstance(val, bool):
                    companion_tax_basis = "tax_inclusive" if val else "tax_exclusive"

        seen_line_keys: set[tuple[int, str]] = set()
        for lineno, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("//") or stripped.startswith("*"):
                continue

            zm = ZOD_CHAIN_LINE_RE.search(raw_line)
            if zm:
                ident = zm.group("name")
                spec, snake = _match_zod_spec(registry, ident)
                if spec is not None:
                    bounds: list[tuple[str, Operator, float]] = []
                    for bm in ZOD_METHOD_RE.finditer(zm.group("chain")):
                        method = bm.group("method").lower()
                        num = float(bm.group("num").replace("_", ""))
                        op = normalize_operator(method, default=spec.default_operator)
                        if not (num <= 0.0 and op in {Operator.GTE, Operator.GT}):
                            bounds.append((method, op, num))
                    lowers = [b for b in bounds if b[1] in {Operator.GTE, Operator.GT}]
                    uppers = [b for b in bounds if b[1] in {Operator.LTE, Operator.LT}]
                    if len(lowers) == 1 and len(uppers) == 1 and (lineno, spec.key) not in seen_line_keys:
                        q_lo = _build_quantity(spec, lowers[0][2], operator=lowers[0][1], ident=snake, comment=raw_line, companion_tax_basis=companion_tax_basis)
                        q_hi = _build_quantity(spec, uppers[0][2], operator=uppers[0][1], ident=snake, comment=raw_line, companion_tax_basis=companion_tax_basis)
                        if q_lo and q_hi:
                            iv_q = make_interval_quantity(q_lo, q_hi, lower_inclusive=(lowers[0][1] == Operator.GTE), upper_inclusive=(uppers[0][1] == Operator.LTE))
                            if iv_q:
                                seen_line_keys.add((lineno, spec.key))
                                invariants.append(
                                    AtomicInvariant(
                                        concept_key=spec.key,
                                        concept_label=spec.label,
                                        quantity=iv_q,
                                        source=ArtifactSource(
                                            path=rel_path,
                                            medium=MediumType.CODE,
                                            line_start=lineno,
                                            line_end=lineno,
                                            symbol=f"zod.{ident}.{lowers[0][0]}..{uppers[0][0]}",
                                            excerpt=redact_secrets(stripped)[:240],
                                            doc_version=doc_version,
                                        ),
                                        extraction_method="ts_zod_schema",
                                        confidence=0.95,
                                    )
                                )
                                continue
                    elif bounds and (lineno, spec.key) not in seen_line_keys:
                        method, op, num = bounds[0]
                        qty = _build_quantity(spec, num, operator=op, ident=snake, comment=raw_line, companion_tax_basis=companion_tax_basis)
                        if qty is not None:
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
                                        excerpt=redact_secrets(stripped)[:240],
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
                if is_sensitive_key(ident):
                    continue
                snake = _camel_to_snake(ident)
                comment = (am.group("comment") or "").strip()
                val, unit = eval_text_const_expr(am.group("val"), lambda n: local_vals.get(n), lang="ts")
                spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                if spec is not None and val is not None:
                    qty = _build_quantity(
                        spec, val, operator=spec.default_operator, ident=snake, comment=comment, companion_tax_basis=companion_tax_basis, unit_hint=unit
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
                                    excerpt=redact_secrets(stripped)[:240],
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
                                excerpt=redact_secrets(stripped)[:240],
                                doc_version=doc_version,
                            ),
                            extraction_method="ts_compare",
                            confidence=0.92,
                        )
                    )

        return invariants

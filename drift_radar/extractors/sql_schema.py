"""SQL DDL and CHECK-constraint extractor powered by sqlglot AST (with regex fallback).

Supports multi-line `CREATE TABLE` definitions, compound `CHECK (tier = 'vip' AND days <= 30)`
constraints with automatic cohort predicate extraction, and column `DEFAULT` clauses.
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

SQL_VERSION_RE = re.compile(
    r"(?:policy[_\s-]*version|策略版本|制度版本)\s*[:：=]\s*['\"]?(v?\d+(?:\.\d+){1,3})['\"]?",
    re.IGNORECASE,
)
SQL_TABLE_RE = re.compile(
    r"CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+[`\"']?(?P<table>[A-Za-z0-9_.]+)[`\"']?",
    re.IGNORECASE,
)
SQL_CHECK_CMP_RE = re.compile(
    r"CHECK\s*\([^)]*?\b(?P<col>[A-Za-z_][A-Za-z0-9_]*)\s*(?P<op><=|>=|<|>|=|!=|<>)\s*(?P<num>\d+(?:\.\d+)?)\b",
    re.IGNORECASE,
)
SQL_DEFAULT_RE = re.compile(
    r"^\s*[`\"']?(?P<col>[A-Za-z_][A-Za-z0-9_]*)[`\"']?\s+[A-Za-z0-9_().,\s]+?\bDEFAULT\s+(?P<val>TRUE|FALSE|'[^']*'|-?\d+(?:\.\d+)?)\b",
    re.IGNORECASE,
)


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
        unit = "工作日" if ("business" in ctx.lower() or "工作日" in ctx) else "自然日"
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
        return normalize_currency(val, "元", operator=operator, context_text=ctx, raw_value=f"{val:g}")
    if spec.dimension == "rate":
        return normalize_rate(
            val,
            "",
            operator=operator,
            context_text=ctx,
            explicit_basis=detect_tax_basis(ctx),
            raw_value=f"{val:g}",
        )
    if spec.dimension == "count":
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


class SQLSchemaExtractor(BaseExtractor):
    """Extract business thresholds and defaults from SQL DDL CHECK constraints and column definitions."""

    medium = MediumType.CODE
    supported_extensions = (".sql",)

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        raw_text = path.read_text(encoding="utf-8-sig")
        lines = raw_text.splitlines()
        rel_path = rel_posix_path(path, root_dir)

        doc_version: Optional[str] = None
        invariants: list[AtomicInvariant] = []

        # Header version metadata scan
        for lineno, raw_line in enumerate(lines, start=1):
            vm = SQL_VERSION_RE.search(raw_line)
            if vm and doc_version is None:
                doc_version = vm.group(1)
                ver_spec = registry.get("policy.version")
                ver_qty = normalize_version(doc_version)
                if ver_spec and ver_qty:
                    invariants.append(
                        AtomicInvariant(
                            concept_key=ver_spec.key,
                            concept_label=ver_spec.label,
                            quantity=ver_qty,
                            source=ArtifactSource(
                                path=rel_path,
                                medium=MediumType.CODE,
                                line_start=lineno,
                                line_end=lineno,
                                symbol="sql.header.version",
                                excerpt=raw_line.strip()[:240],
                                doc_version=doc_version,
                            ),
                            extraction_method="sql_metadata",
                        )
                    )

        ast_items = self._extract_with_sqlglot(raw_text, lines, rel_path, doc_version, registry)
        if ast_items is not None:
            invariants.extend(ast_items)
            return invariants

        invariants.extend(self._extract_regex_fallback(lines, rel_path, doc_version, registry))
        return invariants

    def _extract_with_sqlglot(
        self,
        raw_text: str,
        lines: list[str],
        rel_path: str,
        doc_version: Optional[str],
        registry: ConceptRegistry,
    ) -> Optional[list[AtomicInvariant]]:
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

        out: list[AtomicInvariant] = []
        seen: set[tuple[int, str, str]] = set()

        def _split_and_terms(expr_node) -> list[Any]:
            if isinstance(expr_node, exp.Paren):
                return _split_and_terms(expr_node.this)
            if isinstance(expr_node, exp.And):
                return _split_and_terms(expr_node.this) + _split_and_terms(expr_node.expression)
            return [expr_node]

        def _extract_check_expr(check_expr, table_name: str) -> None:
            # Handle `CASE WHEN cond THEN rule END` or `NOT (cond) OR rule` or `cond AND rule`
            terms = _split_and_terms(check_expr)
            cond_preds: list[ConditionPredicate] = []
            rule_candidates: list[tuple[str, Operator, float | bool | str]] = []

            for term in terms:
                if isinstance(term, exp.Paren):
                    term = term.this
                if isinstance(term, exp.In) and isinstance(term.this, exp.Column):
                    vals = [_sqlglot_literal(e) for e in term.expressions]
                    vals = [v for v in vals if v is not None]
                    if vals:
                        p = normalize_code_condition(term.this.name, "in", vals)
                        if p:
                            cond_preds.append(p)
                    continue

                op = op_map.get(type(term))
                if op is None:
                    continue
                left = term.this
                right = term.expression
                col_name: Optional[str] = None
                lit_val: Optional[bool | float | str] = None
                eff_op = op

                if isinstance(left, exp.Column):
                    col_name = left.name
                    lit_val = _sqlglot_literal(right)
                elif isinstance(right, exp.Column):
                    col_name = right.name
                    lit_val = _sqlglot_literal(left)
                    eff_op = flip_map.get(op, op)

                if not col_name or lit_val is None:
                    continue

                # Check if this term is a scoping/cohort predicate or a business invariant
                c_pred = normalize_code_condition(col_name, eff_op.value, lit_val)
                if c_pred is not None and registry.match_code_identifier(col_name) is None:
                    cond_preds.append(c_pred)
                else:
                    rule_candidates.append((col_name, eff_op, lit_val))

            cond_preds = deduplicate_conditions(cond_preds)
            for col_name, eff_op, lit_val in rule_candidates:
                spec = registry.match_code_identifier(col_name)
                if spec is None:
                    continue
                if isinstance(lit_val, (int, float)) and not isinstance(lit_val, bool):
                    if lit_val == 0.0 and eff_op in {Operator.GTE, Operator.GT}:
                        continue
                val_token = f"{lit_val:g}" if isinstance(lit_val, float) else str(lit_val)
                lineno = _find_line_for_token(lines, col_name, val_token, prefer_keyword="check")
                excerpt = lines[lineno - 1].strip()[:240] if 1 <= lineno <= len(lines) else check_expr.sql()[:240]
                qty = _quantity_for_sql(spec, lit_val, operator=eff_op, col=col_name, line=excerpt)
                if qty is None:
                    continue
                sig = (lineno, spec.key, "|".join(c.display() for c in cond_preds))
                if sig in seen:
                    continue
                seen.add(sig)
                out.append(
                    AtomicInvariant(
                        concept_key=spec.key,
                        concept_label=spec.label,
                        conditions=list(cond_preds),
                        quantity=qty,
                        source=ArtifactSource(
                            path=rel_path,
                            medium=MediumType.CODE,
                            line_start=lineno,
                            line_end=lineno,
                            symbol=f"{table_name}.CHECK({col_name})",
                            excerpt=excerpt,
                            doc_version=doc_version,
                        ),
                        extraction_method="sql_check",
                        confidence=0.96,
                    )
                )

        parsed_any = False
        for stmt in statements:
            if stmt is None:
                continue
            parsed_any = True
            if not isinstance(stmt, exp.Create):
                continue
            schema_node = stmt.this
            table_name = "schema"
            if isinstance(schema_node, exp.Schema) and isinstance(schema_node.this, exp.Table):
                table_name = schema_node.this.name or "schema"

            # Table-level CHECK constraints
            for chk in stmt.find_all(exp.Check):
                if chk.this is not None:
                    _extract_check_expr(chk.this, table_name)

            # Column-level CHECK and DEFAULT constraints
            for col_def in stmt.find_all(exp.ColumnDef):
                col_name = col_def.name
                for constraint in col_def.constraints:
                    kind = constraint.kind
                    if isinstance(kind, exp.CheckColumnConstraint) and kind.this is not None:
                        _extract_check_expr(kind.this, table_name)
                    elif isinstance(kind, exp.DefaultColumnConstraint) and kind.this is not None:
                        spec = registry.match_code_identifier(col_name)
                        if spec is None:
                            continue
                        lit_val = _sqlglot_literal(kind.this)
                        if lit_val is None:
                            continue
                        val_token = f"{lit_val:g}" if isinstance(lit_val, float) else str(lit_val)
                        lineno = _find_line_for_token(lines, col_name, val_token, prefer_keyword="default")
                        excerpt = lines[lineno - 1].strip()[:240] if 1 <= lineno <= len(lines) else col_def.sql()[:240]
                        qty = _quantity_for_sql(
                            spec, lit_val, operator=spec.default_operator, col=col_name, line=excerpt
                        )
                        if qty is None:
                            continue
                        sig = (lineno, spec.key, "")
                        if sig in seen:
                            continue
                        seen.add(sig)
                        out.append(
                            AtomicInvariant(
                                concept_key=spec.key,
                                concept_label=spec.label,
                                quantity=qty,
                                source=ArtifactSource(
                                    path=rel_path,
                                    medium=MediumType.CODE,
                                    line_start=lineno,
                                    line_end=lineno,
                                    symbol=f"{table_name}.{col_name}",
                                    excerpt=excerpt,
                                    doc_version=doc_version,
                                ),
                                extraction_method="sql_default",
                                confidence=0.92,
                            )
                        )

        return out if parsed_any else None

    def _extract_regex_fallback(
        self,
        lines: list[str],
        rel_path: str,
        doc_version: Optional[str],
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        current_table = "schema"
        invariants: list[AtomicInvariant] = []
        seen_line_keys: set[tuple[int, str]] = set()

        for lineno, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("--"):
                continue

            tm = SQL_TABLE_RE.search(raw_line)
            if tm:
                current_table = tm.group("table")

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
                if num == 0.0 and op in {Operator.GTE, Operator.GT}:
                    continue
                qty = _quantity_for_sql(spec, num, operator=op, col=col, line=raw_line)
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
                                symbol=f"{current_table}.CHECK({col})",
                                excerpt=stripped[:240],
                                doc_version=doc_version,
                            ),
                            extraction_method="sql_check",
                            confidence=0.95,
                        )
                    )

            dm = SQL_DEFAULT_RE.match(raw_line)
            if dm:
                col = dm.group("col")
                spec = registry.match_code_identifier(col)
                if spec is None or (lineno, spec.key) in seen_line_keys:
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
                                symbol=f"{current_table}.{col}",
                                excerpt=stripped[:240],
                                doc_version=doc_version,
                            ),
                            extraction_method="sql_default",
                            confidence=0.9,
                        )
                    )

        return invariants

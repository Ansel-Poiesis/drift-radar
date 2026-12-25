"""SQL DDL and CHECK-constraint extractor for enterprise database schemas."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from drift_radar.concepts import ConceptRegistry, ConceptSpec
from drift_radar.extractors.base import BaseExtractor, rel_posix_path
from drift_radar.models import ArtifactSource, AtomicInvariant, MediumType, Operator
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
):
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
        lines = path.read_text(encoding="utf-8-sig").splitlines()
        rel_path = rel_posix_path(path, root_dir)

        doc_version: Optional[str] = None
        current_table = "schema"
        invariants: list[AtomicInvariant] = []
        seen_line_keys: set[tuple[int, str]] = set()

        for lineno, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue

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
                                excerpt=stripped[:240],
                                doc_version=doc_version,
                            ),
                            extraction_method="sql_metadata",
                        )
                    )

            tm = SQL_TABLE_RE.search(raw_line)
            if tm:
                current_table = tm.group("table")

            if stripped.startswith("--"):
                continue

            # 1. CHECK constraints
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

            # 2. Column DEFAULT values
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

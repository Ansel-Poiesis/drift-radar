"""CSV/TSV pricing and business-parameter table extractor."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Optional

from drift_radar.concepts import ConceptRegistry
from drift_radar.extractors.base import BaseExtractor, rel_posix_path
from drift_radar.models import ArtifactSource, AtomicInvariant, MediumType, NormalizedQuantity
from drift_radar.normalizer import (
    normalize_boolean,
    normalize_currency,
    normalize_duration,
    normalize_operator,
    normalize_rate,
    normalize_version,
)


def _pick_col(row: dict[str, str], candidates: tuple[str, ...]) -> str:
    lowered_map = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
    for cand in candidates:
        if cand in lowered_map and lowered_map[cand] != "":
            return lowered_map[cand]
    return ""


class TableCSVExtractor(BaseExtractor):
    """Extract business invariants from structured CSV/TSV pricing & rule tables."""

    medium = MediumType.TABLE
    supported_extensions = (".csv", ".tsv")

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        raw_text = path.read_text(encoding="utf-8-sig")
        raw_lines = raw_text.splitlines()
        if not raw_lines:
            return []

        delimiter = "\t" if path.suffix.lower() == ".tsv" else ","
        reader = csv.DictReader(io.StringIO(raw_text), delimiter=delimiter)
        rel_path = rel_posix_path(path, root_dir)

        rows = list(reader)
        if not rows:
            return []

        # Pre-scan table-level version and latest effective date
        table_version: Optional[str] = None
        table_effective_date: Optional[str] = None
        for row in rows:
            metric = _pick_col(row, ("metric", "key", "rule", "concept", "rule_key", "指标"))
            val = _pick_col(row, ("value", "threshold", "amount", "数值"))
            eff = _pick_col(row, ("effective_date", "updated_at", "生效日期"))
            if metric.lower() in {"policy_version", "rules_version", "策略版本"} and val:
                table_version = val
            if eff and (table_effective_date is None or eff > table_effective_date):
                table_effective_date = eff

        invariants: list[AtomicInvariant] = []

        for idx, row in enumerate(rows):
            line_no = idx + 2  # header is line 1
            metric = _pick_col(row, ("metric", "key", "rule", "concept", "rule_key", "指标"))
            op_raw = _pick_col(row, ("rule_operator", "operator", "op", "操作符"))
            val_raw = _pick_col(row, ("value", "threshold", "amount", "数值"))
            unit_raw = _pick_col(row, ("unit", "单位"))
            basis_raw = _pick_col(row, ("basis", "tax_basis", "direction", "口径"))
            scope_raw = _pick_col(row, ("scope", "plan", "适用范围")) or "global"
            eff_raw = _pick_col(row, ("effective_date", "updated_at", "生效日期")) or table_effective_date
            notes_raw = _pick_col(row, ("notes", "description", "说明", "备注"))

            if not metric and not notes_raw:
                continue

            spec = registry.match_csv_metric(metric) or registry.match_text_clause(notes_raw, exclude_version=False)
            if spec is None or not val_raw:
                continue

            op = normalize_operator(op_raw, default=spec.default_operator) if op_raw else spec.default_operator
            context = f"{metric} {val_raw} {unit_raw} {basis_raw} {notes_raw}".strip()
            qty: Optional[NormalizedQuantity] = None

            if spec.dimension == "version":
                qty = normalize_version(val_raw)
            elif spec.dimension == "boolean":
                qty = normalize_boolean(val_raw, context_text=context)
            elif spec.dimension == "duration":
                qty = normalize_duration(
                    val_raw,
                    unit_raw or "天",
                    operator=op,
                    context_text=context,
                    explicit_basis=basis_raw or None,
                    raw_value=f"{val_raw} {unit_raw}".strip(),
                )
            elif spec.dimension == "currency":
                qty = normalize_currency(
                    val_raw,
                    unit_raw or "元",
                    operator=op,
                    context_text=context,
                    explicit_basis=basis_raw or None,
                    raw_value=f"{val_raw} {unit_raw}".strip(),
                )
            elif spec.dimension == "rate":
                qty = normalize_rate(
                    val_raw,
                    unit_raw,
                    operator=op,
                    context_text=context,
                    explicit_basis=basis_raw or None,
                    raw_value=f"{val_raw}{unit_raw if unit_raw == '%' else ''}".strip(),
                )

            if qty is None:
                continue

            excerpt = raw_lines[line_no - 1].strip()[:240] if line_no <= len(raw_lines) else context[:240]
            invariants.append(
                AtomicInvariant(
                    concept_key=spec.key,
                    concept_label=spec.label,
                    scope="global" if scope_raw.lower() in {"all", "default", "global", "全部", "*"} else scope_raw,
                    quantity=qty,
                    source=ArtifactSource(
                        path=rel_path,
                        medium=MediumType.TABLE,
                        line_start=line_no,
                        line_end=line_no,
                        symbol=f"row:{line_no} ({metric})",
                        excerpt=excerpt,
                        doc_version=table_version,
                        effective_date=eff_raw,
                    ),
                    extraction_method="csv_row",
                )
            )

        return invariants

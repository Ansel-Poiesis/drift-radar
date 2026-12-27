"""CSV/TSV pricing and business-parameter table extractor (with structured condition support)."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Optional

from drift_radar.concepts import ConceptRegistry
from drift_radar.conditions import deduplicate_conditions, parse_scope_conditions, predicates_to_expr
from drift_radar.extractors.base import BaseExtractor, rel_posix_path
from drift_radar.models import ArtifactSource, AtomicInvariant, MediumType, NormalizedQuantity
from drift_radar.normalizer import (
    extract_quantity_from_clause,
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


def _pick_col(row: dict[str, str], candidates: tuple[str, ...]) -> str:
    lowered_map = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
    for cand in candidates:
        if cand in lowered_map and lowered_map[cand] != "":
            return lowered_map[cand]
    return ""


def build_table_quantity(
    dimension: str,
    val_raw: str,
    unit_raw: str,
    basis_raw: str,
    op,
    context: str,
) -> Optional[NormalizedQuantity]:
    """Shared deterministic quantity normalizer for CSV and Excel table rows."""
    val_clean = val_raw.strip()
    if dimension == "version":
        return normalize_version(val_clean)
    if dimension == "boolean":
        return normalize_boolean(val_clean, context_text=context)
    # Support interval syntax `[0, 100)` or `7~14` directly in table cells
    if val_clean.startswith(("[", "(")) or "~" in val_clean or "～" in val_clean:
        q_iv = extract_quantity_from_clause(f"{val_clean} {unit_raw}".strip(), dimension, op)
        if q_iv is not None:
            return q_iv
    # Support embedded units/operators in a single value cell when no separate unit column is given (e.g. "30 天", "5000 元", "7 个工作日")
    if not unit_raw.strip() and not val_clean.replace(",", "").replace(".", "").replace("-", "").isdigit():
        q_emb = extract_quantity_from_clause(val_clean, dimension, op)
        if q_emb is not None:
            if basis_raw and not q_emb.basis:
                q_emb = q_emb.model_copy(update={"basis": basis_raw.strip().lower()})
            return q_emb
    if dimension == "duration":
        return normalize_duration(
            val_clean,
            unit_raw or "天",
            operator=op,
            context_text=context,
            explicit_basis=basis_raw or None,
            raw_value=f"{val_clean} {unit_raw}".strip(),
        )
    if dimension == "currency":
        return normalize_currency(
            val_clean,
            unit_raw or "元",
            operator=op,
            context_text=context,
            explicit_basis=basis_raw or None,
            raw_value=f"{val_clean} {unit_raw}".strip(),
        )
    if dimension == "rate":
        return normalize_rate(
            val_clean,
            unit_raw,
            operator=op,
            context_text=context,
            explicit_basis=basis_raw or None,
            raw_value=f"{val_clean}{unit_raw if unit_raw in {'%', '‰'} else (' ' + unit_raw if unit_raw else '')}".strip(),
        )
    if dimension == "throughput":
        return normalize_throughput(
            val_clean,
            unit_raw or "qps",
            operator=op,
            context_text=context,
            raw_value=f"{val_clean} {unit_raw}".strip(),
        )
    if dimension == "data_size":
        return normalize_data_size(
            val_clean,
            unit_raw or "B",
            operator=op,
            context_text=context,
            raw_value=f"{val_clean} {unit_raw}".strip(),
        )
    if dimension == "count":
        u_low = unit_raw.strip().lower()
        if u_low in {"qps", "rps", "rpm", "rph", "rpd", "req/s", "req/min", "次/秒", "次/分钟", "次/小时", "次/天"}:
            return normalize_throughput(
                val_clean,
                unit_raw,
                operator=op,
                context_text=context,
                raw_value=f"{val_clean} {unit_raw}".strip(),
            )
        try:
            num = float(str(val_clean).replace(",", "").strip())
        except ValueError:
            return None
        return NormalizedQuantity(
            raw_value=f"{val_clean} {unit_raw}".strip(),
            value=num,
            canonical_unit="count",
            dimension="count",
            comparable_value=num,
            operator=op,
        )
    return None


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
            cond_raw = _pick_col(row, ("condition", "conditions", "前提条件", "条件"))
            eff_raw = _pick_col(row, ("effective_date", "updated_at", "生效日期")) or table_effective_date
            notes_raw = _pick_col(row, ("notes", "description", "说明", "备注"))

            if not metric and not notes_raw:
                continue
            if metric and is_sensitive_key(metric):
                continue

            spec = registry.match_csv_metric(metric) or registry.match_text_clause(notes_raw, exclude_version=False)
            if spec is None or not val_raw:
                continue

            op = normalize_operator(op_raw, default=spec.default_operator) if op_raw else spec.default_operator
            context = f"{metric} {val_raw} {unit_raw} {basis_raw} {notes_raw}".strip()
            qty = build_table_quantity(spec.dimension, val_raw, unit_raw, basis_raw, op, context)
            if qty is None:
                continue

            norm_scope, scope_preds = parse_scope_conditions(scope_raw)
            _, cond_preds = parse_scope_conditions(cond_raw) if cond_raw else ("global", [])
            all_conds = deduplicate_conditions(scope_preds + cond_preds)

            excerpt = redact_secrets(raw_lines[line_no - 1].strip() if line_no <= len(raw_lines) else context)[:240]
            invariants.append(
                AtomicInvariant(
                    concept_key=spec.key,
                    concept_label=spec.label,
                    scope=norm_scope,
                    conditions=all_conds,
                    condition_expr=predicates_to_expr(all_conds),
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
                        canonical_coord=f"row:{line_no}",
                    ),
                    extraction_method="csv_row",
                )
            )

        return invariants

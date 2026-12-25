"""Excel (`.xlsx` / `.xlsm`) workbook pricing & approval matrix extractor."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from drift_radar.concepts import ConceptRegistry
from drift_radar.conditions import deduplicate_conditions, parse_scope_conditions
from drift_radar.extractors.base import BaseExtractor, rel_posix_path
from drift_radar.extractors.table_csv import _pick_col, build_table_quantity
from drift_radar.models import ArtifactSource, AtomicInvariant, MediumType
from drift_radar.normalizer import normalize_operator


class TableExcelExtractor(BaseExtractor):
    """Extract business invariants from multi-sheet Excel workbooks via openpyxl."""

    medium = MediumType.TABLE
    supported_extensions = (".xlsx", ".xlsm")

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        try:
            import openpyxl  # type: ignore[import-not-found]
        except ImportError:
            return []

        rel_path = rel_posix_path(path, root_dir)
        wb = openpyxl.load_workbook(filename=str(path), data_only=True, read_only=True)
        invariants: list[AtomicInvariant] = []

        try:
            for sheet in wb.worksheets:
                rows_iter = sheet.iter_rows(values_only=True)
                try:
                    header_tuple = next(rows_iter)
                except StopIteration:
                    continue

                headers = [str(h).strip() if h is not None else "" for h in header_tuple]
                if not any(headers):
                    continue

                raw_rows: list[tuple[int, dict[str, str]]] = []
                for r_idx, values in enumerate(rows_iter, start=2):
                    if not any(v is not None and str(v).strip() != "" for v in values):
                        continue
                    row_dict: dict[str, str] = {}
                    for col_idx, h in enumerate(headers):
                        if not h:
                            continue
                        cell_val = values[col_idx] if col_idx < len(values) else None
                        if cell_val is None:
                            row_dict[h] = ""
                        elif isinstance(cell_val, bool):
                            row_dict[h] = "true" if cell_val else "false"
                        else:
                            row_dict[h] = str(cell_val).strip()
                    raw_rows.append((r_idx, row_dict))

                sheet_version: Optional[str] = None
                sheet_effective: Optional[str] = None
                for _, row in raw_rows:
                    metric = _pick_col(row, ("metric", "key", "rule", "concept", "rule_key", "指标"))
                    val = _pick_col(row, ("value", "threshold", "amount", "数值"))
                    eff = _pick_col(row, ("effective_date", "updated_at", "生效日期"))
                    if metric.lower() in {"policy_version", "rules_version", "策略版本"} and val:
                        sheet_version = val
                    if eff and (sheet_effective is None or eff > sheet_effective):
                        sheet_effective = eff

                for row_no, row in raw_rows:
                    metric = _pick_col(row, ("metric", "key", "rule", "concept", "rule_key", "指标"))
                    op_raw = _pick_col(row, ("rule_operator", "operator", "op", "操作符"))
                    val_raw = _pick_col(row, ("value", "threshold", "amount", "数值"))
                    unit_raw = _pick_col(row, ("unit", "单位"))
                    basis_raw = _pick_col(row, ("basis", "tax_basis", "direction", "口径"))
                    scope_raw = _pick_col(row, ("scope", "plan", "适用范围")) or "global"
                    cond_raw = _pick_col(row, ("condition", "conditions", "前提条件", "条件"))
                    eff_raw = _pick_col(row, ("effective_date", "updated_at", "生效日期")) or sheet_effective
                    notes_raw = _pick_col(row, ("notes", "description", "说明", "备注"))

                    if not metric and not notes_raw:
                        continue

                    spec = registry.match_csv_metric(metric) or registry.match_text_clause(
                        notes_raw, exclude_version=False
                    )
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

                    excerpt_parts = [f"{k}={v}" for k, v in row.items() if v]
                    invariants.append(
                        AtomicInvariant(
                            concept_key=spec.key,
                            concept_label=spec.label,
                            scope=norm_scope,
                            conditions=all_conds,
                            quantity=qty,
                            source=ArtifactSource(
                                path=rel_path,
                                medium=MediumType.TABLE,
                                line_start=row_no,
                                line_end=row_no,
                                symbol=f"{sheet.title}!row:{row_no} ({metric})",
                                excerpt=", ".join(excerpt_parts)[:240],
                                doc_version=sheet_version,
                                effective_date=eff_raw,
                            ),
                            extraction_method="xlsx_row",
                            confidence=0.96,
                        )
                    )
        finally:
            wb.close()

        return invariants

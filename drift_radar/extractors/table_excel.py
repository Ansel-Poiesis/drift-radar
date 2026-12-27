"""Excel (`.xlsx` / `.xlsm`) workbook pricing & approval matrix extractor.

v3.0 upgrades:
  - Non-read-only openpyxl loading to expand `ws.merged_cells.ranges` cleanly into a dense grid.
  - Supports both vertical KV (`metric`/`value`) tables and multi-column cohort matrices
    (`| 地区 | 客户层级 | 退款窗口期 | 自动审批上限 |`).
  - Records exact Excel cell coordinates in `ArtifactSource.canonical_coord` (e.g. `Sheet1!C4`).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from drift_radar.concepts import ConceptRegistry, ConceptSpec
from drift_radar.conditions import (
    deduplicate_conditions,
    extract_text_conditions,
    parse_scope_conditions,
    predicates_to_expr,
)
from drift_radar.extractors.base import BaseExtractor, rel_posix_path
from drift_radar.extractors.doc_policy import (
    SCOPE_HEADER_HINTS,
    SLA_PENALTY_HINTS,
    _extract_cell_quantity,
)
from drift_radar.extractors.table_csv import _pick_col, build_table_quantity
from drift_radar.models import ArtifactSource, AtomicInvariant, ConditionPredicate, MediumType
from drift_radar.normalizer import normalize_operator
from drift_radar.redaction import is_sensitive_key, redact_secrets

_KV_METRIC_HEADERS = (
    "metric",
    "key",
    "rule",
    "concept",
    "rule_key",
    "指标",
    "指标名称",
    "规则项",
    "规则名称",
    "规则",
    "条款",
    "参数",
    "参数名",
    "配置项",
)
_KV_VALUE_HEADERS = (
    "value",
    "threshold",
    "amount",
    "数值",
    "阈值",
    "阈值规定",
    "标准值",
    "限额",
    "上限",
    "下限",
    "要求",
    "规定值",
    "规定",
)
_KV_METRIC_SET = set(_KV_METRIC_HEADERS)
_KV_VALUE_SET = set(_KV_VALUE_HEADERS)


def _cell_to_str(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, bool):
        return "true" if val else "false"
    return str(val).strip()


def _expand_sheet_grid(sheet) -> list[list[str]]:
    """Read an openpyxl worksheet into a 0-indexed dense 2D string grid with all merged cells expanded."""
    max_row = sheet.max_row or 0
    max_col = sheet.max_column or 0
    if max_row <= 0 or max_col <= 0:
        return []

    grid: list[list[str]] = [["" for _ in range(max_col)] for _ in range(max_row)]
    for r_idx, row in enumerate(sheet.iter_rows(min_row=1, max_row=max_row, min_col=1, max_col=max_col, values_only=True)):
        for c_idx, val in enumerate(row):
            grid[r_idx][c_idx] = _cell_to_str(val)

    # Expand merged cell ranges from top-left anchor to every cell in the merged region
    merged_ranges = getattr(sheet, "merged_cells", None)
    if merged_ranges is not None:
        for mrange in list(merged_ranges.ranges):
            min_r, min_c, max_r, max_c = mrange.min_row, mrange.min_col, mrange.max_row, mrange.max_col
            if min_r < 1 or min_c < 1 or min_r > max_row or min_c > max_col:
                continue
            anchor_val = grid[min_r - 1][min_c - 1]
            if not anchor_val:
                continue
            for r in range(min_r - 1, min(max_r, max_row)):
                for c in range(min_c - 1, min(max_c, max_col)):
                    if not grid[r][c]:
                        grid[r][c] = anchor_val
    return grid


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
            from openpyxl.utils import get_column_letter  # type: ignore[import-not-found]
        except ImportError:
            return []

        rel_path = rel_posix_path(path, root_dir)
        wb = openpyxl.load_workbook(filename=str(path), data_only=True, read_only=False)
        invariants: list[AtomicInvariant] = []

        try:
            for sheet in wb.worksheets:
                grid = _expand_sheet_grid(sheet)
                if not grid:
                    continue

                # Locate header row (skip optional merged title banner row with a single unique text value)
                header_row_idx = 0
                banner_text = ""
                for r_idx, row_vals in enumerate(grid):
                    non_empty = [v for v in row_vals if v]
                    if not non_empty:
                        continue
                    unique_vals = set(non_empty)
                    if (
                        r_idx == 0
                        and len(unique_vals) == 1
                        and len(grid) > 1
                        and len({v for v in grid[1] if v}) >= 2
                    ):
                        banner_text = non_empty[0]
                        continue
                    header_row_idx = r_idx
                    break

                headers = grid[header_row_idx]
                if not any(headers):
                    continue
                lowered_headers = [h.strip().lower() for h in headers]
                data_rows_grid = [
                    (header_row_idx + 2 + offset, row_vals)
                    for offset, row_vals in enumerate(grid[header_row_idx + 1 :])
                    if any(v for v in row_vals)
                ]
                if not data_rows_grid:
                    continue

                is_kv_table = bool(set(lowered_headers) & _KV_METRIC_SET) and bool(
                    set(lowered_headers) & _KV_VALUE_SET
                )

                # Topology A: Standard vertical KV table (`metric`, `operator`, `value`, `unit`, ...)
                if is_kv_table:
                    val_col_idx = next(
                        (i for i, h in enumerate(lowered_headers) if h in _KV_VALUE_SET),
                        0,
                    )
                    val_col_letter = get_column_letter(val_col_idx + 1)
                    kv_scope_headers = [
                        headers[i]
                        for i, h_low in enumerate(lowered_headers)
                        if headers[i]
                        and h_low not in _KV_METRIC_SET
                        and h_low not in _KV_VALUE_SET
                        and any(hint in h_low for hint in SCOPE_HEADER_HINTS)
                    ]
                    banner_conds = extract_text_conditions(banner_text) if banner_text else []

                    raw_rows: list[tuple[int, dict[str, str]]] = []
                    for row_no, vals in data_rows_grid:
                        row_dict = {
                            headers[col_idx]: vals[col_idx]
                            for col_idx in range(len(headers))
                            if headers[col_idx]
                        }
                        raw_rows.append((row_no, row_dict))

                    sheet_version: Optional[str] = None
                    sheet_effective: Optional[str] = None
                    for _, row in raw_rows:
                        metric = _pick_col(row, _KV_METRIC_HEADERS)
                        val = _pick_col(row, _KV_VALUE_HEADERS)
                        eff = _pick_col(row, ("effective_date", "updated_at", "生效日期"))
                        if metric.lower() in {"policy_version", "rules_version", "策略版本"} and val:
                            sheet_version = val
                        if eff and (sheet_effective is None or eff > sheet_effective):
                            sheet_effective = eff

                    for row_no, row in raw_rows:
                        metric = _pick_col(row, _KV_METRIC_HEADERS)
                        op_raw = _pick_col(row, ("rule_operator", "operator", "op", "操作符"))
                        val_raw = _pick_col(row, _KV_VALUE_HEADERS)
                        unit_raw = _pick_col(row, ("unit", "单位"))
                        basis_raw = _pick_col(row, ("basis", "tax_basis", "direction", "口径"))
                        scope_raw = _pick_col(row, ("scope", "plan", "适用范围")) or "global"
                        cond_raw = _pick_col(row, ("condition", "conditions", "前提条件", "条件"))
                        eff_raw = _pick_col(row, ("effective_date", "updated_at", "生效日期")) or sheet_effective
                        notes_raw = _pick_col(row, ("notes", "description", "说明", "备注"))

                        if not metric and not notes_raw:
                            continue
                        if metric and is_sensitive_key(metric):
                            continue

                        spec = registry.match_csv_metric(metric) or registry.match_text_clause(
                            f"{metric} {notes_raw}".strip(), exclude_version=False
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
                        extra_scope_preds: list[ConditionPredicate] = []
                        for sh in kv_scope_headers:
                            sc_val = (row.get(sh) or "").strip()
                            if not sc_val:
                                continue
                            _, p_sc = parse_scope_conditions(sc_val)
                            extra_scope_preds.extend(p_sc)
                            extra_scope_preds.extend(extract_text_conditions(sc_val))
                        all_conds = deduplicate_conditions(banner_conds + scope_preds + cond_preds + extra_scope_preds)

                        coord = f"{sheet.title}!{val_col_letter}{row_no}"
                        excerpt_parts = [f"{k}={v}" for k, v in row.items() if v]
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
                                    line_start=row_no,
                                    line_end=row_no,
                                    symbol=f"{sheet.title}!row:{row_no} ({metric})",
                                    excerpt=redact_secrets(", ".join(excerpt_parts))[:240],
                                    doc_version=sheet_version,
                                    effective_date=eff_raw,
                                    canonical_coord=coord,
                                ),
                                extraction_method="xlsx_row",
                                confidence=0.96,
                            )
                        )
                    continue

                # Topology B: Multi-column cohort matrix (`| 地区 | 客户层级 | 退款窗口期 | 自动审批上限 |`)
                header_blob = " ".join(headers).lower()
                is_penalty_table = any(tok in header_blob or tok in banner_text.lower() for tok in SLA_PENALTY_HINTS)
                banner_conds = extract_text_conditions(banner_text) if banner_text else []

                scope_cols: list[int] = []
                concept_cols: list[tuple[int, ConceptSpec, str]] = []
                for col_idx, h_raw in enumerate(headers):
                    h_clean = h_raw.strip()
                    h_low = h_clean.lower()
                    if not h_clean or is_sensitive_key(h_clean):
                        continue
                    spec = registry.match_csv_metric(h_clean) or registry.match_text_clause(h_clean, exclude_version=True)
                    if spec is not None:
                        if spec.key == "sla.uptime_target" and is_penalty_table:
                            continue
                        concept_cols.append((col_idx, spec, h_clean))
                    elif any(tok in h_low for tok in SCOPE_HEADER_HINTS):
                        scope_cols.append(col_idx)

                if not concept_cols:
                    continue

                for row_no, row_vals in data_rows_grid:
                    row_conds: list[ConditionPredicate] = []
                    for s_idx in scope_cols:
                        if s_idx < len(row_vals) and row_vals[s_idx]:
                            _, parsed_c = parse_scope_conditions(row_vals[s_idx])
                            row_conds.extend(parsed_c or extract_text_conditions(row_vals[s_idx]))

                    merged_conds = list(deduplicate_conditions(row_conds))
                    row_vars = {c.var for c in merged_conds}
                    for bc in banner_conds:
                        if bc.var not in row_vars:
                            merged_conds.append(bc)

                    excerpt_parts = [f"{headers[i]}={row_vals[i]}" for i in range(len(headers)) if headers[i] and row_vals[i]]
                    row_excerpt = redact_secrets(", ".join(excerpt_parts))[:240]

                    for col_idx, spec, h_text in concept_cols:
                        if col_idx >= len(row_vals):
                            continue
                        cell_val = row_vals[col_idx]
                        if not cell_val:
                            continue
                        if spec.key == "sla.uptime_target" and any(tok in cell_val.lower() for tok in SLA_PENALTY_HINTS):
                            continue
                        qty = _extract_cell_quantity(spec, h_text, cell_val)
                        if qty is None:
                            continue
                        cell_conds = list(merged_conds)
                        c_vars = {c.var for c in cell_conds}
                        for extra_c in extract_text_conditions(cell_val):
                            if extra_c.var not in c_vars:
                                cell_conds.append(extra_c)
                        dedup_conds = deduplicate_conditions(cell_conds)

                        col_letter = get_column_letter(col_idx + 1)
                        coord = f"{sheet.title}!{col_letter}{row_no}"
                        invariants.append(
                            AtomicInvariant(
                                concept_key=spec.key,
                                concept_label=spec.label,
                                conditions=dedup_conds,
                                condition_expr=predicates_to_expr(dedup_conds),
                                quantity=qty,
                                source=ArtifactSource(
                                    path=rel_path,
                                    medium=MediumType.TABLE,
                                    line_start=row_no,
                                    line_end=row_no,
                                    symbol=f"{coord} ({h_text})",
                                    excerpt=row_excerpt,
                                    canonical_coord=coord,
                                ),
                                extraction_method="xlsx_row",
                                confidence=0.96,
                            )
                        )
        finally:
            wb.close()

        return invariants

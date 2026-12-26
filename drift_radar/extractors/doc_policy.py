"""Policy document extractor for Markdown, plain text, PDF, and Word (`.docx`) documents.

v2.3 upgrade:
  - Full Markdown & Word multi-column table cross-header parser: maps header columns
    to business concepts and cohort scope columns (e.g. `| 客户层级 | 退款期限 | 自动审批上限 |`),
    plus 2-column Key-Value rule tables (`| 规则项 | 阈值 |`).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from drift_radar.concepts import ConceptRegistry, ConceptSpec
from drift_radar.conditions import deduplicate_conditions, extract_text_conditions, parse_scope_conditions
from drift_radar.extractors.base import BaseExtractor, rel_posix_path
from drift_radar.models import ArtifactSource, AtomicInvariant, ConditionPredicate, MediumType
from drift_radar.normalizer import (
    detect_tax_basis,
    extract_quantity_from_clause,
    infer_unit_from_identifier,
    normalize_currency,
    normalize_duration,
    normalize_rate,
    normalize_version,
)

VERSION_LINE_RE = re.compile(
    r"(?:策略版本|制度版本|文档版本|版本号|版本|policy[_\s-]*version|version)\s*[:：]\s*(v?\d+(?:\.\d+){1,3})",
    re.IGNORECASE,
)
EFFECTIVE_DATE_RE = re.compile(
    r"(?:生效日期|生效时间|effective[_\s-]*date)\s*[:：]\s*(\d{4}-\d{2}-\d{2})",
    re.IGNORECASE,
)
HEADING_RE = re.compile(r"^\s*(#{1,6})\s+(.+?)\s*$")
MD_SEP_ROW_RE = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)+\|?\s*$")

SCOPE_HEADER_HINTS = (
    "层级",
    "等级",
    "客户",
    "套餐",
    "版本",
    "范围",
    "类型",
    "阶段",
    "地区",
    "适用",
    "tier",
    "plan",
    "scope",
    "segment",
    "phase",
    "region",
    "cohort",
)
KV_KEY_HEADER_HINTS = (
    "规则",
    "指标",
    "条款",
    "项目",
    "参数",
    "名称",
    "metric",
    "rule",
    "policy",
    "item",
    "parameter",
    "field",
)
SLA_PENALTY_HINTS = ("赔付", "抵扣", "代金券", "违约赔", "credit", "compensation")


def _split_pipe_row(line: str) -> list[str]:
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if s.endswith("|"):
        s = s[:-1]
    return [cell.strip() for cell in s.split("|")]


def _is_pipe_row(line: str) -> bool:
    s = line.strip()
    if "|" not in s:
        return False
    return len(_split_pipe_row(s)) >= 2


def _read_document_lines(path: Path) -> tuple[list[str], str]:
    suffix = path.suffix.lower()
    if suffix == ".pdf":
        try:
            import pymupdf as fitz  # type: ignore[import-not-found]
        except ImportError:
            try:
                import fitz  # type: ignore[import-not-found]
            except ImportError:
                return [], "doc_clause_regex"
        doc = fitz.open(str(path))
        lines: list[str] = []
        try:
            for page in doc:
                lines.extend(page.get_text("text").splitlines())
        finally:
            doc.close()
        return lines, "pdf_clause"

    if suffix == ".docx":
        try:
            import docx  # type: ignore[import-not-found]
        except ImportError:
            return [], "docx_clause"
        doc = docx.Document(str(path))
        lines = []
        for para in doc.paragraphs:
            txt = para.text.strip()
            if not txt:
                continue
            style_name = (para.style.name if para.style else "").lower()
            if style_name.startswith("heading"):
                lines.append(f"## {txt}")
            else:
                lines.append(txt)
        for table in doc.tables:
            non_empty_rows: list[list[str]] = []
            for row in table.rows:
                cells = [c.text.strip().replace("\n", " ").replace("|", "/") for c in row.cells]
                if any(cells):
                    non_empty_rows.append(cells)
            if not non_empty_rows:
                continue
            lines.append("| " + " | ".join(non_empty_rows[0]) + " |")
            if len(non_empty_rows) > 1:
                lines.append("| " + " | ".join("---" for _ in non_empty_rows[0]) + " |")
                for data_cells in non_empty_rows[1:]:
                    lines.append("| " + " | ".join(data_cells) + " |")
        return lines, "docx_clause"

    return path.read_text(encoding="utf-8-sig").splitlines(), "doc_clause_regex"


def _extract_cell_quantity(spec: ConceptSpec, header_text: str, cell_text: str):
    """Extract normalized quantity from a table cell, inheriting unit/basis hints from header."""
    cleaned_cell = cell_text.strip()
    if not cleaned_cell or cleaned_cell in {"-", "—", "–", "N/A", "n/a", "无", "/"}:
        return None

    # 1. Try direct clause extraction on cell + header tax/basis context
    combined = f"{cleaned_cell} {header_text}"
    qty = extract_quantity_from_clause(cleaned_cell, spec.dimension, spec.default_operator)
    if qty is not None:
        # Inherit explicit tax or business-day basis from column header if cell didn't specify one
        hdr_tax = detect_tax_basis(header_text)
        if hdr_tax and not qty.basis and spec.dimension in {"rate", "currency"}:
            qty = qty.model_copy(update={"basis": hdr_tax})
        if spec.dimension == "duration" and qty.basis != "business_day" and (
            "工作日" in header_text or "business" in header_text.lower()
        ):
            if qty.value is not None and qty.canonical_unit == "calendar_day":
                qty = normalize_duration(
                    qty.value,
                    "工作日",
                    operator=qty.operator,
                    context_text=combined,
                    explicit_basis="business_day",
                    raw_value=cleaned_cell,
                )
        return qty

    # 2. Bare numeric cell (e.g. header="退款期限（工作日）", cell="7") -> synthesize with header unit
    if re.fullmatch(r"\d+(?:,\d{3})*(?:\.\d+)?", cleaned_cell):
        num = float(cleaned_cell.replace(",", ""))
        if spec.dimension == "duration":
            unit = infer_unit_from_identifier("", header_text, "duration")
            return normalize_duration(
                num,
                unit,
                operator=spec.default_operator,
                context_text=combined,
                explicit_basis="business_day" if unit == "工作日" else None,
                raw_value=f"{cleaned_cell} ({header_text})",
            )
        if spec.dimension == "currency":
            unit = infer_unit_from_identifier("", header_text, "currency")
            return normalize_currency(
                num,
                unit,
                operator=spec.default_operator,
                context_text=combined,
                raw_value=f"{cleaned_cell} ({header_text})",
            )
        if spec.dimension == "rate":
            return normalize_rate(
                num,
                "%" if ("%" in header_text or "费率" in header_text or "比例" in header_text) else "",
                operator=spec.default_operator,
                context_text=combined,
                raw_value=f"{cleaned_cell} ({header_text})",
            )

    # 3. Fallback: parse combined header + cell text
    return extract_quantity_from_clause(f"{header_text} {cleaned_cell}", spec.dimension, spec.default_operator)


def _parse_pipe_table_block(
    header_cells: list[str],
    data_rows: list[tuple[int, str, list[str]]],
    *,
    rel_path: str,
    current_heading: str,
    heading_conditions: list[ConditionPredicate],
    doc_version: Optional[str],
    effective_date: Optional[str],
    method_name: str,
    registry: ConceptRegistry,
) -> list[AtomicInvariant]:
    """Parse a Markdown or Word pipe-table using column-header cross-mapping or KV row mapping."""
    header_blob = " ".join(header_cells).lower()
    is_penalty_table = any(tok in header_blob or tok in current_heading.lower() for tok in SLA_PENALTY_HINTS)

    scope_cols: list[int] = []
    concept_cols: list[tuple[int, ConceptSpec, str]] = []

    for col_idx, h_raw in enumerate(header_cells):
        h_clean = h_raw.strip()
        h_low = h_clean.lower()
        if not h_clean:
            continue
        spec = registry.match_csv_metric(h_clean) or registry.match_text_clause(h_clean, exclude_version=True)
        if spec is not None:
            if spec.key == "sla.uptime_target" and is_penalty_table:
                continue
            concept_cols.append((col_idx, spec, h_clean))
        elif any(tok in h_low for tok in SCOPE_HEADER_HINTS):
            scope_cols.append(col_idx)

    extracted: list[AtomicInvariant] = []

    # Topology A: Multi-column concept matrix (e.g. | 客户层级 | 退款窗口期 | 自动审批上限 | 违约金费率 |)
    if concept_cols:
        for row_lno, raw_line, cells in data_rows:
            row_conds: list[ConditionPredicate] = []
            for s_idx in scope_cols:
                if s_idx < len(cells) and cells[s_idx]:
                    _, parsed_c = parse_scope_conditions(cells[s_idx])
                    row_conds.extend(parsed_c or extract_text_conditions(cells[s_idx]))

            merged_conds = list(deduplicate_conditions(row_conds))
            row_vars = {c.var for c in merged_conds}
            for hc in heading_conditions:
                if hc.var not in row_vars:
                    merged_conds.append(hc)

            for col_idx, spec, h_text in concept_cols:
                if col_idx >= len(cells):
                    continue
                cell_val = cells[col_idx]
                if spec.key == "sla.uptime_target" and any(tok in cell_val.lower() for tok in SLA_PENALTY_HINTS):
                    continue
                qty = _extract_cell_quantity(spec, h_text, cell_val)
                if qty is None:
                    continue
                # Also pick up cell-specific inline cohort conditions if any
                cell_conds = list(merged_conds)
                c_vars = {c.var for c in cell_conds}
                for extra_c in extract_text_conditions(cell_val):
                    if extra_c.var not in c_vars:
                        cell_conds.append(extra_c)

                extracted.append(
                    AtomicInvariant(
                        concept_key=spec.key,
                        concept_label=spec.label,
                        conditions=deduplicate_conditions(cell_conds),
                        quantity=qty,
                        source=ArtifactSource(
                            path=rel_path,
                            medium=MediumType.DOC,
                            line_start=row_lno,
                            line_end=row_lno,
                            symbol=f"{current_heading} [table:{h_text}]",
                            excerpt=raw_line.strip()[:240],
                            doc_version=doc_version,
                            effective_date=effective_date,
                        ),
                        extraction_method=f"{method_name}_table",
                        confidence=0.96,
                    )
                )
        return extracted

    # Topology B: Key-Value vertical table (e.g. | 规则项 | 阈值规定 | 适用范围 |)
    if header_cells and any(tok in header_cells[0].lower() for tok in KV_KEY_HEADER_HINTS) and len(header_cells) >= 2:
        for row_lno, raw_line, cells in data_rows:
            if len(cells) < 2 or not cells[0]:
                continue
            key_cell = cells[0]
            val_cell = cells[1]
            extra_cells = " ".join(cells[2:])
            spec = registry.match_csv_metric(key_cell) or registry.match_text_clause(key_cell, exclude_version=True)
            if spec is None:
                continue
            if spec.key == "sla.uptime_target" and (
                is_penalty_table or any(tok in raw_line.lower() for tok in SLA_PENALTY_HINTS)
            ):
                continue
            qty = _extract_cell_quantity(spec, f"{key_cell} {extra_cells}".strip(), val_cell)
            if qty is None:
                continue
            row_conds = extract_text_conditions(f"{key_cell} {val_cell} {extra_cells}")
            merged_conds = list(row_conds)
            row_vars = {c.var for c in merged_conds}
            for hc in heading_conditions:
                if hc.var not in row_vars:
                    merged_conds.append(hc)
            extracted.append(
                AtomicInvariant(
                    concept_key=spec.key,
                    concept_label=spec.label,
                    conditions=deduplicate_conditions(merged_conds),
                    quantity=qty,
                    source=ArtifactSource(
                        path=rel_path,
                        medium=MediumType.DOC,
                        line_start=row_lno,
                        line_end=row_lno,
                        symbol=f"{current_heading} [table:{key_cell}]",
                        excerpt=raw_line.strip()[:240],
                        doc_version=doc_version,
                        effective_date=effective_date,
                    ),
                    extraction_method=f"{method_name}_table",
                    confidence=0.96,
                )
            )
    return extracted


class DocPolicyExtractor(BaseExtractor):
    """Extract business policy invariants from Markdown/Text/PDF/Word documents with exact provenance."""

    medium = MediumType.DOC
    supported_extensions = (".md", ".markdown", ".txt", ".pdf", ".docx")

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        lines, method_name = _read_document_lines(path)
        if not lines:
            return []

        rel_path = rel_posix_path(path, root_dir)
        doc_version: Optional[str] = None
        version_line_no: Optional[int] = None
        version_excerpt: str = ""
        effective_date: Optional[str] = None

        # First pass: read version and effective date metadata
        for idx, raw_line in enumerate(lines, start=1):
            if doc_version is None:
                vm = VERSION_LINE_RE.search(raw_line)
                if vm:
                    doc_version = vm.group(1)
                    version_line_no = idx
                    version_excerpt = raw_line.strip()
            if effective_date is None:
                dm = EFFECTIVE_DATE_RE.search(raw_line)
                if dm:
                    effective_date = dm.group(1)

        invariants: list[AtomicInvariant] = []

        if doc_version and version_line_no is not None:
            ver_qty = normalize_version(doc_version)
            ver_spec = registry.get("policy.version")
            if ver_qty and ver_spec:
                invariants.append(
                    AtomicInvariant(
                        concept_key=ver_spec.key,
                        concept_label=ver_spec.label,
                        quantity=ver_qty,
                        source=ArtifactSource(
                            path=rel_path,
                            medium=MediumType.DOC,
                            line_start=version_line_no,
                            line_end=version_line_no,
                            symbol="document.metadata.version",
                            excerpt=version_excerpt,
                            doc_version=doc_version,
                            effective_date=effective_date,
                        ),
                        extraction_method="doc_metadata",
                    )
                )

        # Second pass: scan pipe tables and prose clauses outside fenced code blocks
        in_code_fence = False
        current_heading = "document"
        heading_conditions: list[ConditionPredicate] = []
        i = 0
        total_lines = len(lines)

        while i < total_lines:
            idx = i + 1
            raw_line = lines[i]
            stripped = raw_line.strip()

            if stripped.startswith("```"):
                in_code_fence = not in_code_fence
                i += 1
                continue
            if in_code_fence or not stripped:
                i += 1
                continue

            hm = HEADING_RE.match(stripped)
            if hm:
                current_heading = hm.group(2).strip()
                heading_conditions = extract_text_conditions(current_heading)
                i += 1
                continue

            # Detect Markdown / Word pipe-table block (`header` + `---` separator + data rows)
            if i + 1 < total_lines and _is_pipe_row(raw_line) and MD_SEP_ROW_RE.match(lines[i + 1]):
                header_cells = _split_pipe_row(raw_line)
                data_rows: list[tuple[int, str, list[str]]] = []
                j = i + 2
                while j < total_lines and _is_pipe_row(lines[j]) and not lines[j].strip().startswith("```"):
                    data_rows.append((j + 1, lines[j], _split_pipe_row(lines[j])))
                    j += 1

                table_invs = _parse_pipe_table_block(
                    header_cells,
                    data_rows,
                    rel_path=rel_path,
                    current_heading=current_heading,
                    heading_conditions=heading_conditions,
                    doc_version=doc_version,
                    effective_date=effective_date,
                    method_name=method_name,
                    registry=registry,
                )
                if table_invs:
                    invariants.extend(table_invs)
                    i = j
                    continue

            if stripped in {"---", "..."} or re.fullmatch(r"[\|\-\s:]+", stripped):
                i += 1
                continue

            # A leading Markdown quote is not a strict lower bound. Preserve the source excerpt.
            prose = re.sub(r"^(?:>\s+)+", "", stripped) if path.suffix.lower() in {".md", ".markdown"} else stripped
            sub_clauses = [c.strip() for c in re.split(r"[；;]", prose) if c.strip()]
            seen_keys_on_line: set[tuple[str, str]] = set()

            for clause in sub_clauses:
                candidates = registry.rank_text_clauses(clause, exclude_version=True)
                clause_conds = extract_text_conditions(clause)
                merged_conds = list(clause_conds)
                clause_vars = {c.var for c in clause_conds}
                for hc in heading_conditions:
                    if hc.var not in clause_vars:
                        merged_conds.append(hc)

                cond_sig = "|".join(c.display() for c in merged_conds)
                for spec in candidates:
                    if (spec.key, cond_sig) in seen_keys_on_line:
                        continue
                    if spec.key == "sla.uptime_target" and any(tok in clause.lower() for tok in SLA_PENALTY_HINTS):
                        continue
                    qty = extract_quantity_from_clause(clause, spec.dimension, spec.default_operator)
                    if qty is None:
                        continue
                    seen_keys_on_line.add((spec.key, cond_sig))
                    invariants.append(
                        AtomicInvariant(
                            concept_key=spec.key,
                            concept_label=spec.label,
                            conditions=merged_conds,
                            quantity=qty,
                            source=ArtifactSource(
                                path=rel_path,
                                medium=MediumType.DOC,
                                line_start=idx,
                                line_end=idx,
                                symbol=current_heading,
                                excerpt=stripped[:240],
                                doc_version=doc_version,
                                effective_date=effective_date,
                            ),
                            extraction_method=method_name,
                            confidence=0.95,
                        )
                    )
                    break

            i += 1

        return invariants

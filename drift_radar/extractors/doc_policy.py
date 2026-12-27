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
from drift_radar.conditions import (
    deduplicate_conditions,
    extract_text_conditions,
    parse_scope_conditions,
    predicates_to_expr,
)
from drift_radar.extractors.base import BaseExtractor, rel_posix_path
from drift_radar.models import ArtifactSource, AtomicInvariant, ConditionPredicate, MediumType, NormalizedQuantity, Operator
from drift_radar.normalizer import (
    detect_tax_basis,
    extract_quantity_from_clause,
    infer_unit_from_identifier,
    make_interval_quantity,
    normalize_currency,
    normalize_data_size,
    normalize_duration,
    normalize_rate,
    normalize_throughput,
    normalize_version,
    parse_number,
)
from drift_radar.redaction import redact_secrets

VERSION_LINE_RE = re.compile(
    r"^\s*(?:[-*•>]\s*)*(?:\*\*)?(?:策略版本|制度版本|文档版本|政策版本|规则版本|版本号|版本|policy[_\s-]*version|rules[_\s-]*version|doc[_\s-]*version|version)(?:\*\*)?\s*[:：]\s*(?:\*\*)?(v?\d+(?:\.\d+){1,3})\b",
    re.IGNORECASE,
)
EFFECTIVE_DATE_RE = re.compile(
    r"(?:生效日期|生效时间|effective[_\s-]*date)\s*[:：]\s*(\d{4}-\d{2}-\d{2})",
    re.IGNORECASE,
)
HEADING_RE = re.compile(r"^\s*(#{1,6})\s+(.+?)\s*$")
MD_SEP_ROW_RE = re.compile(r"^\s*\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)+\|?\s*$")
_FENCE_OPEN_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_INLINE_CODE_SPAN_RE = re.compile(r"`[^`]+`")
_UNESCAPED_PIPE_SPLIT_RE = re.compile(r"(?<!\\)\|")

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
    """Split a Markdown pipe-table row respecting escaped pipes (`\\|`)."""
    s = line.strip()
    if s.startswith("|"):
        s = s[1:]
    if re.search(r"(?<!\\)\|$", s):
        s = s[:-1]
    return [cell.replace(r"\|", "|").strip() for cell in _UNESCAPED_PIPE_SPLIT_RE.split(s)]


def _is_pipe_row(line: str) -> bool:
    s = line.strip()
    if not _UNESCAPED_PIPE_SPLIT_RE.search(s):
        return False
    return len(_split_pipe_row(s)) >= 2


def _update_fence_state(
    raw_line: str,
    fence_char: Optional[str],
    fence_len: int,
) -> tuple[bool, Optional[str], int]:
    """CommonMark fence tracker supporting both backticks (```) and tildes (~~~)."""
    m = _FENCE_OPEN_RE.match(raw_line)
    if fence_char is None:
        if m:
            seq = m.group(1)
            return True, seq[0], len(seq)
        return False, None, 0
    # Inside fence: close only on matching fence char of at least fence_len with trailing whitespace
    if re.match(rf"^\s*{re.escape(fence_char)}{{{fence_len},}}\s*$", raw_line):
        return True, None, 0
    return False, fence_char, fence_len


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

    # 2a. Bare interval cell (e.g. header="退款窗口期（工作日）", cell="14~30" / "14-30" / "[14, 30]")
    if spec.dimension in {"duration", "currency", "rate", "throughput", "data_size", "count"}:
        m_br = re.fullmatch(
            r"(?P<lb>[\[(])\s*(?P<lo>\d+(?:,\d{3})*(?:\.\d+)?)\s*[,，]\s*(?P<hi>\d+(?:,\d{3})*(?:\.\d+)?)\s*(?P<rb>[\])])",
            cleaned_cell,
        )
        m_rng = None
        if m_br is None:
            m_rng = re.fullmatch(
                r"(?:between\s+)?(?P<lo>\d+(?:,\d{3})*(?:\.\d+)?)\s*(?:~|～|[-—–]|至|到|\band\b)\s*(?P<hi>\d+(?:,\d{3})*(?:\.\d+)?)",
                cleaned_cell,
                re.IGNORECASE,
            )
        m_iv = m_br or m_rng
        if m_iv is not None:
            lo_num = parse_number(m_iv.group("lo"))
            hi_num = parse_number(m_iv.group("hi"))
            lo_inc = True if m_br is None else (m_br.group("lb") == "[")
            hi_inc = True if m_br is None else (m_br.group("rb") == "]")
            # Avoid misparsing year-month dates like 2026-04
            if not (lo_num >= 1900 and hi_num <= 31) and lo_num < hi_num:
                q_lo = q_hi = None
                if spec.dimension == "duration":
                    unit = infer_unit_from_identifier("", header_text, "duration")
                    eb = "business_day" if unit == "工作日" else None
                    q_lo = normalize_duration(lo_num, unit, operator=Operator.BETWEEN, context_text=combined, explicit_basis=eb)
                    q_hi = normalize_duration(hi_num, unit, operator=Operator.BETWEEN, context_text=combined, explicit_basis=eb)
                elif spec.dimension == "currency":
                    unit = infer_unit_from_identifier("", header_text, "currency")
                    q_lo = normalize_currency(lo_num, unit, operator=Operator.BETWEEN, context_text=combined)
                    q_hi = normalize_currency(hi_num, unit, operator=Operator.BETWEEN, context_text=combined)
                elif spec.dimension == "rate":
                    unit = infer_unit_from_identifier("", header_text, "rate")
                    if not unit and ("%" in header_text or "费率" in header_text or "比例" in header_text):
                        unit = "%"
                    q_lo = normalize_rate(lo_num, unit, operator=Operator.BETWEEN, context_text=combined)
                    q_hi = normalize_rate(hi_num, unit, operator=Operator.BETWEEN, context_text=combined)
                elif spec.dimension == "throughput":
                    unit = infer_unit_from_identifier("", header_text, "throughput")
                    q_lo = normalize_throughput(lo_num, unit, operator=Operator.BETWEEN, context_text=combined)
                    q_hi = normalize_throughput(hi_num, unit, operator=Operator.BETWEEN, context_text=combined)
                elif spec.dimension == "data_size":
                    unit = infer_unit_from_identifier("", header_text, "data_size")
                    q_lo = normalize_data_size(lo_num, unit, operator=Operator.BETWEEN, context_text=combined)
                    q_hi = normalize_data_size(hi_num, unit, operator=Operator.BETWEEN, context_text=combined)
                elif spec.dimension == "count":
                    q_lo = NormalizedQuantity(
                        raw_value=f"{lo_num:g}",
                        value=lo_num,
                        canonical_unit="count",
                        dimension="count",
                        comparable_value=lo_num,
                        operator=Operator.BETWEEN,
                    )
                    q_hi = NormalizedQuantity(
                        raw_value=f"{hi_num:g}",
                        value=hi_num,
                        canonical_unit="count",
                        dimension="count",
                        comparable_value=hi_num,
                        operator=Operator.BETWEEN,
                    )
                if q_lo is not None and q_hi is not None:
                    return make_interval_quantity(
                        q_lo,
                        q_hi,
                        lower_inclusive=lo_inc,
                        upper_inclusive=hi_inc,
                        raw_value=f"{cleaned_cell} ({header_text})",
                    )

    # 2b. Bare numeric cell (e.g. header="退款期限（工作日）", cell="7") -> synthesize with header unit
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
            unit = infer_unit_from_identifier("", header_text, "rate")
            if not unit and ("%" in header_text or "费率" in header_text or "比例" in header_text):
                unit = "%"
            return normalize_rate(
                num,
                unit,
                operator=spec.default_operator,
                context_text=combined,
                raw_value=f"{cleaned_cell} ({header_text})",
            )
        if spec.dimension == "throughput":
            unit = infer_unit_from_identifier("", header_text, "throughput")
            return normalize_throughput(
                num,
                unit,
                operator=spec.default_operator,
                context_text=combined,
                raw_value=f"{cleaned_cell} {unit}",
            )
        if spec.dimension == "data_size":
            unit = infer_unit_from_identifier("", header_text, "data_size")
            return normalize_data_size(
                num,
                unit,
                operator=spec.default_operator,
                context_text=combined,
                raw_value=f"{cleaned_cell} {unit}",
            )

    # 3. Fallback: try appending inferred header unit first, then parse combined header + cell text
    inferred_unit = infer_unit_from_identifier("", header_text, spec.dimension)
    if inferred_unit:
        qty_u = extract_quantity_from_clause(f"{cleaned_cell} {inferred_unit}", spec.dimension, spec.default_operator)
        if qty_u is not None:
            return qty_u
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
        for row_ord, (row_lno, raw_line, cells) in enumerate(data_rows, start=2):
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
                dedup_conds = deduplicate_conditions(cell_conds)

                extracted.append(
                    AtomicInvariant(
                        concept_key=spec.key,
                        concept_label=spec.label,
                        conditions=dedup_conds,
                        condition_expr=predicates_to_expr(dedup_conds),
                        quantity=qty,
                        source=ArtifactSource(
                            path=rel_path,
                            medium=MediumType.DOC,
                            line_start=row_lno,
                            line_end=row_lno,
                            symbol=f"{current_heading} [table:{h_text}]",
                            excerpt=redact_secrets(raw_line.strip())[:240],
                            doc_version=doc_version,
                            effective_date=effective_date,
                            canonical_coord=f"{current_heading}!R{row_ord}C{col_idx + 1}",
                        ),
                        extraction_method=f"{method_name}_table",
                        confidence=0.96,
                    )
                )
        return extracted

    # Topology B: Key-Value vertical table (e.g. | 规则项 | 阈值规定 | 适用范围 |)
    if header_cells and any(tok in header_cells[0].lower() for tok in KV_KEY_HEADER_HINTS) and len(header_cells) >= 2:
        for row_ord, (row_lno, raw_line, cells) in enumerate(data_rows, start=2):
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
            dedup_conds = deduplicate_conditions(merged_conds)
            extracted.append(
                AtomicInvariant(
                    concept_key=spec.key,
                    concept_label=spec.label,
                    conditions=dedup_conds,
                    condition_expr=predicates_to_expr(dedup_conds),
                    quantity=qty,
                    source=ArtifactSource(
                        path=rel_path,
                        medium=MediumType.DOC,
                        line_start=row_lno,
                        line_end=row_lno,
                        symbol=f"{current_heading} [table:{key_cell}]",
                        excerpt=redact_secrets(raw_line.strip())[:240],
                        doc_version=doc_version,
                        effective_date=effective_date,
                        canonical_coord=f"{current_heading}!R{row_ord}C2",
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

        # First pass: read version and effective date metadata (skipping fenced code blocks & inline code)
        m_fence_char: Optional[str] = None
        m_fence_len = 0
        for idx, raw_line in enumerate(lines, start=1):
            toggled, m_fence_char, m_fence_len = _update_fence_state(raw_line, m_fence_char, m_fence_len)
            if toggled or m_fence_char is not None:
                continue
            line_no_code = _INLINE_CODE_SPAN_RE.sub("", raw_line)
            if doc_version is None:
                vm = VERSION_LINE_RE.search(line_no_code)
                if vm:
                    doc_version = vm.group(1)
                    version_line_no = idx
                    version_excerpt = redact_secrets(raw_line.strip())[:240]
            if effective_date is None:
                dm = EFFECTIVE_DATE_RE.search(line_no_code)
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
                            canonical_coord=f"metadata:version#L{version_line_no}",
                        ),
                        extraction_method="doc_metadata",
                    )
                )

        # Second pass: scan pipe tables and prose clauses outside fenced code blocks (` ``` ` and ` ~~~ `)
        fence_char: Optional[str] = None
        fence_len = 0
        current_heading = "document"
        heading_conditions: list[ConditionPredicate] = []
        i = 0
        total_lines = len(lines)

        while i < total_lines:
            idx = i + 1
            raw_line = lines[i]
            stripped = raw_line.strip()

            toggled, fence_char, fence_len = _update_fence_state(raw_line, fence_char, fence_len)
            if toggled or fence_char is not None or not stripped:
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
                while (
                    j < total_lines
                    and _is_pipe_row(lines[j])
                    and not _FENCE_OPEN_RE.match(lines[j])
                ):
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
                dedup_conds = deduplicate_conditions(merged_conds)

                cond_sig = "|".join(c.display() for c in dedup_conds)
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
                            conditions=dedup_conds,
                            condition_expr=predicates_to_expr(dedup_conds),
                            quantity=qty,
                            source=ArtifactSource(
                                path=rel_path,
                                medium=MediumType.DOC,
                                line_start=idx,
                                line_end=idx,
                                symbol=current_heading,
                                excerpt=redact_secrets(stripped)[:240],
                                doc_version=doc_version,
                                effective_date=effective_date,
                                canonical_coord=f"{current_heading}#L{idx}",
                            ),
                            extraction_method=method_name,
                            confidence=0.95,
                        )
                    )
                    break

            i += 1

        return invariants

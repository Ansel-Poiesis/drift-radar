"""Policy document extractor for Markdown, plain text, PDF, and Word (`.docx`) documents."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from drift_radar.concepts import ConceptRegistry
from drift_radar.conditions import extract_text_conditions
from drift_radar.extractors.base import BaseExtractor, rel_posix_path
from drift_radar.models import ArtifactSource, AtomicInvariant, MediumType
from drift_radar.normalizer import extract_quantity_from_clause, normalize_version

VERSION_LINE_RE = re.compile(
    r"(?:策略版本|制度版本|文档版本|版本号|版本|policy[_\s-]*version|version)\s*[:：]\s*(v?\d+(?:\.\d+){1,3})",
    re.IGNORECASE,
)
EFFECTIVE_DATE_RE = re.compile(
    r"(?:生效日期|生效时间|effective[_\s-]*date)\s*[:：]\s*(\d{4}-\d{2}-\d{2})",
    re.IGNORECASE,
)
HEADING_RE = re.compile(r"^\s*(#{1,6})\s+(.+?)\s*$")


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
            for row in table.rows:
                cells = [c.text.strip().replace("\n", " ") for c in row.cells]
                row_txt = " | ".join(c for c in cells if c)
                if row_txt:
                    lines.append(row_txt)
        return lines, "docx_clause"

    return path.read_text(encoding="utf-8-sig").splitlines(), "doc_clause_regex"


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

        # Second pass: scan clauses outside fenced code blocks
        in_code_fence = False
        current_heading = "document"
        heading_conditions = []

        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if stripped.startswith("```"):
                in_code_fence = not in_code_fence
                continue
            if in_code_fence or not stripped:
                continue

            hm = HEADING_RE.match(stripped)
            if hm:
                current_heading = hm.group(2).strip()
                heading_conditions = extract_text_conditions(current_heading)
                continue

            if stripped in {"---", "..."} or re.fullmatch(r"[\|\-\s:]+", stripped):
                continue

            sub_clauses = [c.strip() for c in re.split(r"[；;]", stripped) if c.strip()]
            seen_keys_on_line: set[tuple[str, str]] = set()

            for clause in sub_clauses:
                candidates = registry.rank_text_clauses(clause, exclude_version=True)
                clause_conds = extract_text_conditions(clause)
                # Inherit heading cohort only if clause does not specify its own cohort on the same var
                merged_conds = list(clause_conds)
                clause_vars = {c.var for c in clause_conds}
                for hc in heading_conditions:
                    if hc.var not in clause_vars:
                        merged_conds.append(hc)

                cond_sig = "|".join(c.display() for c in merged_conds)
                for spec in candidates:
                    if (spec.key, cond_sig) in seen_keys_on_line:
                        continue
                    # Skip breach-tier penalty schedules (e.g. "可用性低于 99.0%：赔付 25%") when matching SLA target
                    if spec.key == "sla.uptime_target" and any(
                        tok in clause for tok in ("赔付", "抵扣", "代金券", "违约赔", "credit", "compensation")
                    ):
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

        return invariants

"""Policy document extractor for Markdown, plain text, and optional PDF files."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from drift_radar.concepts import ConceptRegistry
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


def _read_document_lines(path: Path) -> list[str]:
    if path.suffix.lower() == ".pdf":
        try:
            import pymupdf as fitz  # type: ignore[import-not-found]
        except ImportError:
            try:
                import fitz  # type: ignore[import-not-found]
            except ImportError:
                return []
        doc = fitz.open(str(path))
        lines: list[str] = []
        try:
            for page in doc:
                lines.extend(page.get_text("text").splitlines())
        finally:
            doc.close()
        return lines
    return path.read_text(encoding="utf-8-sig").splitlines()


class DocPolicyExtractor(BaseExtractor):
    """Extract business policy invariants from Markdown/Text/PDF documents with exact line numbers."""

    medium = MediumType.DOC
    supported_extensions = (".md", ".markdown", ".txt", ".pdf")

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        lines = _read_document_lines(path)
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
                continue

            # Skip pure Markdown table separator lines or frontmatter delimiters
            if stripped in {"---", "..."} or re.fullmatch(r"[\|\-\s:]+", stripped):
                continue

            # Split multi-clause lines on Chinese/English semicolons while keeping original line ref
            sub_clauses = [c.strip() for c in re.split(r"[；;]", stripped) if c.strip()]
            seen_keys_on_line: set[str] = set()

            for clause in sub_clauses:
                candidates = registry.rank_text_clauses(clause, exclude_version=True)
                for spec in candidates:
                    if spec.key in seen_keys_on_line:
                        continue
                    qty = extract_quantity_from_clause(clause, spec.dimension, spec.default_operator)
                    if qty is None:
                        continue
                    seen_keys_on_line.add(spec.key)
                    invariants.append(
                        AtomicInvariant(
                            concept_key=spec.key,
                            concept_label=spec.label,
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
                            extraction_method="doc_clause_regex",
                            confidence=0.95,
                        )
                    )
                    break

        return invariants

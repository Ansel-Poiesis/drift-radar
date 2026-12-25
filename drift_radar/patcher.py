"""Deterministic Unified Diff patch synthesizer & atomic safe applier (`git apply` ready).

Computes exact line-level literal/basis/boolean/version rewrites on drifting artifacts
against the authoritative baseline, emits standard `git apply`-compatible unified diffs,
and supports atomic `tmp + fsync + os.replace` application with drift verification.
"""

from __future__ import annotations

import difflib
import os
import re
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from drift_radar.models import (
    AtomicInvariant,
    ConflictType,
    ContradictionFinding,
    NormalizedQuantity,
    Operator,
    ScanReport,
)

BINARY_EXTS = {".pdf", ".docx", ".xlsx", ".xlsm"}


@dataclass
class PatchApplyResult:
    """Structured result of applying or dry-running unified patches."""

    dry_run: bool
    files_modified: list[str] = field(default_factory=list)
    edits_applied: int = 0
    edits_skipped: int = 0
    skipped_reasons: list[str] = field(default_factory=list)
    unified_diff: str = ""


def _format_num_clean(val: float) -> str:
    if abs(val - round(val)) < 1e-6:
        return str(int(round(val)))
    return f"{val:.4f}".rstrip("0").rstrip(".")


def _format_target_number(
    ref_qty: NormalizedQuantity,
    target_qty: NormalizedQuantity,
    original_line: str,
) -> Optional[str]:
    """Format the authoritative value in the native numeric representation of the target line."""
    ref_val = ref_qty.comparable_value if ref_qty.comparable_value is not None else ref_qty.value
    if ref_val is None:
        return None

    if ref_qty.dimension == "rate":
        # Check if target line uses decimal representation (e.g. `0.05`) vs percentage (`5%`)
        if "%" in original_line or "百分比" in original_line:
            return _format_num_clean(ref_val)
        return _format_num_clean(round(ref_val / 100.0, 6))

    if ref_qty.dimension == "currency":
        if "万元" in original_line or "万" in original_line:
            return _format_num_clean(round(ref_val / 10_000.0, 6))
        if "千元" in original_line:
            return _format_num_clean(round(ref_val / 1_000.0, 6))
        return _format_num_clean(ref_val)

    if ref_qty.dimension == "duration":
        if target_qty.canonical_unit == "minute" and ref_qty.canonical_unit == "minute" and ref_qty.value is not None:
            return _format_num_clean(ref_qty.value)
        if "工作日" in original_line and ref_qty.canonical_unit == "business_day" and ref_qty.value is not None:
            return _format_num_clean(ref_qty.value)
        if "小时" in original_line:
            return _format_num_clean(ref_val * 24.0)
        return _format_num_clean(round(ref_val))

    if ref_qty.dimension == "count":
        return _format_num_clean(ref_val)

    return _format_num_clean(ref_val)


def synthesize_line_replacement(
    original_line: str,
    target_inv: AtomicInvariant,
    ref_inv: AtomicInvariant,
    conflict_type: ConflictType,
) -> Optional[str]:
    """Deterministically rewrite a single source line to align with the authoritative invariant."""
    rq = ref_inv.quantity
    tq = target_inv.quantity

    # 1. Version drift: replace exact old version token with authoritative version
    if conflict_type == ConflictType.VERSION_DRIFT and rq.version_tuple and tq.version_tuple:
        old_ver_digits = r"\.".join(str(p) for p in tq.version_tuple)
        new_ver_digits = ".".join(str(p) for p in rq.version_tuple)
        pattern = re.compile(rf"(v?){old_ver_digits}\b", re.IGNORECASE)
        if pattern.search(original_line):
            return pattern.sub(rf"\g<1>{new_ver_digits}", original_line, count=1)
        return None

    # 2. Boolean polarity flip
    if rq.dimension == "boolean":
        want_true = rq.operator == Operator.ALLOW
        # Python True/False
        if re.search(r"\b(True|False)\b", original_line):
            return re.sub(r"\b(True|False)\b", "True" if want_true else "False", original_line, count=1)
        # TS/JS/Go/Java/YAML/JSON/SQL lowercase/uppercase
        if re.search(r"\b(TRUE|FALSE)\b", original_line):
            return re.sub(r"\b(TRUE|FALSE)\b", "TRUE" if want_true else "FALSE", original_line, count=1)
        if re.search(r"\b(true|false)\b", original_line):
            return re.sub(r"\b(true|false)\b", "true" if want_true else "false", original_line, count=1)
        # Chinese prose allow/forbid flip
        if want_true:
            for neg in ("严禁", "禁止", "不得", "不允许", "不支持"):
                if neg in original_line:
                    return original_line.replace(neg, "允许", 1)
        else:
            for pos in ("可直接承诺", "允许", "支持"):
                if pos in original_line:
                    return original_line.replace(pos, "严禁", 1)
        return None

    # 3. Numeric / unit / basis alignment
    new_num_str = _format_target_number(rq, tq, original_line)
    updated = original_line

    # Align temporal polarity keywords if opposite
    if rq.polarity and tq.polarity and rq.polarity != tq.polarity:
        if rq.polarity == "before":
            for w in ("延后", "扣款后", "之后", "after"):
                if w in updated:
                    updated = updated.replace(w, "提前" if not w.isascii() else "before", 1)
                    break
        elif rq.polarity == "after":
            for w in ("提前", "到期前", "之前", "before"):
                if w in updated:
                    updated = updated.replace(w, "延后" if not w.isascii() else "after", 1)
                    break

    # Align tax basis markers when present on the line
    if rq.basis and tq.basis and rq.basis != tq.basis:
        if rq.basis == "tax_inclusive":
            updated = updated.replace("不含税", "含税").replace("tax_exclusive", "tax_inclusive")
        elif rq.basis == "tax_exclusive":
            updated = updated.replace("含税", "不含税").replace("tax_inclusive", "tax_exclusive")
        elif rq.basis == "business_day" and "自然日" in updated:
            updated = updated.replace("自然日", "工作日")
        elif rq.basis == "calendar" and "工作日" in updated:
            updated = updated.replace("工作日", "自然日")

    # Replace the target numeric literal accurately
    if new_num_str is not None:
        raw_num_candidates: list[str] = []
        # Extract numeric token from target raw_value first
        for m in re.finditer(r"\d+(?:,\d{3})*(?:\.\d+)?", tq.raw_value):
            tok = m.group(0)
            if tok not in raw_num_candidates:
                raw_num_candidates.append(tok)
        if tq.value is not None:
            for c in (_format_num_clean(tq.value), _format_num_clean(tq.value / 100.0)):
                if c not in raw_num_candidates:
                    raw_num_candidates.append(c)

        replaced_num = False
        for old_tok in raw_num_candidates:
            # Match token not immediately surrounded by digits/word chars
            pat = re.compile(rf"(?<![0-9A-Za-z_]){re.escape(old_tok)}(?![0-9A-Za-z_])")
            if pat.search(updated):
                if old_tok != new_num_str:
                    updated = pat.sub(new_num_str, updated, count=1)
                replaced_num = True
                break

        if not replaced_num and updated == original_line:
            return None

    return updated if updated != original_line else None


def enrich_findings_with_patches(
    findings: list[ContradictionFinding],
    root_dir: Path,
    invariants: Optional[list[AtomicInvariant]] = None,
) -> None:
    """Attach concrete single-line rewrites and unified diffs anchored to the canonical baseline."""
    from drift_radar.engine import _authority_sort_key
    from drift_radar.smt_solver import check_conditions_overlap

    file_cache: dict[str, list[str]] = {}

    def _read_lines(rel_path: str) -> Optional[list[str]]:
        if rel_path in file_cache:
            return file_cache[rel_path]
        full = root_dir / rel_path
        if not full.is_file() or full.suffix.lower() in BINARY_EXTS:
            return None
        try:
            lines = full.read_text(encoding="utf-8-sig").splitlines()
        except OSError:
            return None
        file_cache[rel_path] = lines
        return lines

    # Resolve true canonical authoritative invariant per (concept_key, scope)
    ranked_by_key: dict[tuple[str, str], list[AtomicInvariant]] = {}
    pool: list[AtomicInvariant] = list(invariants or [])
    if not pool:
        for f in findings:
            pool.append(f.left)
            pool.append(f.right)

    grouped: dict[tuple[str, str], list[AtomicInvariant]] = defaultdict(list)
    for inv in pool:
        grouped[(inv.concept_key, inv.scope)].append(inv)
    for k, grp in grouped.items():
        ranked = sorted(grp, key=lambda x: (x.source.path, x.source.line_start))
        ranked.sort(key=_authority_sort_key, reverse=True)
        ranked_by_key[k] = ranked

    for f in findings:
        candidates = ranked_by_key.get((f.concept_key, f.left.scope), [])
        finding_diffs: list[str] = []

        for ps in f.patch_suggestions:
            if ps.target_path == f.right.source.path and ps.line_start == f.right.source.line_start:
                target_inv = f.right
            elif ps.target_path == f.left.source.path and ps.line_start == f.left.source.line_start:
                target_inv = f.left
            else:
                target_inv = f.right

            # Pick the highest-authority invariant overlapping target_inv's cohort
            ref_inv = f.left
            for cand in candidates:
                if check_conditions_overlap(cand.conditions, target_inv.conditions).overlaps:
                    ref_inv = cand
                    break

            # Never emit a patch that rewrites the authoritative anchor toward a drifting file
            if target_inv.source.location_label == ref_inv.source.location_label:
                continue

            lines = _read_lines(ps.target_path)
            if not lines or ps.line_start > len(lines):
                continue
            orig_line = lines[ps.line_start - 1]
            rewritten = synthesize_line_replacement(orig_line, target_inv, ref_inv, f.conflict_type)
            if rewritten is None or rewritten == orig_line:
                continue

            ps.suggested_value = ref_inv.quantity.display_compact()
            ps.replacement_line = rewritten
            ps.auto_applicable = True

            new_lines = list(lines)
            new_lines[ps.line_start - 1] = rewritten
            diff_text = "\n".join(
                difflib.unified_diff(
                    lines,
                    new_lines,
                    fromfile=f"a/{ps.target_path}",
                    tofile=f"b/{ps.target_path}",
                    n=2,
                    lineterm="",
                )
            )
            ps.unified_diff = diff_text
            if diff_text:
                finding_diffs.append(diff_text)

        if finding_diffs:
            f.unified_diff = "\n".join(finding_diffs)


def _rank_finding_for_patch(f: ContradictionFinding) -> tuple[int, int]:
    """Prioritize findings directly anchored to the canonical reference over secondary pairs."""
    is_canonical = bool(f.canonical_reference and f.left.source.location_label in f.canonical_reference)
    return (0 if is_canonical else 1, 0)


def build_combined_unified_diff(report: ScanReport, root_dir: Optional[Path] = None) -> str:
    """Aggregate all auto-applicable edits per file into one clean `git apply`-ready diff."""
    base_dir = Path(root_dir or report.project_root).resolve()
    edits_by_file: dict[str, dict[int, str]] = defaultdict(dict)

    ordered_findings = sorted(report.findings, key=_rank_finding_for_patch)
    for finding in ordered_findings:
        for ps in finding.patch_suggestions:
            if not ps.auto_applicable or ps.replacement_line is None:
                continue
            edits_by_file[ps.target_path].setdefault(ps.line_start, ps.replacement_line)

    diff_blocks: list[str] = []
    for rel_path, line_edits in sorted(edits_by_file.items()):
        full = base_dir / rel_path
        if not full.is_file() or full.suffix.lower() in BINARY_EXTS:
            continue
        old_lines = full.read_text(encoding="utf-8-sig").splitlines()
        new_lines = list(old_lines)
        changed = False
        for lno, repl in sorted(line_edits.items()):
            if 1 <= lno <= len(new_lines) and new_lines[lno - 1] != repl:
                new_lines[lno - 1] = repl
                changed = True
        if not changed:
            continue
        block = "\n".join(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{rel_path}",
                tofile=f"b/{rel_path}",
                n=3,
                lineterm="",
            )
        )
        if block:
            diff_blocks.append(block)

    return ("\n".join(diff_blocks) + "\n") if diff_blocks else ""


def write_patch_file(report: ScanReport, out_path: Path, root_dir: Optional[Path] = None) -> tuple[Path, str]:
    diff_text = build_combined_unified_diff(report, root_dir=root_dir)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(diff_text, encoding="utf-8", newline="\n")
    return out_path, diff_text


def _atomic_write_text(target_path: Path, content: str, newline: str = "\n") -> None:
    """Same-directory tmp + flush + fsync + os.replace atomic write."""
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target_path.name}.",
        suffix=".tmp",
        dir=str(target_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline=newline) as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def apply_report_patches(
    report: ScanReport,
    root_dir: Optional[Path] = None,
    *,
    dry_run: bool = True,
) -> PatchApplyResult:
    """Safely apply auto-generated alignment edits with provenance verification & atomic writes."""
    base_dir = Path(root_dir or report.project_root).resolve()
    edits_by_file: dict[str, dict[int, tuple[str, str]]] = defaultdict(dict)

    ordered_findings = sorted(report.findings, key=_rank_finding_for_patch)
    for finding in ordered_findings:
        for ps in finding.patch_suggestions:
            if not ps.auto_applicable or ps.replacement_line is None:
                continue
            edits_by_file[ps.target_path].setdefault(
                ps.line_start, (ps.current_excerpt, ps.replacement_line)
            )

    result = PatchApplyResult(dry_run=dry_run)
    diff_blocks: list[str] = []

    for rel_path, line_edits in sorted(edits_by_file.items()):
        full = base_dir / rel_path
        if not full.is_file() or full.suffix.lower() in BINARY_EXTS:
            result.edits_skipped += len(line_edits)
            result.skipped_reasons.append(f"{rel_path}: 文件不存在或为二进制介质")
            continue

        raw_bytes = full.read_bytes()
        newline = "\r\n" if b"\r\n" in raw_bytes else "\n"
        had_trailing_nl = raw_bytes.endswith((b"\n", b"\r"))
        text = raw_bytes.decode("utf-8-sig")
        old_lines = text.splitlines()
        new_lines = list(old_lines)
        file_changed = False

        for lno, (expected_excerpt, repl) in sorted(line_edits.items()):
            if not (1 <= lno <= len(old_lines)):
                result.edits_skipped += 1
                result.skipped_reasons.append(f"{rel_path}:{lno}: 行号越界")
                continue
            cur = old_lines[lno - 1]
            # Verify file line hasn't drifted since scan
            if expected_excerpt and expected_excerpt.strip()[:24] not in cur.strip():
                result.edits_skipped += 1
                result.skipped_reasons.append(f"{rel_path}:{lno}: 源行已变动，跳过防误改")
                continue
            if cur != repl:
                new_lines[lno - 1] = repl
                file_changed = True
                result.edits_applied += 1

        if not file_changed:
            continue

        block = "\n".join(
            difflib.unified_diff(
                old_lines,
                new_lines,
                fromfile=f"a/{rel_path}",
                tofile=f"b/{rel_path}",
                n=3,
                lineterm="",
            )
        )
        if block:
            diff_blocks.append(block)

        result.files_modified.append(rel_path)
        if not dry_run:
            out_text = "\n".join(new_lines) + ("\n" if had_trailing_nl else "")
            _atomic_write_text(full, out_text, newline=newline)

    result.unified_diff = ("\n".join(diff_blocks) + "\n") if diff_blocks else ""
    return result

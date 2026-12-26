"""Deterministic Unified Diff patch synthesizer & atomic safe applier (`git apply` ready).

Computes exact line-level literal/basis/boolean/version rewrites on drifting artifacts
against the authoritative baseline, emits standard `git apply`-compatible unified diffs,
and supports atomic `tmp + fsync + os.replace` application with drift verification.
"""

from __future__ import annotations

import difflib
import hashlib
import os
import re
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Optional

from drift_radar.models import (
    AtomicInvariant,
    ConflictType,
    ContradictionFinding,
    MediumType,
    NormalizedQuantity,
    Operator,
    PatchSuggestion,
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


def _literal_replacement(
    line: str,
    old: NormalizedQuantity,
    new: NormalizedQuantity,
) -> Optional[str]:
    """Convert using the scale of the extracted literal, never unrelated words on its line."""
    if old.value is None or new.value is None or old.value == 0:
        return None
    token = re.match(r"\s*(\d+(?:,\d{3})*(?:\.\d+)?)", old.raw_value)
    if token is None:
        return None
    source = token[1]
    literal = Decimal(source.replace(",", ""))
    # An extractor may stringify a float where the source uses an integer.
    if source.endswith(".0"):
        pattern = re.escape(source[:-2]) + r"(?:\.0)?"
    else:
        pattern = re.escape(source)
    matches = list(re.finditer(rf"(?<![0-9A-Za-z_.+-]){pattern}(?![0-9A-Za-z_]|\.\d)", line))
    if len(matches) != 1:
        return None
    match = matches[0]
    if old.value == new.value:
        return line
    # E.g. 500000 分 was normalized to 5000 元. 2000 元 must be written as 200000 分.
    number = Decimal(str(new.value)) * literal / Decimal(str(old.value))
    if not number.is_finite() or number.normalize().as_tuple().exponent < -12:
        return None
    replacement = format(number.normalize(), "f")
    return line[:match.start()] + replacement + line[match.end():]


def _calendar_edit_possible(line: str, target: AtomicInvariant, reference: AtomicInvariant) -> bool:
    """A rough 7/5 comparison is not a working-day calendar implementation."""
    tq, rq = target.quantity, reference.quantity
    if rq.dimension != "duration" or tq.canonical_unit == rq.canonical_unit:
        return True
    if target.source.medium == MediumType.CODE:
        return False
    if {tq.canonical_unit, rq.canonical_unit} != {"business_day", "calendar_day"}:
        return False
    if tq.canonical_unit == "calendar_day":
        return bool(re.search(r"\d+\s*(?:自然日|天)|,天,", line))
    return "工作日" in line


def synthesize_line_replacement(
    original_line: str,
    target_inv: AtomicInvariant,
    ref_inv: AtomicInvariant,
    conflict_type: ConflictType,
) -> Optional[str]:
    """Deterministically rewrite a single source line to align with the authoritative invariant."""
    rq = ref_inv.quantity
    tq = target_inv.quantity

    # Do not blindly rewrite closed interval ranges (`between`) with a single scalar
    if rq.dimension != tq.dimension or not _calendar_edit_possible(original_line, target_inv, ref_inv):
        return None
    if rq.dimension == "currency" and rq.canonical_unit != tq.canonical_unit:
        return None
    if rq.operator == Operator.BETWEEN or tq.operator == Operator.BETWEEN:
        return None

    # 1. Version drift: replace exact old version token with authoritative version
    if conflict_type == ConflictType.VERSION_DRIFT and rq.version_tuple and tq.version_tuple:
        old_ver_digits = r"\.".join(str(p) for p in tq.version_tuple)
        new_ver_digits = ".".join(str(p) for p in rq.version_tuple)
        pattern = re.compile(rf"(?<![\w.])(v?){old_ver_digits}(?![\w.])", re.IGNORECASE)
        if len(pattern.findall(original_line)) == 1:
            return pattern.sub(rf"\g<1>{new_ver_digits}", original_line, count=1)
        return None

    # 2. Boolean polarity flip
    if rq.dimension == "boolean":
        want_true = rq.operator == Operator.ALLOW
        if len(re.findall(r"\b(?:true|false)\b", original_line, re.I)) > 1:
            return None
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
            if "可向客户承诺支持" in original_line:
                return original_line.replace("可向客户承诺支持", "严禁向客户承诺", 1)
            for pos in ("可直接承诺", "允许", "支持"):
                if pos in original_line:
                    return original_line.replace(pos, "严禁", 1)
        return None

    # 3. Numeric / unit / basis alignment
    updated = original_line

    # Align temporal polarity keywords completely (handle compound Chinese phrases like "扣款后延后")
    if rq.polarity and tq.polarity and rq.polarity != tq.polarity:
        if rq.polarity == "before":
            updated = updated.replace("扣款后延后", "到期前提前")
            updated = updated.replace("扣款后", "到期前")
            updated = updated.replace("延后", "提前")
            updated = updated.replace("之后", "之前")
            updated = re.sub(r"\bafter\b", "before", updated, count=1)
        elif rq.polarity == "after":
            updated = updated.replace("到期前提前", "扣款后延后")
            updated = updated.replace("到期前", "扣款后")
            updated = updated.replace("提前", "延后")
            updated = updated.replace("之前", "之后")
            updated = re.sub(r"\bbefore\b", "after", updated, count=1)

    # Align operator phrasing for Chinese prose when switching <= (within) to >= (at least)
    if rq.operator != tq.operator:
        before_operator_edit = updated
        if rq.operator == Operator.GTE and tq.operator == Operator.LTE:
            updated = re.sub(r"(\d+(?:\.\d+)?\s*(?:个?工作日|自然日|天))内", r"至少 \1", updated)
            updated = updated.replace("<=", ">=")
            if "可在到期前提前 至少" in updated:
                updated = updated.replace("可在到期前提前 至少", "须在到期前至少").replace("随时申请", "申请")
        elif rq.operator == Operator.LTE and tq.operator == Operator.GTE:
            updated = updated.replace(">=", "<=")
        if updated == before_operator_edit:
            return None

    # Align tax / calendar basis markers when present on the line
    if rq.basis and tq.basis and rq.basis != tq.basis:
        if rq.basis == "tax_inclusive":
            updated = updated.replace("不含税", "含税").replace("tax_exclusive", "tax_inclusive")
        elif rq.basis == "tax_exclusive":
            updated = updated.replace("含税", "不含税").replace("tax_inclusive", "tax_exclusive")
        elif rq.basis == "business_day" and target_inv.source.medium != MediumType.CODE:
            updated = updated.replace("自然日", "工作日").replace(",calendar,", ",business_day,").replace("calendar", "business_day")
            if ",天," in updated:
                updated = updated.replace(",天,", ",工作日,")
            elif re.search(r"\d+\s*天", updated) and "工作日" not in updated:
                updated = re.sub(r"(\d+)\s*天", r"\1 个工作日", updated, count=1)
        elif rq.basis == "calendar" and target_inv.source.medium != MediumType.CODE:
            updated = updated.replace("工作日", "自然日").replace(",business_day,", ",calendar,")

    updated = _literal_replacement(updated, tq, rq)
    return updated if updated != original_line else None


def _find_companion_tax_flag_edit(
    lines: list[str],
    desired_basis: str,
    symbol: Optional[str],
) -> Optional[tuple[int, str, str]]:
    """Only change a unique boolean belonging to the same fee as the target."""
    if not symbol:
        return None
    stem = re.sub(r"(?:rate|percent|pct)$", "", symbol.lower().replace("_", ""))
    candidates = []
    for idx, line in enumerate(lines, start=1):
        match = re.search(r"\b(\w+?)_?tax_?inclusive\s*=\s*(true|false)\b", line, re.I)
        if match and match[1].lower().replace("_", "") == stem:
            candidates.append((idx, line, match))
    if len(candidates) != 1:
        return None
    idx, line, match = candidates[0]
    old = match[2]
    value = str(desired_basis == "tax_inclusive")
    if old.lower() == value.lower():
        return None
    if old.islower():
        value = value.lower()
    elif old.isupper():
        value = value.upper()
    return idx, line, line[:match.start(2)] + value + line[match.end(2):]


def _source_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _file_diff(path: str, old: list[str], new: list[str]) -> str:
    """Emit a complete unified diff, including missing-final-newline markers."""
    output = []
    for row in difflib.unified_diff(old, new, fromfile=f"a/{path}", tofile=f"b/{path}"):
        output.append(row)
        if not row.endswith("\n"):
            output.append("\n\\ No newline at end of file\n")
    return "".join(output)


def enrich_findings_with_patches(
    findings: list[ContradictionFinding],
    root_dir: Path,
    invariants: Optional[list[AtomicInvariant]] = None,
    authority=None,
) -> None:
    """Attach concrete single-line rewrites (including same-file corroborating lines & tax flags) and unified diffs."""
    from drift_radar.engine import _authority_sort_key
    from drift_radar.smt_solver import check_conditions_overlap

    file_cache: dict[str, list[str]] = {}
    original_lines: dict[str, list[str]] = {}
    anchor_digests: dict[str, str] = {}

    def _read_lines(rel_path: str) -> Optional[list[str]]:
        if rel_path in file_cache:
            return file_cache[rel_path]
        full = root_dir / rel_path
        if not full.is_file() or full.suffix.lower() in BINARY_EXTS:
            return None
        try:
            text = full.read_bytes().decode("utf-8")
        except (OSError, UnicodeError):
            return None
        original_lines[rel_path] = text.splitlines(keepends=True)
        lines = text.removeprefix("\ufeff").splitlines()
        file_cache[rel_path] = lines
        return lines

    # Resolve true canonical authoritative invariant per (concept_key, scope)
    ranked_by_key: dict[tuple[str, str], list[AtomicInvariant]] = {}
    invs_by_file_concept: dict[tuple[str, str], list[AtomicInvariant]] = defaultdict(list)
    pool: list[AtomicInvariant] = list(invariants or [])
    if not pool:
        for f in findings:
            pool.append(f.left)
            pool.append(f.right)

    grouped: dict[tuple[str, str], list[AtomicInvariant]] = defaultdict(list)
    for inv in pool:
        grouped[(inv.concept_key, inv.scope)].append(inv)
        invs_by_file_concept[(inv.source.path, inv.concept_key)].append(inv)
    for k, grp in grouped.items():
        ranked = sorted(grp, key=lambda x: (x.source.path, x.source.line_start))
        ranked.sort(key=lambda x: _authority_sort_key(x, authority), reverse=True)
        ranked_by_key[k] = ranked

    for f in findings:
        if f.conflict_type == ConflictType.INVARIANT_VIOLATION:
            continue
        candidates = ranked_by_key.get((f.concept_key, f.left.scope), [])
        extra_suggestions: list[PatchSuggestion] = []
        seen_target_lines: set[tuple[str, int]] = set()

        for ps in f.patch_suggestions:
            if ps.target_path == f.right.source.path and ps.line_start == f.right.source.line_start:
                target_inv = f.right
            elif ps.target_path == f.left.source.path and ps.line_start == f.left.source.line_start:
                target_inv = f.left
            else:
                continue

            # Overlap is enough to report a conflict, not to rewrite an entire
            # cohort. Reject narrower rules and equally ranked disagreements.
            overlapping = (
                inv for inv in candidates
                if check_conditions_overlap(inv.conditions, target_inv.conditions).overlaps
            )
            ref_inv = next(overlapping, None)
            if ref_inv is None:
                continue
            if not set(ref_inv.condition_signature()).issubset(target_inv.condition_signature()):
                ps.proposed_action = "基线只覆盖部分适用人群，请先拆分规则再复核。"
                continue
            ref_rank = _authority_sort_key(ref_inv, authority)
            ref_value = ref_inv.quantity.model_dump(exclude={"raw_value"})
            tied = False
            for candidate in overlapping:
                if _authority_sort_key(candidate, authority) != ref_rank:
                    break
                if candidate.quantity.model_dump(exclude={"raw_value"}) != ref_value:
                    tied = True
                    break
            if tied:
                ps.proposed_action = "同级基线有不同口径，请先确认权威来源。"
                continue
            if target_inv.source.location_label == ref_inv.source.location_label:
                continue
            if (
                target_inv.quantity.dimension == "currency"
                and target_inv.quantity.canonical_unit != ref_inv.quantity.canonical_unit
            ):
                ps.proposed_action = "币种不同，请人工确认换算依据。"
                continue

            lines = _read_lines(ps.target_path)
            if not lines or ps.line_start > len(lines):
                continue
            # Do not partially convert a date window if its companion bound has no
            # calendar semantics (e.g. a JSON Schema maximum beside a prompt).
            siblings = [
                inv for inv in invs_by_file_concept[(ps.target_path, f.concept_key)]
                if inv.scope == target_inv.scope and inv.condition_signature() == target_inv.condition_signature()
            ]
            if any(
                inv.source.line_start > len(lines)
                or not _calendar_edit_possible(lines[inv.source.line_start - 1], inv, ref_inv)
                for inv in siblings
            ):
                ps.proposed_action = "请人工确认工作日历和时长单位，不能用近似天数替换。"
                continue
            anchor_path = ref_inv.source.path
            if anchor_path not in anchor_digests:
                try:
                    anchor_digests[anchor_path] = _source_digest(root_dir / anchor_path)
                except OSError:
                    continue
            anchor_digest = anchor_digests[anchor_path]
            orig_line = lines[ps.line_start - 1]
            rewritten = synthesize_line_replacement(orig_line, target_inv, ref_inv, f.conflict_type)
            if rewritten is not None and rewritten != orig_line:
                ps.suggested_value = ref_inv.quantity.display_compact()
                ps.replacement_line = rewritten
                ps.current_excerpt = orig_line
                ps.anchor_path = anchor_path
                ps.anchor_digest = anchor_digest
                ps.auto_applicable = True
                seen_target_lines.add((ps.target_path, ps.line_start))

            elif target_inv.quantity != ref_inv.quantity:
                ps.proposed_action = "无法唯一确定要替换的值或边界，请对照原文复核。"

            # Also synchronize corroborating lines in the same file (Pydantic Field, Zod, guard, Tool Schema)
            for sib in siblings:
                if sib.source.line_start == ps.line_start:
                    continue
                if (ps.target_path, sib.source.line_start) in seen_target_lines:
                    continue
                if sib.source.line_start > len(lines):
                    continue
                sib_orig = lines[sib.source.line_start - 1]
                sib_new = synthesize_line_replacement(sib_orig, sib, ref_inv, f.conflict_type)
                if sib_new is not None and sib_new != sib_orig:
                    seen_target_lines.add((ps.target_path, sib.source.line_start))
                    extra_suggestions.append(
                        PatchSuggestion(
                            target_path=ps.target_path,
                            line_start=sib.source.line_start,
                            medium=sib.source.medium,
                            current_excerpt=sib_orig,
                            anchor_path=anchor_path,
                            anchor_digest=anchor_digest,
                            proposed_action=f"同步更新同文件佐证约束 {ps.target_path}:{sib.source.line_start} 至 {ref_inv.quantity.display_compact()}。",
                            suggested_value=ref_inv.quantity.display_compact(),
                            replacement_line=sib_new,
                            auto_applicable=True,
                        )
                    )

            # Also synchronize companion tax-basis boolean flags (e.g. CANCELLATION_FEE_TAX_INCLUSIVE = False -> True)
            if (
                f.conflict_type == ConflictType.UNIT_BASIS_CONFLICT
                and ref_inv.quantity.basis in {"tax_inclusive", "tax_exclusive"}
            ):
                flag_edit = _find_companion_tax_flag_edit(lines, ref_inv.quantity.basis, target_inv.source.symbol)
                if flag_edit is not None:
                    flno, f_excerpt, f_new = flag_edit
                    if (ps.target_path, flno) not in seen_target_lines:
                        seen_target_lines.add((ps.target_path, flno))
                        extra_suggestions.append(
                            PatchSuggestion(
                                target_path=ps.target_path,
                                line_start=flno,
                                medium=ps.medium,
                                current_excerpt=f_excerpt,
                                anchor_path=anchor_path,
                                anchor_digest=anchor_digest,
                                proposed_action=f"同步切换伴生税基标志 {ps.target_path}:{flno} 为 {ref_inv.quantity.basis}。",
                                suggested_value=ref_inv.quantity.display_compact(),
                                replacement_line=f_new,
                                auto_applicable=True,
                            )
                        )

        if extra_suggestions:
            f.patch_suggestions.extend(extra_suggestions)
    # A table row may hold several concepts. Two distinct one-line rewrites
    # would each revert the other. Neither should appear as an actionable edit.
    alternatives = defaultdict(set)
    for finding in findings:
        for ps in finding.patch_suggestions:
            if ps.auto_applicable:
                alternatives[ps.target_path, ps.line_start].add(ps.replacement_line)
    for finding in findings:
        previews: dict[str, list[str]] = {}
        for ps in finding.patch_suggestions:
            if not ps.auto_applicable or ps.replacement_line is None:
                continue
            if len(alternatives[ps.target_path, ps.line_start]) > 1:
                ps.auto_applicable = False
                ps.replacement_line = ps.unified_diff = None
                ps.proposed_action = "同一行涉及不同改法，请合并复核。"
                continue
            old = original_lines[ps.target_path]
            new = old.copy()
            i = ps.line_start - 1
            new[i] = new[i].replace(ps.current_excerpt, ps.replacement_line, 1)
            ps.unified_diff = _file_diff(ps.target_path, old, new)
            if ps.target_path not in previews:
                previews[ps.target_path] = old.copy()
            previews[ps.target_path][i] = new[i]
        finding.unified_diff = "".join(
            _file_diff(path, original_lines[path], lines) for path, lines in previews.items()
        ) or None


def build_combined_unified_diff(report: ScanReport, root_dir: Optional[Path] = None) -> str:
    """Export exactly the same preflighted changes as a dry-run."""
    return apply_report_patches(report, root_dir=root_dir, dry_run=True).unified_diff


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
    result = PatchApplyResult(dry_run=dry_run)
    # A line may be suggested by several pairs. Only matching rewrites with the
    # same original text are safe. Validate all anchors before the first write.
    edits_by_file: dict[str, dict[int, list[PatchSuggestion]]] = defaultdict(lambda: defaultdict(list))
    anchor_digests: dict[str, Optional[str]] = {}
    for finding in report.findings:
        for ps in finding.patch_suggestions:
            if not ps.auto_applicable or ps.replacement_line is None:
                continue
            edits_by_file[ps.target_path][ps.line_start].append(ps)
            if ps.anchor_path and ps.anchor_path not in anchor_digests:
                anchor = (base_dir / ps.anchor_path).resolve()
                try:
                    anchor_digests[ps.anchor_path] = _source_digest(anchor) if anchor.is_relative_to(base_dir) else None
                except OSError:
                    anchor_digests[ps.anchor_path] = None

    diff_blocks: list[str] = []
    for rel_path, line_edits in sorted(edits_by_file.items()):
        full = (base_dir / rel_path).resolve()
        if not full.is_relative_to(base_dir) or not full.is_file() or full.suffix.lower() in BINARY_EXTS:
            result.edits_skipped += len(line_edits)
            result.skipped_reasons.append(f"{rel_path}: 文件缺失、越界或为二进制介质")
            continue

        try:
            text = full.read_bytes().decode("utf-8")
        except (OSError, UnicodeError):
            result.edits_skipped += len(line_edits)
            result.skipped_reasons.append(f"{rel_path}: 无法读取 UTF-8 原文")
            continue
        old_lines = text.splitlines(keepends=True)
        new_lines = old_lines.copy()
        for lno, suggestions in sorted(line_edits.items()):
            ps = suggestions[0]
            reason = ""
            if not (1 <= lno <= len(old_lines)):
                reason = "行号越界"
            elif any((other.current_excerpt, other.replacement_line) != (ps.current_excerpt, ps.replacement_line)
                     for other in suggestions[1:]):
                reason = "同一行存在不同改法，请人工确认"
            elif any(not item.anchor_path or not item.anchor_digest or
                     anchor_digests[item.anchor_path] != item.anchor_digest for item in suggestions):
                reason = "基线已变动或缺少校验信息，请重新扫描"
            else:
                raw = old_lines[lno - 1]
                line = raw.rstrip("\r\n")
                bom = "\ufeff" if lno == 1 and line.startswith("\ufeff") else ""
                if line != bom + ps.current_excerpt:
                    reason = "源行已变动，请重新扫描"
                elif ps.current_excerpt != ps.replacement_line:
                    new_lines[lno - 1] = bom + ps.replacement_line + raw[len(line):]
                    result.edits_applied += 1
            if reason:
                result.edits_skipped += 1
                result.skipped_reasons.append(f"{rel_path}:{lno}: {reason}")

        if old_lines != new_lines:
            diff_blocks.append(_file_diff(rel_path, old_lines, new_lines))
            result.files_modified.append(rel_path)
            if not dry_run:
                _atomic_write_text(full, "".join(new_lines))

    result.unified_diff = "".join(diff_blocks)
    return result

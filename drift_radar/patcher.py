"""Patcher 2.0: sandboxed, span-aware, syntax-verified, 2PC atomic patch synthesizer & rollback engine (v3.0).

Capabilities:
  - Hard path-traversal containment (`Path.resolve().is_relative_to(root_dir.resolve())`) on read AND write.
  - Span-first reverse-offset replacement (supports same-line multi-concept & multi-line expressions)
    with hardened line-based fallback (protects JSON syntax, unrelated operators, and code identifiers).
  - Mandatory secret redaction on all `current_excerpt` and `unified_diff` outputs (`.env` zero-context diff).
  - Gate A Verify-Before-Commit in-memory syntax validation (Python `ast.parse`, JSON, YAML, TOML, SQL `sqlglot`).
  - Cross-file Two-Phase Commit (2PC) atomic write with `.driftradar/tx/<tx_id>/` snapshots,
    automatic byte-for-byte rollback on mid-flight failure, `select_ids` filtering, and `rollback_transaction()`.
"""

from __future__ import annotations

import ast
import difflib
import hashlib
import json
import os
import re
import shutil
import tempfile
try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:
    try:
        import tomli as tomllib  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any, Optional

import yaml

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
from drift_radar.redaction import redact_diff, redact_secrets, redact_structure

BINARY_EXTS = {".pdf", ".docx", ".xlsx", ".xlsm"}
_ENV_SAFE_NAMES = {".env.example", ".env.sample", ".env.template"}


@dataclass
class PatchApplyResult:
    """Structured result of applying or dry-running unified patches."""

    dry_run: bool
    files_modified: list[str] = field(default_factory=list)
    edits_applied: int = 0
    edits_skipped: int = 0
    skipped_reasons: list[str] = field(default_factory=list)
    unified_diff: str = ""
    tx_id: Optional[str] = None
    rolled_back: bool = False
    errors: list[str] = field(default_factory=list)
    verification_errors: list[str] = field(default_factory=list)


def _safe_resolve_under(base_dir: Path, rel_path: str) -> Optional[Path]:
    """Resolve `rel_path` strictly inside `base_dir`; return None on any path traversal attempt."""
    if not rel_path:
        return None
    root = base_dir.resolve()
    try:
        full = (root / rel_path).resolve()
    except OSError:
        return None
    if not full.is_relative_to(root):
        return None
    return full


def _is_env_secret_file(rel_path: str) -> bool:
    name = Path(rel_path).name.lower()
    if name in _ENV_SAFE_NAMES:
        return False
    return name == ".env" or name.startswith(".env.")


def _validate_file_syntax(path: Path, content: str) -> tuple[bool, str]:
    """Gate A: In-memory syntax validation before any patch is accepted or committed to disk."""
    suffix = path.suffix.lower()
    clean = content.removeprefix("\ufeff")
    try:
        if suffix == ".py":
            ast.parse(clean, filename=path.name)
            return True, "ast.parse ok"
        if suffix == ".json":
            json.loads(clean)
            return True, "json.loads ok"
        if suffix in {".yaml", ".yml"}:
            yaml.safe_load(clean)
            return True, "yaml.safe_load ok"
        if suffix == ".toml":
            if tomllib is None:
                return True, "tomllib unavailable (skipped)"
            tomllib.loads(clean)
            return True, "tomllib.loads ok"
        if suffix == ".sql":
            try:
                import sqlglot  # type: ignore[import-not-found]
            except ImportError:
                return True, "sqlglot unavailable (skipped)"
            parsed = sqlglot.parse(clean)
            if any(stmt is None for stmt in parsed):
                return False, "sqlglot parsed empty/invalid statement"
            return True, "sqlglot.parse ok"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    return True, "ok"


def _resolve_span_chars(text: str, raw_bytes: bytes, span: tuple[int, int]) -> Optional[tuple[int, int, str]]:
    """Map an extractor's universal-newline `(start, end)` char span onto raw `text` preserving CRLF/BOM."""
    s, e = span
    if s < 0 or e <= s:
        return None
    has_bom = text.startswith("\ufeff")
    has_crlf = "\r\n" in text
    if not has_bom and not has_crlf:
        if e <= len(text):
            return s, e, text[s:e]
        if e <= len(raw_bytes):
            try:
                prefix = raw_bytes[:s].decode("utf-8")
                mid = raw_bytes[s:e].decode("utf-8")
                c_start = len(prefix)
                return c_start, c_start + len(mid), mid
            except UnicodeDecodeError:
                return None
        return None

    # Build exact universal-newline char index -> raw char index table (handles leading BOM and \r\n -> \n)
    norm_to_raw: list[int] = []
    i = 1 if has_bom else 0
    n = len(text)
    while i < n:
        norm_to_raw.append(i)
        if text[i] == "\r" and i + 1 < n and text[i + 1] == "\n":
            i += 2
        else:
            i += 1
    norm_to_raw.append(n)
    if e < len(norm_to_raw):
        rs, re_ = norm_to_raw[s], norm_to_raw[e]
        return rs, re_, text[rs:re_]
    return None


def _lines_fingerprint(raw_lines: list[str], line_start: int, line_end: int) -> str:
    """Exact SHA-256 prefix over the target source line range (detects any trailing-comment or whitespace edit)."""
    lo = max(0, line_start - 1)
    hi = min(len(raw_lines), max(line_start, line_end))
    segment = "".join(raw_lines[lo:hi])
    return hashlib.sha256(segment.encode("utf-8")).hexdigest()[:16]


def _extract_line_fp(detail: Optional[str]) -> Optional[str]:
    if not detail:
        return None
    m = re.search(r"line_sha256=([0-9a-f]{16})", detail)
    return m.group(1) if m else None


_BASIS_COMMENT_MARKERS = (
    "不含税",
    "含税",
    "tax_exclusive",
    "tax_inclusive",
    "工作日",
    "自然日",
    "提前",
    "延后",
    "before",
    "after",
)


def _literal_replacement(
    line: str,
    old: NormalizedQuantity,
    new: NormalizedQuantity,
    *,
    medium: Optional[MediumType] = None,
) -> Optional[str]:
    """Convert using the scale of the extracted literal, supporting underscore literals and safe 0-scaling."""
    if old.value is None or new.value is None:
        return None

    # Allow both comma-grouped (`5,000`) and Python/TS underscore-grouped (`5_000`) numeric literals
    token = re.match(r"\s*(-?\d+(?:[,_]\d{3})*(?:\.\d+)?|-?\d+(?:_\d+)*(?:\.\d+)?)", old.raw_value)
    if token is None:
        return None
    source = token[1]
    clean_source = source.replace(",", "").replace("_", "")
    try:
        literal = Decimal(clean_source)
    except Exception:
        return None

    # Build a regex that matches both plain (`5000`) and underscore-separated (`5_000`) forms
    if source.endswith(".0"):
        digits_core = clean_source[:-2]
        if digits_core.lstrip("-").isdigit() and len(digits_core.lstrip("-")) >= 4:
            sign = "-" if digits_core.startswith("-") else ""
            d = digits_core.lstrip("-")
            u_pat = sign + r"_?".join(list(d))
            pattern = f"(?:{re.escape(source[:-2])}|{u_pat})" + r"(?:\.0)?"
        else:
            pattern = re.escape(source[:-2]) + r"(?:\.0)?"
    else:
        if clean_source.lstrip("-").isdigit() and len(clean_source.lstrip("-")) >= 4:
            sign = "-" if clean_source.startswith("-") else ""
            d = clean_source.lstrip("-")
            u_pat = sign + r"_?".join(list(d))
            pattern = f"(?:{re.escape(source)}|{u_pat})"
        else:
            pattern = re.escape(source)

    matches = list(re.finditer(rf"(?<![0-9A-Za-z_.+-]){pattern}(?![0-9A-Za-z_]|\.\d)", line))
    if len(matches) != 1:
        return None
    match = matches[0]
    if old.value == new.value:
        return line

    if old.value == 0:
        # Safe zero-to-nonzero scaling only when scale is unambiguous
        if new.dimension == "rate":
            if "%" in old.raw_value or medium != MediumType.CODE:
                number = Decimal(str(new.value))
            else:
                number = Decimal(str(new.value)) / Decimal("100")
        elif old.canonical_unit == new.canonical_unit:
            number = Decimal(str(new.value))
        else:
            return None
    else:
        # E.g. 500000 分 was normalized to 5000 元. 2000 元 must be written as 200000 分.
        number = Decimal(str(new.value)) * literal / Decimal(str(old.value))

    if not number.is_finite() or number.normalize().as_tuple().exponent < -12:
        return None
    replacement = format(number.normalize(), "f")
    return line[: match.start()] + replacement + line[match.end() :]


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


def _replace_targeted_code_operator(
    line: str,
    old_op: str,
    new_op: str,
    target_inv: AtomicInvariant,
) -> Optional[str]:
    """Replace ONLY the comparison operator bound to target_inv's symbol or literal (never unrelated `a <= b`)."""
    old_esc = re.escape(old_op)
    occurrences = list(re.finditer(old_esc, line))
    if not occurrences:
        return None

    # Extract numeric token from raw_value to anchor the operator
    num_m = re.match(r"\s*(-?\d+(?:[,_]\d+)*(?:\.\d+)?)", target_inv.quantity.raw_value)
    num_pat = re.escape(num_m.group(1)) if num_m else r"-?\d+(?:[,_]\d+)*(?:\.\d+)?"

    sym = (target_inv.source.symbol or "").strip()
    sym_leaf = sym.split(".")[-1].split()[0] if sym else ""

    # Strategy 1: symbol <op> number
    if sym_leaf and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", sym_leaf):
        m = list(re.finditer(rf"(\b{re.escape(sym_leaf)}\s*){old_esc}(\s*{num_pat}\b)", line))
        if len(m) == 1:
            return line[: m[0].start()] + m[0].group(1) + new_op + m[0].group(2) + line[m[0].end() :]

    # Strategy 2: <op> number (uniquely adjacent to the target number)
    m2 = list(re.finditer(rf"{old_esc}(\s*{num_pat}(?![0-9A-Za-z_]))", line))
    if len(m2) == 1:
        return line[: m2[0].start()] + new_op + m2[0].group(1) + line[m2[0].end() :]

    # Strategy 3: single operator on the entire line
    if len(occurrences) == 1:
        occ = occurrences[0]
        return line[: occ.start()] + new_op + line[occ.end() :]

    return None


def _replace_tax_basis_safely(line: str, old_word: str, new_word: str, medium: MediumType) -> str:
    """In code files, only rewrite tax basis markers inside comments or string literals, never variable identifiers."""
    if medium != MediumType.CODE:
        return line.replace(old_word, new_word)

    # Replace only inside inline comments (# ... / // ...) or standalone quoted strings ("tax_exclusive")
    out = re.sub(
        rf"(['\"]){re.escape(old_word)}\1",
        rf"\g<1>{new_word}\g<1>",
        line,
    )
    comment_match = re.search(r"(#|//)", out)
    if comment_match:
        cpos = comment_match.start()
        out = out[:cpos] + out[cpos:].replace(old_word, new_word)
    return out


def synthesize_line_replacement(
    original_line: str,
    target_inv: AtomicInvariant,
    ref_inv: AtomicInvariant,
    conflict_type: ConflictType,
) -> Optional[str]:
    """Deterministically rewrite a single source line or span to align with the authoritative invariant."""
    rq = ref_inv.quantity
    tq = target_inv.quantity

    # Never auto-rewrite lines containing live credentials (avoid writing [REDACTED] to disk)
    if redact_secrets(original_line) != original_line:
        return None

    # Do not blindly rewrite closed interval ranges (`between`) with a single scalar
    if rq.dimension != tq.dimension or not _calendar_edit_possible(original_line, target_inv, ref_inv):
        return None
    if rq.dimension == "currency" and rq.canonical_unit != tq.canonical_unit:
        return None
    if rq.operator == Operator.BETWEEN or tq.operator == Operator.BETWEEN:
        return None

    # 1. Version drift: replace exact old version token with authoritative version (preserving JSON validity!)
    if conflict_type == ConflictType.VERSION_DRIFT and rq.version_tuple and tq.version_tuple:
        old_ver_digits = r"\.".join(str(p) for p in tq.version_tuple)
        new_ver_digits = ".".join(str(p) for p in rq.version_tuple)
        pattern = re.compile(rf"(?<![\w.])(v?){old_ver_digits}(?![\w.])", re.IGNORECASE)
        matches = list(pattern.finditer(original_line))
        if len(matches) != 1:
            return None
        m = matches[0]
        is_json = target_inv.source.path.lower().endswith(".json")
        # Guard P02a: in JSON, an unquoted float like `2.1` CANNOT become unquoted multi-dot `2.4.1`!
        before = original_line[: m.start()]
        after = original_line[m.end() :]
        inside_quotes = (before.rstrip().endswith('"') and after.lstrip().startswith('"')) or (
            before.rstrip().endswith("'") and after.lstrip().startswith("'")
        )
        if is_json and not inside_quotes and new_ver_digits.count(".") > 1:
            # Safely quote as a valid JSON string literal (`"policy_version": "2.4.1"`)
            return before + f'"{m.group(1)}{new_ver_digits}"' + after
        return before + f"{m.group(1)}{new_ver_digits}" + after

    # 2. Boolean polarity flip
    if rq.dimension == "boolean":
        want_true = rq.operator == Operator.ALLOW
        if len(re.findall(r"\b(?:true|false)\b", original_line, re.I)) > 1:
            return None
        if re.search(r"\b(True|False)\b", original_line):
            return re.sub(r"\b(True|False)\b", "True" if want_true else "False", original_line, count=1)
        if re.search(r"\b(TRUE|FALSE)\b", original_line):
            return re.sub(r"\b(TRUE|FALSE)\b", "TRUE" if want_true else "FALSE", original_line, count=1)
        if re.search(r"\b(true|false)\b", original_line):
            return re.sub(r"\b(true|false)\b", "true" if want_true else "false", original_line, count=1)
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

    # Align temporal polarity keywords completely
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

    # Align operator safely (NEVER blindly mutate unrelated `a <= b` on the same code line!)
    if rq.operator != tq.operator:
        before_operator_edit = updated
        if rq.operator == Operator.GTE and tq.operator == Operator.LTE:
            if target_inv.source.medium != MediumType.CODE:
                updated = re.sub(r"(\d+(?:\.\d+)?\s*(?:个?工作日|自然日|天))内", r"至少 \1", updated)
                if "可在到期前提前 至少" in updated:
                    updated = updated.replace("可在到期前提前 至少", "须在到期前至少").replace("随时申请", "申请")
            if "<=" in updated:
                targeted = _replace_targeted_code_operator(updated, "<=", ">=", target_inv)
                if targeted is not None:
                    updated = targeted
                elif target_inv.source.medium == MediumType.CODE:
                    return None
        elif rq.operator == Operator.LTE and tq.operator == Operator.GTE:
            if ">=" in updated:
                targeted = _replace_targeted_code_operator(updated, ">=", "<=", target_inv)
                if targeted is not None:
                    updated = targeted
                elif target_inv.source.medium == MediumType.CODE:
                    return None
        elif rq.operator in {Operator.LT, Operator.LTE, Operator.GT, Operator.GTE, Operator.EQ, Operator.NEQ} and tq.operator in {
            Operator.LT,
            Operator.LTE,
            Operator.GT,
            Operator.GTE,
            Operator.EQ,
            Operator.NEQ,
        }:
            targeted = _replace_targeted_code_operator(updated, tq.operator.value, rq.operator.value, target_inv)
            if targeted is not None:
                updated = targeted
        if updated == before_operator_edit:
            return None

    # Align tax / calendar basis markers safely (NEVER rename Python/TS variable identifiers!)
    if rq.basis and tq.basis and rq.basis != tq.basis:
        if rq.basis == "tax_inclusive":
            updated = updated.replace("不含税", "含税")
            updated = _replace_tax_basis_safely(updated, "tax_exclusive", "tax_inclusive", target_inv.source.medium)
        elif rq.basis == "tax_exclusive":
            updated = updated.replace("含税", "不含税")
            updated = _replace_tax_basis_safely(updated, "tax_inclusive", "tax_exclusive", target_inv.source.medium)
        elif rq.basis == "business_day" and target_inv.source.medium != MediumType.CODE:
            updated = updated.replace("自然日", "工作日").replace(",calendar,", ",business_day,").replace("calendar", "business_day")
            if ",天," in updated:
                updated = updated.replace(",天,", ",工作日,")
            elif re.search(r"\d+\s*天", updated) and "工作日" not in updated:
                updated = re.sub(r"(\d+)\s*天", r"\1 个工作日", updated, count=1)
        elif rq.basis == "calendar" and target_inv.source.medium != MediumType.CODE:
            updated = updated.replace("工作日", "自然日").replace(",business_day,", ",calendar,")

    updated = _literal_replacement(updated, tq, rq, medium=target_inv.source.medium)
    return updated if updated is not None and updated != original_line else None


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
    return idx, line, line[: match.start(2)] + value + line[match.end(2) :]


def _source_digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _file_diff(path: str, old: list[str], new: list[str]) -> str:
    """Emit a redacted, git-apply-compatible unified diff (zero context lines for .env secret files)."""
    context_lines = 0 if _is_env_secret_file(path) else 3
    output = []
    for row in difflib.unified_diff(old, new, fromfile=f"a/{path}", tofile=f"b/{path}", n=context_lines):
        output.append(row)
        if not row.endswith("\n"):
            output.append("\n\\ No newline at end of file\n")
    return redact_diff("".join(output))


def _apply_span_edits_to_text(text: str, edits: list[tuple[tuple[int, int], str, str]]) -> Optional[str]:
    """Apply non-overlapping `(span, expected_snippet, replacement)` edits in reverse offset order."""
    ordered = sorted(edits, key=lambda item: (item[0][0], item[0][1]), reverse=True)
    # Check non-overlap (in reverse order, prev.start must be >= next.end)
    for idx in range(len(ordered) - 1):
        cur_span = ordered[idx][0]
        next_span = ordered[idx + 1][0]
        if next_span[1] > cur_span[0]:
            return None
    buf = text
    for (s, e), expected, replacement in ordered:
        if s < 0 or e > len(buf) or buf[s:e] != expected:
            return None
        buf = buf[:s] + replacement + buf[e:]
    return buf


def enrich_findings_with_patches(
    findings: list[ContradictionFinding],
    root_dir: Path,
    invariants: Optional[list[AtomicInvariant]] = None,
    authority: Any = None,
) -> None:
    """Attach sandboxed, syntax-validated, redacted rewrites (span-first + line fallback) and unified diffs."""
    from drift_radar.engine import _authority_sort_key
    from drift_radar.smt_solver import check_invariants_overlap

    base_root = Path(root_dir).resolve()
    file_cache: dict[str, list[str]] = {}
    original_lines: dict[str, list[str]] = {}
    original_texts: dict[str, str] = {}
    original_bytes_map: dict[str, bytes] = {}
    anchor_digests: dict[str, str] = {}

    def _read_file(rel_path: str) -> Optional[list[str]]:
        if rel_path in file_cache:
            return file_cache[rel_path]
        full = _safe_resolve_under(base_root, rel_path)
        if full is None or not full.is_file() or full.suffix.lower() in BINARY_EXTS:
            return None
        try:
            raw_b = full.read_bytes()
            text = raw_b.decode("utf-8")
        except (OSError, UnicodeError):
            return None
        original_bytes_map[rel_path] = raw_b
        original_texts[rel_path] = text
        original_lines[rel_path] = text.splitlines(keepends=True)
        lines = text.removeprefix("\ufeff").splitlines()
        file_cache[rel_path] = lines
        return lines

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
        for ps in f.patch_suggestions:
            ps.current_excerpt = redact_secrets(ps.current_excerpt)
        if f.conflict_type == ConflictType.INVARIANT_VIOLATION:
            continue
        candidates = ranked_by_key.get((f.concept_key, f.left.scope), [])
        extra_suggestions: list[PatchSuggestion] = []
        seen_target_lines: set[tuple[str, int, Optional[tuple[int, int]]]] = set()

        for ps in f.patch_suggestions:
            # Path traversal hard gate on read side (P0-4 / P05)
            target_full = _safe_resolve_under(base_root, ps.target_path)
            if target_full is None:
                ps.auto_applicable = False
                ps.replacement_line = None
                ps.unified_diff = None
                ps.verification_status = "rejected_path_escape"
                ps.verification_detail = f"目标路径越出仓库根目录: {ps.target_path}"
                ps.proposed_action = "目标路径越出仓库根目录，已拦截读取与自动补丁。"
                continue

            if ps.target_path == f.right.source.path and ps.line_start == f.right.source.line_start:
                target_inv = f.right
            elif ps.target_path == f.left.source.path and ps.line_start == f.left.source.line_start:
                target_inv = f.left
            else:
                continue

            overlapping = (
                inv for inv in candidates
                if check_invariants_overlap(inv, target_inv).overlaps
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

            lines = _read_file(ps.target_path)
            if not lines or ps.line_start > len(lines):
                continue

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
            anchor_full = _safe_resolve_under(base_root, anchor_path)
            if anchor_full is None:
                continue
            if anchor_path not in anchor_digests:
                try:
                    anchor_digests[anchor_path] = _source_digest(anchor_full)
                except OSError:
                    continue
            anchor_digest = anchor_digests[anchor_path]

            # Priority 1: Span-based rewrite (supports same-line multi-concept & multi-line blocks!)
            resolved_span = None
            if target_inv.source.span is not None:
                resolved_span = _resolve_span_chars(
                    original_texts[ps.target_path],
                    original_bytes_map[ps.target_path],
                    target_inv.source.span,
                )

            if resolved_span is not None:
                c_start, c_end, span_text = resolved_span
                # When aligning tax/calendar basis or temporal polarity on a single line, include any inline
                # basis/polarity comment (e.g. `# 不含税`) extending to the end of the line so the comment aligns too.
                if (
                    target_inv.source.line_start == target_inv.source.line_end
                    and (
                        f.conflict_type == ConflictType.UNIT_BASIS_CONFLICT
                        or (ref_inv.quantity.basis != target_inv.quantity.basis)
                        or (ref_inv.quantity.polarity != target_inv.quantity.polarity)
                    )
                ):
                    raw_t = original_texts[ps.target_path]
                    nl_pos = raw_t.find("\n", c_end)
                    line_end_pos = len(raw_t) if nl_pos == -1 else nl_pos
                    if line_end_pos > 0 and raw_t[line_end_pos - 1] == "\r":
                        line_end_pos -= 1
                    trailing = raw_t[c_end:line_end_pos]
                    if trailing and any(mk in trailing.lower() for mk in _BASIS_COMMENT_MARKERS):
                        c_end = line_end_pos
                        span_text = raw_t[c_start:c_end]

                if redact_secrets(span_text) != span_text:
                    ps.current_excerpt = redact_secrets(span_text)
                    ps.auto_applicable = False
                    ps.proposed_action = "该片段包含敏感凭据，已脱敏保护，请人工修改。"
                    ps.verification_status = "redacted_manual"
                    continue
                rewritten_span = synthesize_line_replacement(span_text, target_inv, ref_inv, f.conflict_type)
                if rewritten_span is not None and rewritten_span != span_text:
                    ps.suggested_value = ref_inv.quantity.display_compact()
                    ps.replacement_line = rewritten_span
                    ps.current_excerpt = span_text
                    ps.span = (c_start, c_end)
                    ps.anchor_path = anchor_path
                    ps.anchor_digest = anchor_digest
                    ps.auto_applicable = True
                    seen_target_lines.add((ps.target_path, ps.line_start, (c_start, c_end)))
                elif target_inv.quantity != ref_inv.quantity:
                    ps.proposed_action = "无法唯一确定要替换的值或边界，请对照原文复核。"
            else:
                orig_line = lines[ps.line_start - 1]
                if redact_secrets(orig_line) != orig_line:
                    ps.current_excerpt = redact_secrets(orig_line)
                    ps.auto_applicable = False
                    ps.proposed_action = "该行包含敏感凭据，已脱敏保护，请人工修改。"
                    ps.verification_status = "redacted_manual"
                    continue
                rewritten = synthesize_line_replacement(orig_line, target_inv, ref_inv, f.conflict_type)
                if rewritten is not None and rewritten != orig_line:
                    ps.suggested_value = ref_inv.quantity.display_compact()
                    ps.replacement_line = rewritten
                    ps.current_excerpt = orig_line
                    ps.anchor_path = anchor_path
                    ps.anchor_digest = anchor_digest
                    ps.auto_applicable = True
                    seen_target_lines.add((ps.target_path, ps.line_start, None))
                elif target_inv.quantity != ref_inv.quantity:
                    ps.proposed_action = "无法唯一确定要替换的值或边界，请对照原文复核。"

            # Synchronize corroborating lines in the same file
            for sib in siblings:
                if sib is target_inv:
                    continue
                if sib.source.line_start == ps.line_start and (
                    sib.source.span == target_inv.source.span
                    or sib.source.span == ps.span
                    or sib.source.span is None
                ):
                    continue
                if (ps.target_path, sib.source.line_start, sib.source.span) in seen_target_lines:
                    continue
                if (ps.target_path, sib.source.line_start, None) in seen_target_lines:
                    continue
                if sib.source.line_start > len(lines):
                    continue
                sib_orig = lines[sib.source.line_start - 1]
                if redact_secrets(sib_orig) != sib_orig:
                    continue
                sib_new = synthesize_line_replacement(sib_orig, sib, ref_inv, f.conflict_type)
                if sib_new is not None and sib_new != sib_orig:
                    seen_target_lines.add((ps.target_path, sib.source.line_start, None))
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

            # Synchronize companion tax-basis boolean flags
            if (
                f.conflict_type == ConflictType.UNIT_BASIS_CONFLICT
                and ref_inv.quantity.basis in {"tax_inclusive", "tax_exclusive"}
            ):
                flag_edit = _find_companion_tax_flag_edit(lines, ref_inv.quantity.basis, target_inv.source.symbol)
                if flag_edit is not None:
                    flno, f_excerpt, f_new = flag_edit
                    if (ps.target_path, flno, None) not in seen_target_lines and redact_secrets(f_excerpt) == f_excerpt:
                        seen_target_lines.add((ps.target_path, flno, None))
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

    # Conflict check across suggestions:
    # - Line-only edits (span is None) on the same (path, line_start) with different replacements -> manual
    # - Span edits on the same path: only OVERLAPPING spans with different replacements -> manual!
    line_alternatives: dict[tuple[str, int], set[str]] = defaultdict(set)
    spans_by_file: dict[str, list[PatchSuggestion]] = defaultdict(list)
    for finding in findings:
        for ps in finding.patch_suggestions:
            if not ps.auto_applicable or ps.replacement_line is None:
                continue
            if ps.span is not None:
                spans_by_file[ps.target_path].append(ps)
            else:
                line_alternatives[(ps.target_path, ps.line_start)].add(ps.replacement_line)

    conflicting_spans: set[tuple[str, tuple[int, int]]] = set()
    for path_key, s_list in spans_by_file.items():
        for i in range(len(s_list)):
            for j in range(i + 1, len(s_list)):
                a, b = s_list[i], s_list[j]
                assert a.span is not None and b.span is not None
                overlaps = not (a.span[1] <= b.span[0] or b.span[1] <= a.span[0])
                if overlaps and (a.span != b.span or a.replacement_line != b.replacement_line):
                    conflicting_spans.add((path_key, a.span))
                    conflicting_spans.add((path_key, b.span))

    # Build per-suggestion and per-finding diffs AND run Gate A syntax validation!
    for finding in findings:
        previews_lines: dict[str, list[str]] = {}
        previews_spans: dict[str, list[tuple[tuple[int, int], str, str]]] = defaultdict(list)

        for ps in finding.patch_suggestions:
            if not ps.auto_applicable or ps.replacement_line is None:
                continue
            if ps.span is None and len(line_alternatives[(ps.target_path, ps.line_start)]) > 1:
                ps.auto_applicable = False
                ps.replacement_line = ps.unified_diff = None
                ps.proposed_action = "同一行涉及不同改法，请合并复核。"
                ps.verification_status = "rejected_conflict"
                continue
            if ps.span is not None and (ps.target_path, ps.span) in conflicting_spans:
                ps.auto_applicable = False
                ps.replacement_line = ps.unified_diff = None
                ps.proposed_action = "重叠 Span 涉及不同改法，请合并复核。"
                ps.verification_status = "rejected_conflict"
                continue

            old_lines = original_lines[ps.target_path]
            target_full = _safe_resolve_under(base_root, ps.target_path)
            assert target_full is not None

            if ps.span is not None:
                cand_text = _apply_span_edits_to_text(
                    original_texts[ps.target_path],
                    [(ps.span, ps.current_excerpt, ps.replacement_line)],
                )
                if cand_text is None:
                    ps.auto_applicable = False
                    ps.replacement_line = ps.unified_diff = None
                    ps.verification_status = "rejected_span_mismatch"
                    continue
                ok_syn, syn_detail = _validate_file_syntax(target_full, cand_text)
                if not ok_syn:
                    ps.auto_applicable = False
                    ps.replacement_line = ps.unified_diff = None
                    ps.verification_status = "syntax_error"
                    ps.verification_detail = syn_detail
                    ps.proposed_action = f"自动补丁未通过语法门禁 ({syn_detail})，已拒绝。"
                    continue
                ps.verification_status = "syntax_ok"
                line_end_span = ps.line_start + ps.current_excerpt.count("\n")
                lfp = _lines_fingerprint(old_lines, ps.line_start, line_end_span)
                ps.verification_detail = f"{syn_detail} | line_sha256={lfp}"
                ps.unified_diff = _file_diff(ps.target_path, old_lines, cand_text.splitlines(keepends=True))
                previews_spans[ps.target_path].append((ps.span, ps.current_excerpt, ps.replacement_line))
            else:
                new_lines = old_lines.copy()
                i = ps.line_start - 1
                new_lines[i] = new_lines[i].replace(ps.current_excerpt, ps.replacement_line, 1)
                cand_text = "".join(new_lines)
                ok_syn, syn_detail = _validate_file_syntax(target_full, cand_text)
                if not ok_syn:
                    ps.auto_applicable = False
                    ps.replacement_line = ps.unified_diff = None
                    ps.verification_status = "syntax_error"
                    ps.verification_detail = syn_detail
                    ps.proposed_action = f"自动补丁未通过语法门禁 ({syn_detail})，已拒绝。"
                    continue
                ps.verification_status = "syntax_ok"
                ps.verification_detail = syn_detail
                ps.unified_diff = _file_diff(ps.target_path, old_lines, new_lines)
                if ps.target_path not in previews_lines:
                    previews_lines[ps.target_path] = old_lines.copy()
                previews_lines[ps.target_path][i] = new_lines[i]

        diff_parts: list[str] = []
        for path_k, sp_edits in previews_spans.items():
            # Deduplicate identical span edits
            uniq_edits = list({(sp, exp, rep) for sp, exp, rep in sp_edits})
            merged_txt = _apply_span_edits_to_text(original_texts[path_k], uniq_edits)
            if merged_txt is not None:
                diff_parts.append(_file_diff(path_k, original_lines[path_k], merged_txt.splitlines(keepends=True)))
        for path_k, lines_v in previews_lines.items():
            if path_k not in previews_spans:
                diff_parts.append(_file_diff(path_k, original_lines[path_k], lines_v))
        finding.unified_diff = "".join(diff_parts) or None


def build_combined_unified_diff(
    report: ScanReport,
    root_dir: Optional[Path] = None,
    *,
    select_ids: Optional[list[str] | set[str]] = None,
) -> str:
    """Export exactly the same preflighted changes as a dry-run (redacted)."""
    return apply_report_patches(report, root_dir=root_dir, dry_run=True, select_ids=select_ids).unified_diff


def write_patch_file(
    report: ScanReport,
    out_path: Path,
    root_dir: Optional[Path] = None,
    *,
    select_ids: Optional[list[str] | set[str]] = None,
) -> tuple[Path, str]:
    diff_text = build_combined_unified_diff(report, root_dir=root_dir, select_ids=select_ids)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(diff_text, encoding="utf-8", newline="\n")
    return out_path, diff_text


def _stage_atomic_tmp(target_path: Path, content_bytes: bytes) -> Path:
    """Stage exact bytes into a same-directory `.tmp` file with flush + fsync."""
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target_path.name}.",
        suffix=".tmp",
        dir=str(target_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(content_bytes)
            handle.flush()
            os.fsync(handle.fileno())
        return tmp_path
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _atomic_write_bytes(target_path: Path, content_bytes: bytes) -> None:
    tmp_path = _stage_atomic_tmp(target_path, content_bytes)
    try:
        os.replace(tmp_path, target_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _tx_root(base_dir: Path) -> Path:
    return base_dir / ".driftradar" / "tx"


def list_transactions(root_dir: Path) -> list[dict[str, Any]]:
    """List recorded 2PC patch transactions in `<root_dir>/.driftradar/tx/` newest-first."""
    base_dir = Path(root_dir).resolve()
    tx_base = _tx_root(base_dir)
    if not tx_base.is_dir():
        return []
    entries: list[dict[str, Any]] = []
    for d in sorted(tx_base.iterdir(), reverse=True):
        mf = d / "manifest.json"
        if d.is_dir() and mf.is_file():
            try:
                entries.append(json.loads(mf.read_text(encoding="utf-8")))
            except Exception:
                continue
    return entries


def rollback_transaction(root_dir: Path, tx_id: Optional[str] = None) -> dict[str, Any]:
    """Atomically restore original file bytes from a committed 2PC transaction snapshot."""
    base_dir = Path(root_dir).resolve()
    tx_base = _tx_root(base_dir)
    if not tx_base.is_dir():
        raise FileNotFoundError(f"未找到任何补丁事务记录: {tx_base}")

    chosen_dir: Optional[Path] = None
    manifest: Optional[dict[str, Any]] = None
    if tx_id:
        cand = _safe_resolve_under(tx_base, tx_id)
        if cand is None or not (cand / "manifest.json").is_file():
            raise FileNotFoundError(f"未找到指定事务编号: {tx_id}")
        chosen_dir = cand
        manifest = json.loads((cand / "manifest.json").read_text(encoding="utf-8"))
    else:
        for d in sorted(tx_base.iterdir(), reverse=True):
            mf = d / "manifest.json"
            if d.is_dir() and mf.is_file():
                try:
                    data = json.loads(mf.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if data.get("status") == "committed":
                    chosen_dir = d
                    manifest = data
                    break
        if chosen_dir is None or manifest is None:
            raise FileNotFoundError("未找到可回滚的已提交补丁事务。")

    restored: list[str] = []
    for entry in reversed(manifest.get("files") or []):
        rel_path = str(entry["rel_path"])
        backup_rel = str(entry["backup_rel"])
        target_full = _safe_resolve_under(base_dir, rel_path)
        backup_full = _safe_resolve_under(chosen_dir, backup_rel)
        if target_full is None or backup_full is None or not backup_full.is_file():
            raise RuntimeError(f"回滚快照缺失或路径越界: {rel_path}")
        orig_bytes = backup_full.read_bytes()
        _atomic_write_bytes(target_full, orig_bytes)
        restored.append(rel_path)

    manifest["status"] = "rolled_back"
    manifest["rolled_back_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    _atomic_write_bytes(
        chosen_dir / "manifest.json",
        (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
    )
    return {
        "tx_id": manifest.get("tx_id"),
        "restored_files": list(reversed(restored)),
        "status": "rolled_back",
    }


def apply_report_patches(
    report: ScanReport,
    root_dir: Optional[Path] = None,
    *,
    dry_run: bool = True,
    select_ids: Optional[list[str] | set[str]] = None,
) -> PatchApplyResult:
    """Safely apply alignment edits with Gate A syntax verification & cross-file 2PC atomic rollback."""
    base_dir = Path(root_dir or report.project_root).resolve()
    result = PatchApplyResult(dry_run=dry_run)
    selected_set = {str(s).strip() for s in select_ids if str(s).strip()} if select_ids is not None else None

    line_edits_by_file: dict[str, dict[int, list[PatchSuggestion]]] = defaultdict(lambda: defaultdict(list))
    span_edits_by_file: dict[str, list[PatchSuggestion]] = defaultdict(list)
    anchor_digests: dict[str, Optional[str]] = {}

    for finding in report.findings:
        if selected_set is not None:
            if finding.id not in selected_set and (finding.fingerprint or "") not in selected_set:
                continue
        for ps in finding.patch_suggestions:
            if not ps.auto_applicable or ps.replacement_line is None:
                continue
            if ps.span is not None:
                span_edits_by_file[ps.target_path].append(ps)
            else:
                line_edits_by_file[ps.target_path][ps.line_start].append(ps)
            if ps.anchor_path and ps.anchor_path not in anchor_digests:
                anchor = _safe_resolve_under(base_dir, ps.anchor_path)
                try:
                    anchor_digests[ps.anchor_path] = _source_digest(anchor) if (anchor and anchor.is_file()) else None
                except OSError:
                    anchor_digests[ps.anchor_path] = None

    all_target_files = sorted(set(line_edits_by_file.keys()) | set(span_edits_by_file.keys()))
    diff_blocks: list[str] = []
    # Phase 1 prepared plans: (rel_path, full_path, orig_bytes, new_bytes, edits_count)
    prepared: list[tuple[str, Path, bytes, bytes, int]] = []

    for rel_path in all_target_files:
        full = _safe_resolve_under(base_dir, rel_path)
        n_pending = len(line_edits_by_file.get(rel_path, {})) + len(span_edits_by_file.get(rel_path, []))
        if full is None or not full.is_file() or full.suffix.lower() in BINARY_EXTS:
            result.edits_skipped += n_pending
            result.skipped_reasons.append(f"{rel_path}: 文件缺失、越界或为二进制介质")
            continue

        try:
            orig_bytes = full.read_bytes()
            text = orig_bytes.decode("utf-8")
        except (OSError, UnicodeError):
            result.edits_skipped += n_pending
            result.skipped_reasons.append(f"{rel_path}: 无法读取 UTF-8 原文")
            continue

        old_lines = text.splitlines(keepends=True)
        new_text = text
        file_edits_applied = 0

        # 1a. Apply span edits (reverse offset order, non-overlapping)
        sp_list = span_edits_by_file.get(rel_path, [])
        if sp_list:
            # Deduplicate identical (span, current_excerpt, replacement_line)
            uniq_by_span: dict[tuple[int, int], list[PatchSuggestion]] = defaultdict(list)
            for ps in sp_list:
                assert ps.span is not None
                uniq_by_span[ps.span].append(ps)

            valid_span_edits: list[tuple[tuple[int, int], str, str]] = []
            for sp, grp in sorted(uniq_by_span.items()):
                ps0 = grp[0]
                reason = ""
                expected_lfp = _extract_line_fp(ps0.verification_detail)
                line_end_span = ps0.line_start + ps0.current_excerpt.count("\n")
                actual_lfp = _lines_fingerprint(old_lines, ps0.line_start, line_end_span) if expected_lfp else None
                if any((o.current_excerpt, o.replacement_line) != (ps0.current_excerpt, ps0.replacement_line) for o in grp[1:]):
                    reason = "同一 Span 存在不同改法，请人工确认"
                elif any(not item.anchor_path or not item.anchor_digest or anchor_digests.get(item.anchor_path) != item.anchor_digest for item in grp):
                    reason = "基线已变动或缺少校验信息，请重新扫描"
                elif sp[0] < 0 or sp[1] > len(new_text) or new_text[sp[0] : sp[1]] != ps0.current_excerpt:
                    reason = "源 Span 内容已变动，请重新扫描"
                elif expected_lfp is not None and actual_lfp != expected_lfp:
                    reason = "源行已变动，请重新扫描"
                else:
                    assert ps0.replacement_line is not None
                    valid_span_edits.append((sp, ps0.current_excerpt, ps0.replacement_line))
                if reason:
                    result.edits_skipped += 1
                    result.skipped_reasons.append(f"{rel_path}:{ps0.line_start}: {reason}")

            if valid_span_edits:
                # Check pairwise non-overlap
                ordered_chk = sorted(valid_span_edits, key=lambda x: (x[0][0], x[0][1]))
                has_overlap = any(
                    ordered_chk[i][0][1] > ordered_chk[i + 1][0][0]
                    for i in range(len(ordered_chk) - 1)
                )
                if has_overlap:
                    result.edits_skipped += len(valid_span_edits)
                    result.skipped_reasons.append(f"{rel_path}: 存在重叠 Span 改写，请人工合并")
                else:
                    applied_txt = _apply_span_edits_to_text(new_text, valid_span_edits)
                    if applied_txt is not None and applied_txt != new_text:
                        new_text = applied_txt
                        file_edits_applied += len(valid_span_edits)

        # 1b. Apply line edits (deduplicating any line already identically updated by a span edit)
        line_edits = line_edits_by_file.get(rel_path, {})
        if line_edits:
            cur_lines = new_text.splitlines(keepends=True)
            new_lines = cur_lines.copy()
            for lno, suggestions in sorted(line_edits.items()):
                ps = suggestions[0]
                reason = ""
                if not (1 <= lno <= len(cur_lines)):
                    reason = "行号越界"
                elif any(
                    (other.current_excerpt, other.replacement_line) != (ps.current_excerpt, ps.replacement_line)
                    for other in suggestions[1:]
                ):
                    reason = "同一行存在不同改法，请人工确认"
                elif any(
                    not item.anchor_path
                    or not item.anchor_digest
                    or anchor_digests.get(item.anchor_path) != item.anchor_digest
                    for item in suggestions
                ):
                    reason = "基线已变动或缺少校验信息，请重新扫描"
                else:
                    raw = cur_lines[lno - 1]
                    line = raw.rstrip("\r\n")
                    bom = "\ufeff" if lno == 1 and line.startswith("\ufeff") else ""
                    if sp_list and line == bom + (ps.replacement_line or ""):
                        # Already identically rewritten by a span edit on the same line
                        continue
                    if line != bom + ps.current_excerpt:
                        reason = "源行已变动，请重新扫描"
                    elif ps.current_excerpt != ps.replacement_line:
                        assert ps.replacement_line is not None
                        new_lines[lno - 1] = bom + ps.replacement_line + raw[len(line) :]
                        file_edits_applied += 1
                if reason:
                    result.edits_skipped += 1
                    result.skipped_reasons.append(f"{rel_path}:{lno}: {reason}")
            new_text = "".join(new_lines)

        if new_text != text:
            # Gate A: mandatory in-memory syntax validation BEFORE staging/writing!
            ok_syn, syn_detail = _validate_file_syntax(full, new_text)
            if not ok_syn:
                result.edits_skipped += max(file_edits_applied, 1)
                msg = f"{rel_path}: 语法校验失败已拒绝写盘 ({syn_detail})"
                result.skipped_reasons.append(msg)
                result.verification_errors.append(msg)
                continue

            new_lines_final = new_text.splitlines(keepends=True)
            diff_blocks.append(_file_diff(rel_path, old_lines, new_lines_final))
            result.files_modified.append(rel_path)
            result.edits_applied += file_edits_applied
            prepared.append((rel_path, full, orig_bytes, new_text.encode("utf-8"), file_edits_applied))

    result.unified_diff = "".join(diff_blocks)

    if dry_run or not prepared:
        return result

    # -----------------------------------------------------------------------
    # 2PC ATOMIC MULTI-FILE COMMIT (Snapshot -> Stage .tmp+fsync -> os.replace -> Rollback on ANY error)
    # -----------------------------------------------------------------------
    tx_id = f"tx-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    tx_dir = _tx_root(base_dir) / tx_id
    files_dir = tx_dir / "files"
    files_dir.mkdir(parents=True, exist_ok=True)

    manifest_files: list[dict[str, Any]] = []
    for idx, (rel_path, _full, orig_bytes, new_bytes, _cnt) in enumerate(prepared):
        backup_rel = f"files/{idx:03d}_{Path(rel_path).name}.bak"
        backup_path = tx_dir / backup_rel
        backup_path.parent.mkdir(parents=True, exist_ok=True)
        backup_path.write_bytes(orig_bytes)
        manifest_files.append(
            {
                "rel_path": rel_path,
                "backup_rel": backup_rel,
                "orig_sha256": hashlib.sha256(orig_bytes).hexdigest(),
                "new_sha256": hashlib.sha256(new_bytes).hexdigest(),
            }
        )

    manifest: dict[str, Any] = {
        "tx_id": tx_id,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "project_root": base_dir.as_posix(),
        "status": "prepared",
        "files": manifest_files,
    }
    _atomic_write_bytes(
        tx_dir / "manifest.json",
        (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
    )

    # Phase 1: Stage EVERY target file to same-directory .tmp + fsync before replacing ANY live file
    staged: list[tuple[str, Path, Path, bytes]] = []
    try:
        for rel_path, full, orig_bytes, new_bytes, _cnt in prepared:
            tmp_path = _stage_atomic_tmp(full, new_bytes)
            staged.append((rel_path, full, tmp_path, orig_bytes))
    except Exception as stage_exc:
        for _rel, _full, tmp_p, _ob in staged:
            tmp_p.unlink(missing_ok=True)
        err_msg = redact_secrets(f"2PC stage failed ({type(stage_exc).__name__}): {stage_exc}")
        manifest["status"] = "aborted_stage"
        manifest["error"] = err_msg
        _atomic_write_bytes(
            tx_dir / "manifest.json",
            (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        )
        result.tx_id = tx_id
        result.rolled_back = True
        result.files_modified = []
        result.edits_applied = 0
        result.errors.append(err_msg)
        result.verification_errors.append(err_msg)
        return result

    # Phase 2: Sequential os.replace with guaranteed byte-for-byte rollback on ANY failure!
    committed: list[tuple[Path, bytes]] = []
    try:
        for _rel, full, tmp_path, orig_bytes in staged:
            os.replace(tmp_path, full)
            committed.append((full, orig_bytes))
    except Exception as commit_exc:
        # Clean up any remaining staged temp files
        for _rel, _full, tmp_p, _ob in staged:
            if tmp_p.exists():
                tmp_p.unlink(missing_ok=True)
        # Immediately roll back ALL already-committed files byte-for-byte in reverse order
        rollback_failures: list[str] = []
        for c_full, c_orig_bytes in reversed(committed):
            try:
                _atomic_write_bytes(c_full, c_orig_bytes)
            except Exception:
                try:
                    c_full.write_bytes(c_orig_bytes)
                except Exception as rb_exc:
                    rollback_failures.append(f"{c_full.name}: {type(rb_exc).__name__}: {rb_exc}")
        err_msg = redact_secrets(f"2PC commit failed ({type(commit_exc).__name__}): {commit_exc}")
        manifest["status"] = "rolled_back" if not rollback_failures else "rollback_partial_error"
        manifest["error"] = err_msg
        manifest["rolled_back_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        _atomic_write_bytes(
            tx_dir / "manifest.json",
            (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        )
        result.tx_id = tx_id
        result.rolled_back = True
        result.files_modified = []
        result.edits_applied = 0
        result.errors.append(err_msg)
        result.verification_errors.append(err_msg)
        for rb_err in rollback_failures:
            safe_rb = redact_secrets(f"rollback error: {rb_err}")
            result.errors.append(safe_rb)
            result.verification_errors.append(safe_rb)
        if rollback_failures:
            raise
        return result

    manifest["status"] = "committed"
    _atomic_write_bytes(
        tx_dir / "manifest.json",
        (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
    )
    result.tx_id = tx_id
    return result


def verify_patch_candidate(
    report: ScanReport,
    root_dir: Optional[Path] = None,
    *,
    select_ids: Optional[list[str] | set[str]] = None,
    open_discovery: bool = False,
) -> dict[str, Any]:
    """Read-only Verify-Before-Commit check: Gate A syntax + Gate B isolated temp-copy re-scan verification."""
    from drift_radar.engine import DriftCompiler

    base_dir = Path(root_dir or report.project_root).resolve()
    dry_res = apply_report_patches(report, root_dir=base_dir, dry_run=True, select_ids=select_ids)

    gate_a_passed = len(dry_res.verification_errors) == 0
    gate_b_resolved = 0
    gate_b_remaining = len(report.findings)
    gate_b_new = 0
    gate_b_passed = True

    if dry_res.files_modified and gate_a_passed:
        # Gate B: Copy only repository files (excluding .git/.driftradar/node_modules) into an isolated temp dir,
        # apply the candidate patches there, and re-run DriftCompiler to verify contradictions actually converge!
        with tempfile.TemporaryDirectory(prefix="driftradar_verify_") as tmp:
            mirror = Path(tmp) / "repo"
            ignore = shutil.ignore_patterns(".git", ".driftradar", "node_modules", "__pycache__", ".venv", "venv")
            shutil.copytree(base_dir, mirror, ignore=ignore)
            # Re-anchor report copy to mirror and apply there
            sim_report = report.model_copy(deep=True)
            sim_report.project_root = mirror.as_posix()
            apply_report_patches(sim_report, root_dir=mirror, dry_run=False, select_ids=select_ids)
            after_report = DriftCompiler(open_discovery=open_discovery, attach_patches=False).scan(mirror)

            before_fps = {f.fingerprint or f.id for f in report.findings}
            after_fps = {f.fingerprint or f.id for f in after_report.findings}
            gate_b_resolved = len(before_fps - after_fps)
            gate_b_remaining = len(after_report.findings)
            gate_b_new = len(after_fps - before_fps)
            gate_b_passed = gate_b_new == 0

    return redact_structure(
        {
            "verified": gate_a_passed and gate_b_passed,
            "gate_a_syntax_passed": gate_a_passed,
            "gate_a_errors": dry_res.verification_errors,
            "gate_b_semantic_passed": gate_b_passed,
            "findings_before": len(report.findings),
            "findings_resolved": gate_b_resolved,
            "findings_remaining": gate_b_remaining,
            "new_findings_introduced": gate_b_new,
            "files_modified": dry_res.files_modified,
            "edits_applied": dry_res.edits_applied,
            "edits_skipped": dry_res.edits_skipped,
            "skipped_reasons": dry_res.skipped_reasons,
            "unified_diff": dry_res.unified_diff,
        }
    )

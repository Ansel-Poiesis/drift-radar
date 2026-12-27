"""Expiring baseline suppressions (`.driftradar-ignore.yaml` + inline comments).

Enterprise teams need to acknowledge intentional temporary divergences (e.g., phased
migrations or legal waivers) WITHOUT disabling CI gates globally and WITHOUT zombie
silencing that lives forever:
  - Inline comments: `# driftradar: ignore refund.window_days expires=2027-03-01 reason="Q1 migration"`
  - Project ledger:  `.driftradar-ignore.yaml` with structured entries + expiration dates
  - Expired rules automatically stop suppressing and surface as `expired_suppressions`.
"""

from __future__ import annotations

import fnmatch
import os
import re
import tempfile
from datetime import date
from pathlib import Path
from typing import Any, Optional

import yaml
from pydantic import BaseModel, Field

from drift_radar.models import ContradictionFinding
from drift_radar.redaction import redact_secrets

IGNORE_FILENAME = ".driftradar-ignore.yaml"

INLINE_IGNORE_RE = re.compile(
    r"driftradar\s*:\s*ignore\b(?P<rest>[^\r\n]*)",
    re.IGNORECASE,
)
_EXPIRES_RE = re.compile(r"\bexpires\s*=\s*(\d{4}-\d{2}-\d{2})\b", re.IGNORECASE)
_REASON_RE = re.compile(r'\breason\s*=\s*(?:"([^"]+)"|\'([^\']+)\'|([^\s]+))', re.IGNORECASE)


class SuppressionRule(BaseModel):
    """A single suppression entry from `.driftradar-ignore.yaml` or an inline comment."""

    id: str = ""
    concept_key: str = "*"  # exact key or glob pattern
    path: Optional[str] = None  # relative path or glob matching left or right
    line: Optional[int] = None  # exact line (used by inline comments)
    reason: str = ""
    approved_by: Optional[str] = None
    expires: Optional[str] = None  # YYYY-MM-DD
    source: str = "ledger"  # ledger | inline
    created_at: Optional[str] = None

    def is_expired(self, today: Optional[date] = None) -> bool:
        if not self.expires:
            return False
        ref = today or date.today()
        try:
            exp = date.fromisoformat(self.expires.strip())
        except ValueError:
            return False
        return exp < ref

    def matches(self, finding: ContradictionFinding) -> bool:
        if self.concept_key and self.concept_key != "*":
            if not fnmatch.fnmatch(finding.concept_key, self.concept_key):
                return False

        if self.path:
            left_ok = fnmatch.fnmatch(finding.left.source.path, self.path)
            right_ok = fnmatch.fnmatch(finding.right.source.path, self.path)
            if not (left_ok or right_ok):
                return False
            if self.line is not None:
                left_line_ok = left_ok and (finding.left.source.line_start == self.line)
                right_line_ok = right_ok and (finding.right.source.line_start == self.line)
                if not (left_line_ok or right_line_ok):
                    return False
        return True


def _atomic_write_yaml(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def load_ledger_suppressions(root_dir: Path) -> list[SuppressionRule]:
    """Load `.driftradar-ignore.yaml` (or `.yml`) from the repository root if present."""
    for fname in (IGNORE_FILENAME, ".driftradar-ignore.yml"):
        cfg = root_dir / fname
        if cfg.is_file():
            try:
                data = yaml.safe_load(cfg.read_text(encoding="utf-8-sig")) or {}
            except yaml.YAMLError:
                return []
            raw_list = data.get("suppressions", [])
            if not isinstance(raw_list, list):
                return []
            rules: list[SuppressionRule] = []
            for idx, item in enumerate(raw_list, start=1):
                if not isinstance(item, dict):
                    continue
                rules.append(
                    SuppressionRule(
                        id=str(item.get("id") or f"SUP-{idx:03d}"),
                        concept_key=str(item.get("concept_key") or "*").strip(),
                        path=str(item["path"]).strip() if item.get("path") else None,
                        line=int(item["line"]) if item.get("line") is not None else None,
                        reason=str(item.get("reason") or "").strip(),
                        approved_by=str(item["approved_by"]).strip() if item.get("approved_by") else None,
                        expires=str(item["expires"]).strip() if item.get("expires") else None,
                        source="ledger",
                        created_at=str(item["created_at"]).strip() if item.get("created_at") else None,
                    )
                )
            return rules
    return []


def scan_inline_suppressions(files: list[Path], root_dir: Path) -> list[SuppressionRule]:
    """Parse inline `driftradar: ignore ...` comments across scanned text files."""
    binary_exts = {".pdf", ".docx", ".xlsx", ".xlsm"}
    rules: list[SuppressionRule] = []
    idx = 0

    for fp in files:
        if fp.suffix.lower() in binary_exts:
            continue
        try:
            lines = fp.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        except OSError:
            continue
        try:
            rel_path = fp.resolve().relative_to(root_dir.resolve()).as_posix()
        except ValueError:
            rel_path = fp.as_posix()

        for lno, raw_line in enumerate(lines, start=1):
            m = INLINE_IGNORE_RE.search(raw_line)
            if not m:
                continue
            rest = m.group("rest").strip()
            exp_m = _EXPIRES_RE.search(rest)
            expires = exp_m.group(1) if exp_m else None
            if exp_m:
                rest = rest.replace(exp_m.group(0), " ")
            reason_m = _REASON_RE.search(rest)
            reason = ""
            if reason_m:
                reason = (reason_m.group(1) or reason_m.group(2) or reason_m.group(3) or "").strip()
                rest = rest.replace(reason_m.group(0), " ")

            # Remaining non-comment tokens are concept keys (or wildcard `*`)
            rest_clean = rest.strip(" -*/#;:")
            keys = [t.strip(",") for t in rest_clean.split() if t.strip(",")] or ["*"]

            # If the comment stands alone on its own line, it applies to the immediately following line
            stripped = raw_line.strip()
            is_standalone = stripped.startswith(("#", "//", "--", "/*", "<!--"))
            target_line = lno + 1 if (is_standalone and lno < len(lines)) else lno

            for key in keys:
                idx += 1
                rules.append(
                    SuppressionRule(
                        id=f"INLINE-{idx:03d}",
                        concept_key=key,
                        path=rel_path,
                        line=target_line,
                        reason=reason or "inline comment suppression",
                        expires=expires,
                        source="inline",
                    )
                )

    return rules


def apply_suppressions(
    findings: list[ContradictionFinding],
    rules: list[SuppressionRule],
    *,
    today: Optional[date] = None,
) -> tuple[list[ContradictionFinding], list[dict[str, Any]], list[dict[str, Any]]]:
    """Partition findings into active vs suppressed, flagging any expired suppression rules."""
    ref_day = today or date.today()
    active_rules: list[SuppressionRule] = []
    expired_rules: list[dict[str, Any]] = []

    for r in rules:
        if r.is_expired(ref_day):
            expired_rules.append(
                {
                    "id": r.id,
                    "concept_key": r.concept_key,
                    "path": r.path,
                    "expires": r.expires,
                    "reason": r.reason,
                    "source": r.source,
                }
            )
        else:
            active_rules.append(r)

    if not active_rules:
        return findings, [], expired_rules

    active_findings: list[ContradictionFinding] = []
    suppressed: list[dict[str, Any]] = []

    for f in findings:
        matched_rule = next((r for r in active_rules if r.matches(f)), None)
        if matched_rule is None:
            active_findings.append(f)
        else:
            suppressed.append(
                {
                    "finding_id": f.id,
                    "concept_key": f.concept_key,
                    "severity": f.severity.value,
                    "title": redact_secrets(f.title),
                    "left": f.left.source.location_label,
                    "right": f.right.source.location_label,
                    "suppression_id": matched_rule.id,
                    "reason": redact_secrets(matched_rule.reason),
                    "expires": matched_rule.expires,
                    "source": matched_rule.source,
                }
            )

    return active_findings, suppressed, expired_rules


def add_ledger_suppression(
    root_dir: Path,
    *,
    concept_key: str,
    path: Optional[str] = None,
    reason: str = "",
    approved_by: Optional[str] = None,
    expires: Optional[str] = None,
) -> SuppressionRule:
    """Atomically append a new suppression entry into `.driftradar-ignore.yaml`."""
    existing = load_ledger_suppressions(root_dir)
    max_num = 0
    for r in existing:
        m = re.match(r"SUP-(\d+)", r.id)
        if m:
            max_num = max(max_num, int(m.group(1)))
    new_rule = SuppressionRule(
        id=f"SUP-{max_num + 1:03d}",
        concept_key=concept_key.strip() or "*",
        path=path.strip() if path else None,
        reason=reason.strip() or "Approved exception",
        approved_by=approved_by.strip() if approved_by else None,
        expires=expires.strip() if expires else None,
        source="ledger",
        created_at=date.today().isoformat(),
    )
    all_rules = existing + [new_rule]
    _write_ledger(root_dir, all_rules)
    return new_rule


def remove_ledger_suppression(root_dir: Path, sup_id: str) -> bool:
    """Atomically remove a suppression entry by ID from `.driftradar-ignore.yaml`."""
    existing = load_ledger_suppressions(root_dir)
    kept = [r for r in existing if r.id != sup_id]
    if len(kept) == len(existing):
        return False
    _write_ledger(root_dir, kept)
    return True


def _write_ledger(root_dir: Path, rules: list[SuppressionRule]) -> None:
    items = []
    for r in rules:
        entry: dict[str, Any] = {
            "id": r.id,
            "concept_key": r.concept_key,
        }
        if r.path:
            entry["path"] = r.path
        if r.reason:
            entry["reason"] = r.reason
        if r.approved_by:
            entry["approved_by"] = r.approved_by
        if r.expires:
            entry["expires"] = r.expires
        if r.created_at:
            entry["created_at"] = r.created_at
        items.append(entry)

    payload = {"version": 1, "suppressions": items}
    header = "# DriftRadar suppression ledger — expired entries automatically re-trigger CI alerts.\n\n"
    text = header + yaml.safe_dump(payload, allow_unicode=True, sort_keys=False)
    _atomic_write_yaml(root_dir / IGNORE_FILENAME, text)

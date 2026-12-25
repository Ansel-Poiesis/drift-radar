"""Git diff incremental filter for PR-scoped cross-medium drift auditing."""

from __future__ import annotations

import subprocess
from pathlib import Path

from drift_radar.models import ConflictType, ScanReport, Severity


def list_git_changed_files(repo_root: Path, diff_spec: str) -> set[str]:
    """Return normalized POSIX relative paths changed in `git diff --name-only <diff_spec>`."""
    proc = subprocess.run(
        ["git", "diff", "--name-only", diff_spec],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip()
        raise RuntimeError(
            f"git diff 失败 ({diff_spec}): {detail} "
            "(若在 GitHub Actions 中遇到浅克隆缺历史提交，请为 actions/checkout 设置 fetch-depth: 0)"
        )

    changed: set[str] = set()
    for line in proc.stdout.splitlines():
        cleaned = line.strip().replace("\\", "/")
        if cleaned:
            changed.add(cleaned)
    return changed


def list_git_staged_files(repo_root: Path) -> set[str]:
    """Return normalized POSIX relative paths currently staged in the Git index (`--cached`)."""
    proc = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMRT"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip()
        raise RuntimeError(f"git diff --cached 失败: {detail}")

    staged: set[str] = set()
    for line in proc.stdout.splitlines():
        cleaned = line.strip().replace("\\", "/")
        if cleaned:
            staged.add(cleaned)
    return staged


def filter_report_by_changed_files(report: ScanReport, changed_files: set[str]) -> ScanReport:
    """Keep findings where at least one side touches a file modified in the PR diff."""
    norm_changed = {p.lstrip("./").replace("\\", "/") for p in changed_files}

    def _matches(path_str: str) -> bool:
        norm = path_str.lstrip("./").replace("\\", "/")
        if norm in norm_changed:
            return True
        return any(c.endswith(f"/{norm}") or norm.endswith(f"/{c}") for c in norm_changed)

    kept = [
        f
        for f in report.findings
        if _matches(f.left.source.path) or _matches(f.right.source.path)
    ]

    stats = dict(report.stats)
    stats["findings_total"] = len(kept)
    stats["critical"] = sum(1 for f in kept if f.severity == Severity.CRITICAL)
    stats["high"] = sum(1 for f in kept if f.severity == Severity.HIGH)
    stats["medium"] = sum(1 for f in kept if f.severity == Severity.MEDIUM)
    stats["low"] = sum(1 for f in kept if f.severity == Severity.LOW)
    stats["value_conflict"] = sum(1 for f in kept if f.conflict_type == ConflictType.VALUE_CONFLICT)
    stats["polarity_conflict"] = sum(1 for f in kept if f.conflict_type == ConflictType.POLARITY_CONFLICT)
    stats["unit_basis_conflict"] = sum(1 for f in kept if f.conflict_type == ConflictType.UNIT_BASIS_CONFLICT)
    stats["version_drift"] = sum(1 for f in kept if f.conflict_type == ConflictType.VERSION_DRIFT)
    stats["invariant_violation"] = sum(1 for f in kept if f.conflict_type == ConflictType.INVARIANT_VIOLATION)
    stats["smt_verified"] = sum(1 for f in kept if f.smt_verified)
    stats["diff_filtered_files"] = len(norm_changed)

    return report.model_copy(update={"findings": kept, "stats": stats})

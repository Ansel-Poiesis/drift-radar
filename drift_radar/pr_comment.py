"""High-signal, injection-safe, secret-redacted GitHub Pull Request Markdown comment renderer (v3.0)."""

from __future__ import annotations

import re
from pathlib import Path

from drift_radar.models import ScanReport
from drift_radar.patcher import build_combined_unified_diff
from drift_radar.redaction import redact_diff, redact_secrets

_BACKTICK_RUN_RE = re.compile(r"`+")


def _escape_md_cell(text: str) -> str:
    """Escape Markdown table pipes, HTML angle brackets, backticks, and newlines after secret redaction."""
    safe = redact_secrets(text or "")
    safe = safe.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    safe = safe.replace("<", "&lt;").replace(">", "&gt;")
    safe = safe.replace("|", "\\|")
    safe = safe.replace("`", "\\`")
    return safe


def _md_inline_code(text: str) -> str:
    """Wrap arbitrary text safely as a CommonMark/GFM inline code span inside a table cell.

    Per CommonMark §6.1, backslash escapes are NOT processed inside inline code spans;
    we instead compute the longest consecutive backtick run `k` inside `safe`, fence with
    `k + 1` backticks, and pad with one leading/trailing space when `safe` starts or ends
    with a backtick or space. Pipes are escaped with `\\|` for GFM table cell safety and
    angle brackets are HTML-escaped for defense in depth.
    """
    safe = redact_secrets(text or "")
    safe = safe.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    safe = safe.replace("<", "&lt;").replace(">", "&gt;")
    safe = safe.replace("|", "\\|")
    if not safe:
        return "` `"
    max_run = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(safe)), default=0)
    fence = "`" * (max_run + 1)
    if safe.startswith(("`", " ")) or safe.endswith(("`", " ")):
        return f"{fence} {safe} {fence}"
    return f"{fence}{safe}{fence}"


def _dynamic_code_fence(content: str, lang: str = "diff") -> list[str]:
    """Choose a backtick fence strictly longer than any consecutive backtick run inside `content`."""
    max_run = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(content)), default=0)
    fence = "`" * max(3, max_run + 1)
    return [f"{fence}{lang}", content.rstrip("\n"), fence]


def build_pr_comment_markdown(
    report: ScanReport,
    *,
    max_rows: int = 12,
    include_diff: bool = True,
) -> str:
    """Render a compact, injection-safe, secret-redacted GitHub PR comment with SMT witnesses and collapsible patch."""
    total = report.stats.get("findings_total", len(report.findings))
    crit = report.stats.get("critical", 0)
    high = report.stats.get("high", 0)
    med = report.stats.get("medium", 0)
    low = report.stats.get("low", 0)
    smt_cnt = report.stats.get("smt_verified", 0)
    deadlocks = len(report.deadlocks)

    if total == 0:
        return (
            "## DriftRadar · Cross-Medium Invariant Check Passed\n\n"
            f"Scanned **{report.stats.get('artifacts_scanned', 0)}** artifacts and extracted "
            f"**{report.stats.get('invariants_extracted', 0)}** business invariants. "
            "No cross-medium contradictions detected.\n"
        )

    status_tag = "BLOCKED" if crit > 0 else ("WARNING" if high > 0 else "NOTICE")
    lines: list[str] = [
        f"## DriftRadar v{report.engine_version} · Cross-Medium Contradiction Report [{status_tag}]",
        "",
        (
            f"- **Artifacts scanned**: `{report.stats.get('artifacts_scanned', 0)}`  |  "
            f"**Invariants**: `{report.stats.get('invariants_extracted', 0)}`  |  "
            f"**Contradictions**: `{total}` "
            f"(`{crit}` critical, `{high}` high, `{med}` medium, `{low}` low)  |  "
            f"**Z3 SMT verified**: `{smt_cnt}`"
        ),
    ]
    if deadlocks:
        lines.append(f"- **Formal UNSAT Deadlocks**: `{deadlocks}` multi-rule unsatisfiable core(s) detected.")
    if report.ratchet_summary:
        rs = report.ratchet_summary
        lines.append(
            f"- **Drift Ratchet**: new=`{rs.get('new_count', 0)}`, "
            f"upgraded=`{rs.get('upgraded_count', 0)}`, "
            f"resolved=`{rs.get('resolved_count', 0)}`, "
            f"passed=`{rs.get('ratchet_passed', True)}`"
        )

    lines.extend(
        [
            "",
            "| ID | Severity | Concept | Left (Baseline) | Right (Drifting) | Witness |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )

    for f in report.findings[:max_rows]:
        l_blame = (
            f" · {_md_inline_code(f'@{f.left.source.last_author} {f.left.source.last_modified_date}')}"
            if f.left.source.last_author and f.left.source.last_modified_date
            else ""
        )
        r_blame = (
            f" · {_md_inline_code(f'@{f.right.source.last_author} {f.right.source.last_modified_date}')}"
            if f.right.source.last_author and f.right.source.last_modified_date
            else ""
        )
        left_cell = (
            f"{_md_inline_code(f.left.source.location_label)} "
            f"({_escape_md_cell(f.left.quantity.display_compact())}){l_blame}"
        )
        right_cell = (
            f"{_md_inline_code(f.right.source.location_label)} "
            f"({_escape_md_cell(f.right.quantity.display_compact())}){r_blame}"
        )
        witness_cell = _escape_md_cell(f.witness_summary or "—")
        lines.append(
            f"| {_md_inline_code(f.id)} | **{f.severity.value.upper()}** | {_md_inline_code(f.concept_key)} | "
            f"{left_cell} | {right_cell} | {witness_cell} |"
        )

    if len(report.findings) > max_rows:
        lines.append(f"\n*Showing top {max_rows} of {len(report.findings)} contradictions.*")

    if report.deadlocks:
        lines.extend(["", "### Z3 Formal Deadlocks (UNSAT Core)", ""])
        for dl in report.deadlocks:
            lines.append(f"- {_escape_md_cell(str(dl.get('summary', '')))}")

    if include_diff:
        diff_text = redact_diff(build_combined_unified_diff(report))
        if diff_text.strip():
            lines.extend(
                [
                    "",
                    "<details>",
                    "<summary>Auto-generated alignment patch (<code>git apply</code> ready)</summary>",
                    "",
                    *_dynamic_code_fence(diff_text, lang="diff"),
                    "",
                    "</details>",
                ]
            )

    lines.append("")
    return redact_secrets("\n".join(lines))


def write_pr_comment(report: ScanReport, out_path: Path, *, max_rows: int = 12) -> Path:
    md = build_pr_comment_markdown(report, max_rows=max_rows)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md, encoding="utf-8")
    return out_path

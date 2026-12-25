"""High-signal GitHub Pull Request Markdown comment renderer for DriftRadar CI."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from drift_radar.models import ScanReport
from drift_radar.patcher import build_combined_unified_diff


def build_pr_comment_markdown(
    report: ScanReport,
    *,
    max_rows: int = 12,
    include_diff: bool = True,
) -> str:
    """Render a compact, review-ready GitHub PR comment with SMT witnesses and collapsible patch."""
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

    lines.extend(
        [
            "",
            "| ID | Severity | Concept | Left (Baseline) | Right (Drifting) | Witness |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )

    for f in report.findings[:max_rows]:
        l_blame = (
            f" · `@{f.left.source.last_author} {f.left.source.last_modified_date}`"
            if f.left.source.last_author and f.left.source.last_modified_date
            else ""
        )
        r_blame = (
            f" · `@{f.right.source.last_author} {f.right.source.last_modified_date}`"
            if f.right.source.last_author and f.right.source.last_modified_date
            else ""
        )
        left_cell = f"`{f.left.source.location_label}` ({f.left.quantity.display_compact()}){l_blame}"
        right_cell = f"`{f.right.source.location_label}` ({f.right.quantity.display_compact()}){r_blame}"
        witness_cell = (f.witness_summary or "—").replace("|", "\\|")
        lines.append(
            f"| `{f.id}` | **{f.severity.value.upper()}** | `{f.concept_key}` | "
            f"{left_cell} | {right_cell} | {witness_cell} |"
        )

    if len(report.findings) > max_rows:
        lines.append(f"\n*Showing top {max_rows} of {len(report.findings)} contradictions.*")

    if report.deadlocks:
        lines.extend(["", "### Z3 Formal Deadlocks (UNSAT Core)", ""])
        for dl in report.deadlocks:
            lines.append(f"- {dl.get('summary', '')}")

    if include_diff:
        diff_text = build_combined_unified_diff(report)
        if diff_text.strip():
            lines.extend(
                [
                    "",
                    "<details>",
                    "<summary>Auto-generated alignment patch (<code>git apply</code> ready)</summary>",
                    "",
                    "```diff",
                    diff_text.rstrip("\n"),
                    "```",
                    "",
                    "</details>",
                ]
            )

    lines.append("")
    return "\n".join(lines)


def write_pr_comment(report: ScanReport, out_path: Path, *, max_rows: int = 12) -> Path:
    md = build_pr_comment_markdown(report, max_rows=max_rows)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(md, encoding="utf-8")
    return out_path

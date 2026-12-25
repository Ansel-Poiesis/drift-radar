"""Rich terminal, JSON, and offline single-file HTML side-by-side evidence reporters."""

from __future__ import annotations

import html
import json
from collections import Counter
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from drift_radar.interop import build_invariants_manifest
from drift_radar.models import ConflictType, MediumType, ScanReport, Severity
from drift_radar.patcher import build_combined_unified_diff

SEVERITY_LABELS: dict[Severity, str] = {
    Severity.CRITICAL: "CRITICAL",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MEDIUM",
    Severity.LOW: "LOW",
}

SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "bold dark_orange",
    Severity.MEDIUM: "bold yellow3",
    Severity.LOW: "dim white",
}

CONFLICT_LABELS: dict[ConflictType, str] = {
    ConflictType.VALUE_CONFLICT: "数值阈值冲突",
    ConflictType.POLARITY_CONFLICT: "极性/方向冲突",
    ConflictType.UNIT_BASIS_CONFLICT: "单位/口径冲突",
    ConflictType.VERSION_DRIFT: "版本过期冲突",
    ConflictType.INVARIANT_VIOLATION: "跨概念/层级不变量违背",
}

MEDIUM_LABELS: dict[MediumType, str] = {
    MediumType.CODE: "代码 Code",
    MediumType.DOC: "制度 Doc",
    MediumType.PROMPT: "提示词 Prompt",
    MediumType.TABLE: "表格 Table",
}


def render_rich_terminal(report: ScanReport, console: Console | None = None) -> None:
    """Render a crisp, scannable Rich terminal report."""
    con = console or Console()

    summary_text = Text()
    summary_text.append(f"目标目录: {report.project_root}\n", style="bold")
    summary_text.append(
        f"扫描介质 {report.stats.get('artifacts_scanned', 0)} 个  |  "
        f"抽取不变量 {report.stats.get('invariants_extracted', 0)} 条  |  "
        f"检出矛盾 {report.stats.get('findings_total', 0)} 处  "
        f"(CRITICAL {report.stats.get('critical', 0)} / "
        f"HIGH {report.stats.get('high', 0)} / "
        f"MEDIUM {report.stats.get('medium', 0)} / "
        f"LOW {report.stats.get('low', 0)})"
    )
    con.print(Panel(summary_text, title=f"DriftRadar v{report.engine_version} 跨介质矛盾编译报告", border_style="cyan"))

    art_table = Table(title="已扫描介质清单", show_header=True, header_style="bold")
    art_table.add_column("介质", style="cyan", no_wrap=True)
    art_table.add_column("文件路径")
    art_table.add_column("不变量数", justify="right")
    art_table.add_column("版本", no_wrap=True)
    art_table.add_column("生效日期", no_wrap=True)

    for art in report.artifacts:
        art_table.add_row(
            MEDIUM_LABELS.get(art.medium, art.medium.value),
            art.path,
            str(art.invariant_count),
            art.doc_version or "-",
            art.effective_date or "-",
        )
    con.print(art_table)

    if not report.findings:
        con.print("\n[bold green]未检测到跨介质业务矛盾。[/bold green]")
        return

    find_table = Table(title="跨介质自相矛盾清单", show_header=True, header_style="bold", show_lines=True)
    find_table.add_column("编号", no_wrap=True)
    find_table.add_column("级别", no_wrap=True)
    find_table.add_column("冲突类型", no_wrap=True)
    find_table.add_column("业务概念与反例见证")
    find_table.add_column("左端证据")
    find_table.add_column("右端证据")

    for f in report.findings:
        concept_cell = f"{f.concept_label}\n[dim]{f.concept_key}[/dim]"
        if f.witness_summary:
            concept_cell += f"\n[yellow]{f.witness_summary}[/yellow]"
        def _blame_suffix(src) -> str:
            if not src.last_author:
                return ""
            date_part = f" {src.last_modified_date}" if src.last_modified_date else ""
            stale_part = f" (滞后 {src.stale_days} 天)" if src.stale_days is not None else ""
            return f"\n[dim]@{src.last_author}{date_part}{stale_part}[/dim]"

        find_table.add_row(
            f.id,
            Text(SEVERITY_LABELS[f.severity], style=SEVERITY_COLORS[f.severity]),
            CONFLICT_LABELS[f.conflict_type],
            concept_cell,
            f"{f.left.source.location_label}\n[bold]{f.left.quantity.display_compact()}[/bold]{_blame_suffix(f.left.source)}",
            f"{f.right.source.location_label}\n[bold]{f.right.quantity.display_compact()}[/bold]{_blame_suffix(f.right.source)}",
        )
    con.print(find_table)

    patch_table = Table(title="对齐修改建议", show_header=True, header_style="bold")
    patch_table.add_column("编号", no_wrap=True)
    patch_table.add_column("目标位置", no_wrap=True)
    patch_table.add_column("建议动作")
    for f in report.findings:
        for p in f.patch_suggestions:
            patch_table.add_row(f.id, f"{p.target_path}:{p.line_start}", p.proposed_action)
    con.print(patch_table)


def write_json_report(report: ScanReport, out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(report.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return out_path


def render_html_report(report: ScanReport) -> str:
    """Render an offline, single-file, high-SNR interactive HTML evidence report."""
    esc = html.escape

    # Compute cross-medium clash matrix counts
    pair_counter: Counter[tuple[str, str]] = Counter()
    for f in report.findings:
        a = MEDIUM_LABELS[f.left.source.medium].split()[0]
        b = MEDIUM_LABELS[f.right.source.medium].split()[0]
        pair = tuple(sorted([a, b]))
        pair_counter[pair] += 1  # type: ignore[index]

    matrix_chips = "\n".join(
        f'<div class="pair-chip"><span>{esc(p[0])} × {esc(p[1])}</span><strong class="num">{cnt}</strong></div>'
        for p, cnt in pair_counter.most_common()
    )
    if not matrix_chips:
        matrix_chips = '<div class="pair-chip"><span>无跨介质冲突对</span><strong class="num">0</strong></div>'

    artifact_rows = "\n".join(
        f"""
        <tr>
          <td><span class="badge medium-{esc(art.medium.value)}">{esc(MEDIUM_LABELS.get(art.medium, art.medium.value))}</span></td>
          <td class="mono">{esc(art.path)}</td>
          <td class="num">{art.invariant_count}</td>
          <td class="mono">{esc(art.doc_version or '-')}</td>
          <td class="mono">{esc(art.effective_date or '-')}</td>
        </tr>
        """
        for art in report.artifacts
    )

    finding_blocks: list[str] = []
    for f in report.findings:
        witness_html = ""
        if f.witness_summary:
            w_cls = "witness-strip unsat" if f.interval_disjoint else "witness-strip"
            w_tag = "Z3 SMT 反例见证" if f.smt_verified else "反例见证"
            witness_html = (
                f'<div class="{w_cls}">'
                f'<span class="witness-tag">{w_tag}</span>'
                f'<span>{esc(f.witness_summary)}</span>'
                f"</div>"
            )

        patch_html = ""
        if f.patch_suggestions:
            patch_items = "".join(
                f"""
                <div class="patch-row">
                  <div class="patch-meta">
                    <span class="mono">{esc(p.target_path)}:{p.line_start}</span>
                    <span class="patch-target">目标值 {esc(p.suggested_value)}</span>
                    {'<span class="patch-auto">可自动应用</span>' if p.auto_applicable else ''}
                  </div>
                  <p class="patch-action">{esc(p.proposed_action)}</p>
                  {f'<details class="diff-details"><summary>查看 Unified Diff 补丁</summary><pre class="diff-code"><code>{esc(p.unified_diff)}</code></pre></details>' if p.unified_diff else ''}
                </div>
                """
                for p in f.patch_suggestions
            )
            patch_html = f'<div class="patch-box"><div class="section-label">对齐修改建议</div>{patch_items}</div>'

        def _blame_html(src) -> str:
            if not src.last_author:
                return ""
            bits = [f"@{src.last_author}"]
            if src.last_modified_date:
                bits.append(src.last_modified_date)
            if src.stale_days is not None:
                bits.append(f"滞后 {src.stale_days} 天")
            return f'<div class="evidence-note mono">Git 归因: {esc(" · ".join(bits))}</div>'

        left_cond = f'<div class="cond-line mono">适用条件: {esc(f.left.condition_display())}</div>' if f.left.conditions else ""
        right_cond = f'<div class="cond-line mono">适用条件: {esc(f.right.condition_display())}</div>' if f.right.conditions else ""
        left_notes = (f'<div class="evidence-note">{esc(f.left.notes)}</div>' if f.left.notes else "") + _blame_html(f.left.source)
        right_notes = (f'<div class="evidence-note">{esc(f.right.notes)}</div>' if f.right.notes else "") + _blame_html(f.right.source)

        search_blob = (
            f"{f.id} {f.concept_key} {f.concept_label} {f.title} "
            f"{f.left.source.path} {f.right.source.path} {f.witness_summary or ''}"
        ).lower()

        finding_blocks.append(
            f"""
            <article class="finding" data-severity="{esc(f.severity.value)}" data-type="{esc(f.conflict_type.value)}" data-search="{esc(search_blob)}">
              <header class="finding-header">
                <div class="finding-title-group">
                  <span class="finding-id mono">{esc(f.id)}</span>
                  <span class="badge sev-{esc(f.severity.value)}">{esc(SEVERITY_LABELS[f.severity])}</span>
                  <span class="badge type-badge">{esc(CONFLICT_LABELS[f.conflict_type])}</span>
                  <h3>{esc(f.title)}</h3>
                </div>
                <span class="concept-tag mono">{esc(f.concept_key)}</span>
              </header>

              <p class="finding-summary">{esc(f.summary)}</p>
              <p class="finding-impact"><strong>业务影响：</strong>{esc(f.impact)}</p>
              {witness_html}

              <div class="evidence-grid">
                <div class="evidence-col">
                  <div class="evidence-head">
                    <span class="badge medium-{esc(f.left.source.medium.value)}">{esc(MEDIUM_LABELS[f.left.source.medium])}</span>
                    <span class="mono loc">{esc(f.left.source.location_label)}</span>
                  </div>
                  <div class="norm-value">{esc(f.left.quantity.display_compact())}</div>
                  {left_cond}
                  <div class="symbol-line mono">{esc(f.left.source.symbol or '')}</div>
                  <pre class="excerpt"><code>{esc(f.left.source.excerpt)}</code></pre>
                  {left_notes}
                </div>

                <div class="evidence-col">
                  <div class="evidence-head">
                    <span class="badge medium-{esc(f.right.source.medium.value)}">{esc(MEDIUM_LABELS[f.right.source.medium])}</span>
                    <span class="mono loc">{esc(f.right.source.location_label)}</span>
                  </div>
                  <div class="norm-value">{esc(f.right.quantity.display_compact())}</div>
                  {right_cond}
                  <div class="symbol-line mono">{esc(f.right.source.symbol or '')}</div>
                  <pre class="excerpt"><code>{esc(f.right.source.excerpt)}</code></pre>
                  {right_notes}
                </div>
              </div>

              {patch_html}
            </article>
            """
        )

    findings_html = (
        "\n".join(finding_blocks)
        if finding_blocks
        else '<div class="empty-state">未检出跨介质业务矛盾。</div>'
    )

    manifest_json = json.dumps(build_invariants_manifest(report), ensure_ascii=False).replace("</", "<\\/")
    combined_diff_json = json.dumps(build_combined_unified_diff(report), ensure_ascii=False).replace("</", "<\\/")
    deadlocks_html = ""
    if report.deadlocks:
        dl_items = "".join(f"<li>{esc(str(dl.get('summary', '')))}</li>" for dl in report.deadlocks)
        deadlocks_html = (
            f'<section class="deadlock-panel" aria-label="Z3 形式化逻辑死锁">'
            f'<div class="section-label">Z3 SMT 形式化死锁告警 ({len(report.deadlocks)})</div>'
            f'<ul class="deadlock-list">{dl_items}</ul></section>'
        )
    stats = report.stats
    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>DriftRadar 跨介质矛盾证据报告</title>
  <style>
    :root {{
      --bg: #f5f5f1;
      --surface: #ffffff;
      --surface-muted: #f0f0ea;
      --border: #dfdfd8;
      --border-strong: #c9c9c0;
      --ink: #17171a;
      --ink-secondary: #484851;
      --ink-muted: #6c6c75;
      --crit-fg: #991b1b;
      --crit-bg: #fef2f2;
      --crit-bd: #fecaca;
      --high-fg: #9a3412;
      --high-bg: #fff7ed;
      --high-bd: #fed7aa;
      --med-fg: #854d0e;
      --med-bg: #fefce8;
      --med-bd: #fde68a;
      --low-fg: #3f3f46;
      --low-bg: #f4f4f5;
      --low-bd: #d4d4d8;
      --accent: #1d4ed8;
    }}
    * {{ box-sizing: border-box; }}
    html, body {{
      margin: 0;
      padding: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: "Segoe UI", "PingFang SC", "Microsoft YaHei UI", -apple-system, BlinkMacSystemFont, sans-serif;
      font-size: 15px;
      line-height: 1.65;
      -webkit-font-smoothing: antialiased;
    }}
    .mono {{
      font-family: "Cascadia Code", "JetBrains Mono", Consolas, ui-monospace, monospace;
      font-size: 13.5px;
    }}
    .num {{
      font-variant-numeric: tabular-nums;
      text-align: right;
    }}
    .page {{
      max-width: 1180px;
      margin: 0 auto;
      padding: 36px 28px 64px;
    }}
    .topbar {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      padding-bottom: 18px;
      border-bottom: 1px solid var(--border-strong);
      margin-bottom: 24px;
    }}
    .topbar h1 {{
      margin: 0;
      font-size: 26px;
      line-height: 1.2;
      font-weight: 650;
      letter-spacing: -0.015em;
    }}
    .top-actions {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 14px;
    }}
    .meta-strip {{
      display: flex;
      flex-wrap: wrap;
      gap: 14px;
      color: var(--ink-secondary);
      font-size: 14px;
    }}
    .export-btn {{
      appearance: none;
      background: var(--ink);
      color: #ffffff;
      border: 1px solid var(--ink);
      border-radius: 6px;
      padding: 7px 14px;
      font-size: 14px;
      font-weight: 500;
      cursor: pointer;
      white-space: nowrap;
    }}
    .export-btn:hover {{ background: #2c2c33; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 12px;
      margin-bottom: 18px;
    }}
    .kpi {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 16px;
    }}
    .kpi-label {{
      color: var(--ink-secondary);
      font-size: 14px;
      margin-bottom: 4px;
    }}
    .kpi-value {{
      font-size: 28px;
      line-height: 1.15;
      font-weight: 650;
      font-variant-numeric: tabular-nums;
    }}
    .kpi-value.critical {{ color: var(--crit-fg); }}
    .kpi-value.high {{ color: var(--high-fg); }}
    .matrix-strip {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
      margin-bottom: 28px;
    }}
    .matrix-label {{
      font-size: 14px;
      font-weight: 600;
      color: var(--ink-secondary);
      margin-right: 4px;
    }}
    .pair-chip {{
      display: inline-flex;
      align-items: center;
      gap: 10px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 5px 11px;
      font-size: 14px;
    }}
    .section-title {{
      margin: 28px 0 12px;
      font-size: 18px;
      line-height: 1.25;
      font-weight: 650;
    }}
    table.inventory {{
      width: 100%;
      border-collapse: collapse;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
    }}
    table.inventory th, table.inventory td {{
      padding: 11px 14px;
      border-bottom: 1px solid var(--border);
      text-align: left;
      vertical-align: middle;
    }}
    table.inventory th.num, table.inventory td.num {{
      text-align: right;
      width: 110px;
    }}
    table.inventory th {{
      background: var(--surface-muted);
      font-weight: 600;
      font-size: 14px;
      color: var(--ink-secondary);
    }}
    table.inventory tr:last-child td {{ border-bottom: none; }}
    .toolbar {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin: 28px 0 16px;
    }}
    .controls-row {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
    }}
    .filter-group {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }}
    .filter-btn {{
      appearance: none;
      background: var(--surface);
      border: 1px solid var(--border-strong);
      border-radius: 6px;
      padding: 6px 12px;
      font-size: 14px;
      color: var(--ink);
      cursor: pointer;
      white-space: nowrap;
      line-height: 1.3;
    }}
    .filter-btn:hover {{ background: var(--surface-muted); }}
    .filter-btn.active {{
      background: var(--ink);
      border-color: var(--ink);
      color: #ffffff;
    }}
    .search-input, .type-select {{
      background: var(--surface);
      border: 1px solid var(--border-strong);
      border-radius: 6px;
      padding: 6px 11px;
      font-size: 14px;
      color: var(--ink);
      line-height: 1.3;
    }}
    .search-input {{ min-width: 210px; }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 5px;
      font-size: 13px;
      font-weight: 600;
      line-height: 1.4;
      white-space: nowrap;
      border: 1px solid transparent;
    }}
    .sev-critical {{ color: var(--crit-fg); background: var(--crit-bg); border-color: var(--crit-bd); }}
    .sev-high {{ color: var(--high-fg); background: var(--high-bg); border-color: var(--high-bd); }}
    .sev-medium {{ color: var(--med-fg); background: var(--med-bg); border-color: var(--med-bd); }}
    .sev-low {{ color: var(--low-fg); background: var(--low-bg); border-color: var(--low-bd); }}
    .type-badge {{ color: var(--ink-secondary); background: var(--surface-muted); border-color: var(--border); }}
    .medium-code {{ color: #1e3a8a; background: #eff6ff; border-color: #bfdbfe; }}
    .medium-doc {{ color: #065f46; background: #ecfdf5; border-color: #a7f3d0; }}
    .medium-prompt {{ color: #6b21a8; background: #faf5ff; border-color: #e9d5ff; }}
    .medium-table {{ color: #7c2d12; background: #fff7ed; border-color: #fed7aa; }}
    .finding {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 20px 22px;
      margin-bottom: 16px;
    }}
    .finding-header {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      padding-bottom: 12px;
      border-bottom: 1px solid var(--border);
    }}
    .finding-title-group {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      min-width: 0;
    }}
    .finding-title-group h3 {{
      margin: 0;
      font-size: 16.5px;
      line-height: 1.35;
      font-weight: 650;
    }}
    .finding-id {{
      color: var(--ink-muted);
      font-weight: 600;
    }}
    .concept-tag {{
      color: var(--ink-secondary);
      background: var(--surface-muted);
      padding: 2px 8px;
      border-radius: 5px;
      white-space: nowrap;
      flex-shrink: 0;
    }}
    .finding-summary {{
      margin: 12px 0 6px;
      color: var(--ink);
    }}
    .finding-impact {{
      margin: 0 0 12px;
      color: var(--ink-secondary);
      font-size: 14.5px;
    }}
    .witness-strip {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
      padding: 9px 12px;
      margin-bottom: 14px;
      background: var(--med-bg);
      border: 1px solid var(--med-bd);
      border-radius: 7px;
      color: var(--med-fg);
      font-size: 14px;
      font-variant-numeric: tabular-nums;
    }}
    .witness-strip.unsat {{
      background: var(--crit-bg);
      border-color: var(--crit-bd);
      color: var(--crit-fg);
    }}
    .witness-tag {{
      font-weight: 700;
      white-space: nowrap;
    }}
    .evidence-grid {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 0;
      background: var(--surface-muted);
      border-radius: 8px;
      overflow: hidden;
    }}
    @media (max-width: 820px) {{
      .evidence-grid {{ grid-template-columns: 1fr; }}
    }}
    .evidence-col {{
      padding: 14px 16px;
    }}
    .evidence-col + .evidence-col {{
      border-left: 1px solid var(--border);
    }}
    @media (max-width: 820px) {{
      .evidence-col + .evidence-col {{
        border-left: none;
        border-top: 1px solid var(--border);
      }}
    }}
    .evidence-head {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      margin-bottom: 8px;
    }}
    .loc {{ color: var(--ink-secondary); }}
    .norm-value {{
      font-size: 18px;
      font-weight: 650;
      font-variant-numeric: tabular-nums;
      margin-bottom: 4px;
    }}
    .symbol-line {{
      color: var(--ink-muted);
      margin-bottom: 8px;
      min-height: 18px;
      word-break: break-all;
    }}
    pre.excerpt {{
      margin: 0;
      padding: 10px 12px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-word;
      font-size: 13.5px;
      line-height: 1.5;
    }}
    .evidence-note {{
      margin-top: 8px;
      font-size: 13.5px;
      color: var(--ink-muted);
    }}
    .patch-box {{
      margin-top: 14px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
    }}
    .section-label {{
      font-size: 14px;
      font-weight: 650;
      color: var(--ink-secondary);
      margin-bottom: 8px;
    }}
    .patch-row {{
      display: flex;
      flex-direction: column;
      gap: 3px;
      padding: 6px 0;
    }}
    .patch-row + .patch-row {{
      border-top: 1px dashed var(--border);
    }}
    .patch-meta {{
      display: flex;
      flex-wrap: wrap;
      gap: 12px;
      align-items: center;
    }}
    .patch-target {{
      font-size: 13.5px;
      font-weight: 600;
      color: var(--accent);
    }}
    .patch-auto {{
      font-size: 12.5px;
      font-weight: 600;
      color: #166534;
      background: #f0fdf4;
      border: 1px solid #bbf7d0;
      border-radius: 4px;
      padding: 1px 6px;
    }}
    .cond-line {{
      font-size: 13px;
      color: var(--ink-secondary);
      margin-bottom: 4px;
    }}
    .diff-details {{
      margin-top: 6px;
    }}
    .diff-details summary {{
      cursor: pointer;
      font-size: 13.5px;
      color: var(--accent);
      font-weight: 500;
      user-select: none;
    }}
    .diff-code {{
      margin: 6px 0 0;
      padding: 10px 12px;
      background: #18181b;
      color: #f4f4f5;
      border-radius: 6px;
      overflow-x: auto;
      font-family: "Cascadia Code", "JetBrains Mono", Consolas, ui-monospace, monospace;
      font-size: 13px;
      line-height: 1.5;
    }}
    .deadlock-panel {{
      background: var(--crit-bg);
      border: 1px solid var(--crit-bd);
      border-radius: 8px;
      padding: 14px 18px;
      margin-bottom: 20px;
    }}
    .deadlock-list {{
      margin: 6px 0 0;
      padding-left: 20px;
      color: var(--crit-fg);
      font-size: 14.5px;
    }}
    .export-btn.secondary {{
      background: var(--surface);
      color: var(--ink);
      border: 1px solid var(--border-strong);
    }}
    .export-btn.secondary:hover {{
      background: var(--surface-muted);
    }}
    .patch-action {{
      margin: 0;
      color: var(--ink);
      font-size: 14.5px;
    }}
    .empty-state {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 28px;
      text-align: center;
      color: var(--ink-secondary);
    }}
  </style>
</head>
<body>
  <main class="page">
    <header class="topbar">
      <h1>DriftRadar 跨介质矛盾证据报告</h1>
      <div class="top-actions">
        <div class="meta-strip">
          <span class="mono">{esc(report.generated_at)}</span>
          <span class="mono">v{esc(report.engine_version)}</span>
        </div>
        <button type="button" class="export-btn secondary" id="export-diff">导出 alignment.diff</button>
        <button type="button" class="export-btn" id="export-invariants">导出 invariants.v1.json</button>
      </div>
    </header>

    <section class="kpi-grid" aria-label="扫描概览">
      <div class="kpi">
        <div class="kpi-label">扫描介质</div>
        <div class="kpi-value">{stats.get('artifacts_scanned', 0)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">抽取不变量</div>
        <div class="kpi-value">{stats.get('invariants_extracted', 0)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">跨介质矛盾</div>
        <div class="kpi-value">{stats.get('findings_total', 0)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">严重阻塞 (Critical)</div>
        <div class="kpi-value critical">{stats.get('critical', 0)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Z3 SMT 证实</div>
        <div class="kpi-value">{stats.get('smt_verified', 0)}</div>
      </div>
    </section>

    {deadlocks_html}

    <section class="matrix-strip" aria-label="冲突介质分布">
      <span class="matrix-label">冲突分布</span>
      {matrix_chips}
    </section>

    <h2 class="section-title">扫描介质清单</h2>
    <table class="inventory">
      <thead>
        <tr>
          <th>介质类型</th>
          <th>文件路径</th>
          <th class="num">不变量数</th>
          <th>声明版本</th>
          <th>生效日期</th>
        </tr>
      </thead>
      <tbody>
        {artifact_rows}
      </tbody>
    </table>

    <div class="toolbar">
      <h2 class="section-title" style="margin: 0;">并排冲突证据明细</h2>
      <div class="controls-row">
        <div class="filter-group" id="sev-filters">
          <button type="button" class="filter-btn active" data-filter="all">全部 ({stats.get('findings_total', 0)})</button>
          <button type="button" class="filter-btn" data-filter="critical">Critical ({stats.get('critical', 0)})</button>
          <button type="button" class="filter-btn" data-filter="high">High ({stats.get('high', 0)})</button>
          <button type="button" class="filter-btn" data-filter="medium">Medium ({stats.get('medium', 0)})</button>
        </div>
        <select class="type-select" id="type-filter" aria-label="按冲突类型筛选">
          <option value="all">全部冲突类型</option>
          <option value="value_conflict">数值阈值冲突</option>
          <option value="polarity_conflict">极性/方向冲突</option>
          <option value="unit_basis_conflict">单位/口径冲突</option>
          <option value="version_drift">版本过期冲突</option>
        </select>
        <input type="search" class="search-input" id="search-box" placeholder="按概念、文件或见证值筛选" aria-label="按概念或文件筛选">
      </div>
    </div>

    <section id="findings-list">
      {findings_html}
    </section>
  </main>

  <script id="invariants-manifest" type="application/json">{manifest_json}</script>
  <script id="combined-diff" type="application/json">{combined_diff_json}</script>
  <script>
    (function () {{
      let activeSev = 'all';
      const buttons = document.querySelectorAll('#sev-filters .filter-btn');
      const typeSelect = document.getElementById('type-filter');
      const searchBox = document.getElementById('search-box');
      const cards = document.querySelectorAll('#findings-list .finding');

      function applyFilters() {{
        const typeVal = typeSelect ? typeSelect.value : 'all';
        const q = (searchBox ? searchBox.value : '').trim().toLowerCase();
        cards.forEach(function (card) {{
          const okSev = activeSev === 'all' || card.getAttribute('data-severity') === activeSev;
          const okType = typeVal === 'all' || card.getAttribute('data-type') === typeVal;
          const okSearch = !q || (card.getAttribute('data-search') || '').indexOf(q) !== -1;
          card.style.display = (okSev && okType && okSearch) ? '' : 'none';
        }});
      }}

      buttons.forEach(function (btn) {{
        btn.addEventListener('click', function () {{
          buttons.forEach(function (b) {{ b.classList.remove('active'); }});
          btn.classList.add('active');
          activeSev = btn.getAttribute('data-filter') || 'all';
          applyFilters();
        }});
      }});

      if (typeSelect) typeSelect.addEventListener('change', applyFilters);
      if (searchBox) searchBox.addEventListener('input', applyFilters);

      const exportBtn = document.getElementById('export-invariants');
      if (exportBtn) {{
        exportBtn.addEventListener('click', function () {{
          const raw = document.getElementById('invariants-manifest').textContent || '{{}}';
          const blob = new Blob([JSON.stringify(JSON.parse(raw), null, 2) + '\\n'], {{ type: 'application/json' }});
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = 'invariants.v1.json';
          document.body.appendChild(a);
          a.click();
          a.remove();
          URL.revokeObjectURL(url);
        }});
      }}
      const exportDiffBtn = document.getElementById('export-diff');
      if (exportDiffBtn) {{
        exportDiffBtn.addEventListener('click', function () {{
          const raw = JSON.parse(document.getElementById('combined-diff').textContent || '""');
          const blob = new Blob([raw], {{ type: 'text/x-diff' }});
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = 'alignment.diff';
          document.body.appendChild(a);
          a.click();
          a.remove();
          URL.revokeObjectURL(url);
        }});
      }}
    }})();
  </script>
</body>
</html>
"""


def write_html_report(report: ScanReport, out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_html_report(report), encoding="utf-8")
    return out_path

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
from drift_radar.models import AtomicInvariant, ConflictType, ContradictionFinding, MediumType, ScanReport, Severity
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
        f"扫描文件 {report.stats.get('artifacts_scanned', 0)} 个  |  "
        f"抽取不变量 {report.stats.get('invariants_extracted', 0)} 条  |  "
        f"{len({f.concept_key for f in report.findings})} 个概念涉及 {len(report.findings)} 对冲突  "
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


_UI_DIR = Path(__file__).with_name("report_ui")
_RISK = {Severity.CRITICAL: "严重", Severity.HIGH: "高", Severity.MEDIUM: "中", Severity.LOW: "低"}


def _inline_json(value: object) -> str:
    # Even untrusted code excerpts must stay inside the inert JSON element.
    return json.dumps(value, ensure_ascii=False, allow_nan=False).replace("<", "\\u003c")


def _probe_data(finding: ContradictionFinding) -> str:
    """A simple value comparison only, never simulate unrelated units or cohorts."""
    a, b = finding.left, finding.right
    qa, qb = a.quantity, b.quantity
    ops = {"<", "<=", ">", ">=", "==", "!="}
    if (finding.conflict_type != ConflictType.VALUE_CONFLICT or finding.witness_value is None
            or a.concept_key != b.concept_key or a.scope != b.scope or a.conditions or b.conditions
            or (qa.dimension, qa.canonical_unit, qa.basis, qa.polarity) !=
               (qb.dimension, qb.canonical_unit, qb.basis, qb.polarity)
            or any(q.operator.value not in ops or q.value is None for q in (qa, qb))):
        return ""
    unit = {"cny": "元", "calendar_day": "自然日", "count": "次", "percent": "%",
            "minute": "分钟", "second": "秒"}.get(qa.canonical_unit, qa.canonical_unit)
    return html.escape(_inline_json({"input": finding.witness_value, "unit": unit,
                                    "rules": [[q.operator.value, q.value] for q in (qa, qb)]}))


def _source_html(inv: AtomicInvariant) -> str:
    src = inv.source
    esc = html.escape
    notes = [inv.notes, src.symbol]
    if src.last_author:
        notes.extend([f"@{src.last_author}", src.last_modified_date])
        if src.stale_days is not None:
            notes.append(f"距上次修改 {src.stale_days} 天")
    scope = inv.condition_display() if inv.conditions else ""
    if inv.scope != "global":
        scope = f"{inv.scope} {scope}".strip()
    side_notes = "".join(f"<span>{esc(note)}</span>" for note in notes if note)
    return f"""<section class="source">
      <div class="medium">{esc(MEDIUM_LABELS[src.medium].split()[0])}<span>{esc(inv.id)}</span></div>
      <strong class="value">{esc(inv.quantity.display_compact())}</strong>
      <div class="loc">{esc(src.location_label)}</div>
      {f'<p>适用条件　{esc(scope)}</p>' if scope else ''}
      <pre><code>{esc(src.excerpt)}</code></pre>
      <div class="notes">{side_notes}</div></section>"""


_REVIEW = {
    "boolean": "确认限制条件适用于所有订单，并核对工具的默认开关。",
    "percent": "费率和税标相同也要核对计费函数的基数及实算金额。",
    "version": "版本字段更新后，另核对生效日期和文件中的历史说明。",
    "currency": "金额一致只说明阈值相符。审批权限与实际执行权限需分别确认。",
}


def _finding_html(f: ContradictionFinding) -> str:
    esc = html.escape
    patches = []
    for p in f.patch_suggestions:
        preview = (f'<details><summary>查看差异</summary><pre>{esc(p.unified_diff)}</pre></details>'
                   if p.unified_diff else "")
        patches.append(f"""<div class="change"><b>{esc(p.target_path)}:{p.line_start}</b>
          <span>{'候选修改' if p.auto_applicable else '人工复核'}</span>
          <p>{esc(p.proposed_action)}</p>{preview}</div>""")
    if any(p.auto_applicable for p in f.patch_suggestions):
        review = _REVIEW.get(f.left.quantity.dimension)
        if review:
            patches.insert(0, f'<p class="caution">{review}</p>')
    suggestions = (f'<details class="fix"><summary>修改建议　{len(f.patch_suggestions)}</summary>{"".join(patches)}</details>'
                   if patches else "")
    pair = f"{f.id}　{f.left.source.location_label} ↔ {f.right.source.location_label}"
    reference = (f'<div class="baseline"><b>参考规则</b><span>{esc(f.canonical_reference)}</span></div>'
                 if f.canonical_reference else "")
    witness = ""
    if f.witness_summary:
        witness = f'<div class="witness">{esc(f.witness_summary.replace("左端", "甲侧").replace("右端", "乙侧"))}</div>'
        if f.left.quantity.dimension == "duration" and {
            f.left.quantity.canonical_unit, f.right.quantity.canonical_unit
        } == {"business_day", "calendar_day"}:
            witness += '<p class="caution">工作日按近似值比较。实际到期日还要核对起算日和节假日历。</p>'
    return f"""<article class="finding" data-id="{esc(f.id)}" data-key="{esc(f.concept_key)}"
        data-title="{esc(f.concept_label)}" data-pair="{esc(pair)}" data-probe="{_probe_data(f)}"
        data-type="{esc(f.conflict_type.value)}" data-severity="{esc(f.severity.value)}">
      <header class="case-head"><h2>{esc(f.concept_label)}</h2>
        <span class="risk {f.severity.value}">{_RISK[f.severity]}</span>
        <span>{esc(CONFLICT_LABELS[f.conflict_type])}</span><span class="print-id">{esc(f.id)}</span>
        <span>{'Z3 验证' if f.smt_verified else esc(f.solver_backend)}</span></header>
      {witness}
      <div class="sources">{_source_html(f.left)}{_source_html(f.right)}</div>
      {reference}
      <details class="explain"><summary>判定依据与潜在影响</summary>
        <p class="mono">{esc(f.concept_key)}</p><p>{esc(f.summary)}</p><p>{esc(f.impact)}</p>
      </details>
      {suggestions}
    </article>"""


def render_html_report(report: ScanReport) -> str:
    """Render a portable report with the full pair evidence available without scripts."""
    esc = html.escape
    findings = report.findings
    groups: dict[str, list[ContradictionFinding]] = {}
    for f in findings:
        groups.setdefault(f.concept_key, []).append(f)
    group_buttons = []
    for key, rows in groups.items():
        names = {rule.id or rule.source.location_label for row in rows for rule in (row.left, row.right)}
        group_buttons.append(f"""<button class="group" data-key="{esc(key)}" type="button">
          <strong>{esc(rows[0].concept_label)}</strong><span>{len(names)} 条关联规则</span>
          <b>{len(rows)} 对</b></button>""")
    counts = Counter(f.severity for f in findings)
    severity_options = "".join(f'<option value="{k.value}">{v}（{counts[k]}）</option>'
                               for k, v in _RISK.items() if counts[k])
    kinds = Counter(f.conflict_type for f in findings)
    type_options = "".join(f'<option value="{k.value}">{esc(v)}（{kinds[k]}）</option>'
                           for k, v in CONFLICT_LABELS.items() if kinds[k])
    pairs = Counter(tuple(sorted((MEDIUM_LABELS[f.left.source.medium].split()[0],
                                  MEDIUM_LABELS[f.right.source.medium].split()[0]))) for f in findings)
    matrix = "".join(f'<span>{esc(a)} × {esc(b)}　{n}</span>' for (a, b), n in pairs.most_common())
    inventory = "".join(f"""<tr><td>{esc(MEDIUM_LABELS[a.medium].split()[0])}</td>
        <td class="mono">{esc(a.path)}</td><td data-label="不变量数">{a.invariant_count}</td>
        <td data-label="声明版本">{esc(a.doc_version or '—')}</td>
        <td data-label="生效日期">{esc(a.effective_date or '—')}</td></tr>""" for a in report.artifacts)
    warnings = "".join(f'<li>{esc(w)}</li>' for w in report.warnings)
    deadlocks = "".join(f'<li>{esc(str(d.get("summary", "")))}</li>' for d in report.deadlocks)
    notices = ""
    if warnings or deadlocks or report.expired_suppressions:
        labels = (("扫描警告", report.warnings), ("联合约束无解", report.deadlocks), ("过期豁免", report.expired_suppressions))
        notice_text = "　".join(f"{label} {len(items)}" for label, items in labels if items)
        notices = f"""<details class="notice" {'open' if warnings else ''}>
          <summary>{notice_text}</summary>
          <ul>{warnings}{deadlocks}</ul></details>"""
    articles = "".join(_finding_html(f) for f in findings)
    manifest = _inline_json(build_invariants_manifest(report))
    patch = build_combined_unified_diff(report)
    clean = ('未检出活跃冲突，请核对扫描警告与覆盖范围。' if report.warnings or not report.invariants
             else '本次扫描没有活跃冲突。')
    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>DriftRadar 跨介质矛盾证据报告</title>
<style>{(_UI_DIR / 'review.css').read_text(encoding='utf8')}</style></head>
<body><main>
<header class="bar">
  <div class="brand"><svg aria-hidden="true" width="36" height="36" viewBox="0 0 36 36" fill="none">
    <circle cx="18" cy="18" r="16" stroke="currentColor" stroke-width="2"/>
    <circle cx="18" cy="18" r="9" stroke="currentColor" stroke-width="2"/>
    <path d="M18 18V2a16 16 0 0 1 15 11Z" fill="currentColor"/><circle cx="12" cy="25" r="3" fill="#f28841"/>
  </svg>DriftRadar</div>
  <div class="actions enhanced"><button id="theme" type="button">深色</button>
  <button id="export-invariants" type="button">导出全部规则</button>
  <button id="export-diff" type="button" {'disabled' if not patch.strip() else ''}>{'导出合并补丁' if patch.strip() else '无可导出补丁'}</button></div>
</header>
<div class="intro"><h1>规则对照</h1><a href="#evidence"><b>{len(groups)}</b> 个概念　<b>{len(findings)}</b> 对冲突</a>
  <a href="#files" id="inspect">{len(report.artifacts)} 个文件　{len(report.invariants)} 条规则</a></div>
{notices}
<section id="evidence" aria-label="冲突复核">
  <div id="filters" class="enhanced">
    <input id="search-box" type="search" placeholder="查找编号、文件、原文或数值" aria-label="搜索证据">
    <select id="severity" aria-label="筛选严重度"><option value="all">全部严重度</option>{severity_options}</select>
    <select id="type-filter" aria-label="筛选冲突类型"><option value="all">全部冲突类型</option>{type_options}</select>
    <span id="total" role="status"></span><button class="reset" type="button">重置筛选</button></div>
  <div class="workspace">
    <nav aria-label="业务概念" class="enhanced"><div class="groups">{''.join(group_buttons)}</div>
      <select id="small-group" aria-label="切换业务概念"></select>
    </nav>
    <div class="read"><div id="pager" class="enhanced">
      <select id="pair" aria-label="按编号和来源选择冲突对"></select>
      <div class="step"><button id="prev" type="button" aria-label="上一对">←</button>
        <span id="position" aria-live="polite"></span><button id="next" type="button" aria-label="下一对">→</button></div>
    </div>
    <div id="empty" hidden><h2>没有符合筛选条件的冲突对</h2><button class="reset" type="button">显示全部</button></div>
    <div id="findings-list">{articles or f'<p>{clean}</p>'}</div></div>
  </div>
</section>
<details id="files"><summary>文件清单与扫描范围　{len(report.artifacts)}</summary>
  <p>{esc(report.generated_at)}　版本 {esc(report.engine_version)}　Z3 验证 {sum(f.smt_verified for f in findings)} 对　已豁免 {len(report.suppressed_findings)} 对</p>
  <div class="matrix">{matrix}</div>
  <table><thead><tr><th>介质</th><th>文件</th><th>不变量数</th><th>声明版本</th><th>生效日期</th></tr></thead>
    <tbody>{inventory}</tbody></table></details>
</main>
<script type="application/json" id="invariants-manifest">{manifest}</script>
<script type="application/json" id="combined-diff">{_inline_json(patch)}</script>
<script>{(_UI_DIR / 'review.js').read_text(encoding='utf8')}</script></body></html>
"""



def write_html_report(report: ScanReport, out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_html_report(report), encoding="utf-8")
    return out_path

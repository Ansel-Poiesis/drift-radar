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
from drift_radar.redaction import redact_diff, redact_secrets, redact_structure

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
_UNIT_CN = {
    "cny": "元",
    "usd": "USD",
    "eur": "EUR",
    "gbp": "GBP",
    "hkd": "HKD",
    "jpy": "JPY",
    "calendar_day": "自然日",
    "business_day": "工作日",
    "count": "次",
    "percent": "%",
    "bps": "bps",
    "minute": "分钟",
    "second": "秒",
    "req_per_sec": "req/s",
    "req_per_min": "req/min",
    "byte": "B",
    "kb": "KB",
    "mb": "MB",
    "gb": "GB",
}


def _inline_json(value: object) -> str:
    # Even untrusted code excerpts must stay inside the inert JSON element.
    return (
        json.dumps(value, ensure_ascii=False, allow_nan=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def _optical_display(text: str) -> str:
    return (
        text.replace("<=", "≤")
        .replace(">=", "≥")
        .replace("!=", "≠")
        .replace("元 (CNY)", "元")
        .replace("允许 (ALLOW)", "允许")
        .replace("禁止 (FORBID)", "禁止")
    )


def _short_loc(path: str, line_start: int, line_end: int) -> str:
    base = Path(path.replace("\\", "/")).name or path
    if line_end > line_start:
        return f"{base}:{line_start}-{line_end}"
    return f"{base}:{line_start}"


def _probe_data(finding: ContradictionFinding) -> str:
    """Build interactive trial payload supporting numeric bounds, intervals, multi-dim context, boolean, and cross-unit notes."""
    a, b = finding.left, finding.right
    qa, qb = a.quantity, b.quantity

    ctx_items: list[str] = []
    if finding.witness_context:
        for k, v in sorted(finding.witness_context.items()):
            ctx_items.append(f"{k}={v}")
    else:
        for side_lbl, inv in (("甲侧条件", a), ("乙侧条件", b)):
            cond_txt = inv.condition_display()
            if cond_txt:
                ctx_items.append(f"{side_lbl}：{cond_txt}")
    if a.scope != "global":
        ctx_items.append(f"作用域：{a.scope}")

    # Boolean polarity probe
    if qa.dimension == "boolean" and qb.dimension == "boolean":
        payload = {
            "mode": "boolean",
            "context": ctx_items,
            "rules": [{"op": qa.operator.value}, {"op": qb.operator.value}],
            "note": "两处介质对同一业务动作给出了相反的允许/禁止裁决。",
        }
        return html.escape(_inline_json(payload))

    ops = {"<", "<=", ">", ">=", "==", "!=", "between"}
    if (
        a.concept_key != b.concept_key
        or qa.dimension != qb.dimension
        or qa.dimension == "version"
        or any(q.operator.value not in ops for q in (qa, qb))
    ):
        return ""

    # Determine comparable values and cross-unit / tax-basis notes
    cross_notes: list[str] = []
    use_comparable = False
    if qa.canonical_unit != qb.canonical_unit:
        if {qa.canonical_unit, qb.canonical_unit} == {"business_day", "calendar_day"}:
            use_comparable = True
            cross_notes.append("工作日已按自然日近似折算（1 工作日 ≈ 1.4 自然日），实际边界需核对节假日历。")
        elif qa.comparable_value is not None and qb.comparable_value is not None and qa.dimension in {"duration", "size", "rate"}:
            use_comparable = True
            cross_notes.append(f"跨单位已统一折算比对（{_UNIT_CN.get(qa.canonical_unit, qa.canonical_unit)} vs {_UNIT_CN.get(qb.canonical_unit, qb.canonical_unit)}）。")
        else:
            return ""
    if qa.basis != qb.basis and (qa.basis or qb.basis):
        cross_notes.append("两处规则含税/不含税口径不同，数值相等并不代表实算金额一致。")
    if qa.polarity != qb.polarity and (qa.polarity or qb.polarity):
        cross_notes.append("两处规则时间极性（提前/延后）不同，请核对起算基准。")

    rules = []
    for q in (qa, qb):
        val = q.comparable_value if (use_comparable and q.comparable_value is not None) else q.value
        if val is None:
            return ""
        rule_entry: dict[str, object] = {"op": q.operator.value, "val": float(val)}
        if q.operator.value == "between":
            hi = q.comparable_upper if (use_comparable and q.comparable_upper is not None) else q.upper_value
            if hi is None:
                return ""
            rule_entry["upper"] = float(hi)
            rule_entry["lower_inc"] = bool(q.lower_inclusive)
            rule_entry["upper_inc"] = bool(q.upper_inclusive)
        rules.append(rule_entry)

    witness_val = finding.witness_value
    if witness_val is None:
        witness_val = float(rules[0]["val"])  # type: ignore[arg-type]

    unit_key = "calendar_day" if (use_comparable and qa.dimension == "duration") else qa.canonical_unit
    unit = _UNIT_CN.get(unit_key, unit_key)
    payload = {
        "mode": "numeric",
        "input": float(witness_val),
        "unit": unit,
        "rules": rules,
        "context": ctx_items,
        "note": " ".join(cross_notes),
    }
    return html.escape(_inline_json(payload))


def _source_html(inv: AtomicInvariant) -> str:
    src = inv.source
    esc = html.escape
    notes = [redact_secrets(inv.notes or ""), src.symbol or ""]
    if src.last_author:
        notes.extend([f"@{src.last_author}", src.last_modified_date or ""])
        if src.stale_days is not None:
            notes.append(f"距上次修改 {src.stale_days} 天")
    scope = inv.condition_display() if inv.conditions else ""
    if inv.scope != "global":
        scope = f"{inv.scope} {scope}".strip()
    side_notes = "".join(f"<span>{esc(note)}</span>" for note in notes if note)
    excerpt_safe = redact_secrets(src.excerpt)
    val_display = _optical_display(inv.quantity.display_compact())
    return f"""<section class="source">
      <div class="medium">{esc(MEDIUM_LABELS[src.medium].split()[0])}<span>{esc(inv.id)}</span></div>
      <strong class="value">{esc(val_display)}</strong>
      <div class="loc">{esc(src.location_label)}</div>
      {f'<p>适用条件　{esc(scope)}</p>' if scope else ''}
      <pre><code>{esc(excerpt_safe)}</code></pre>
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
        status_tag = ""
        if p.verification_status == "syntax_ok":
            status_tag = '<span class="tag tag-ok">语法通过</span>'
        elif p.verification_status:
            status_tag = f'<span class="tag tag-high">{esc(p.verification_status)}</span>'
        clean_diff = redact_diff(p.unified_diff).replace("\r\n", "\n").replace("\r", "\n") if p.unified_diff else ""
        preview = (
            f'<div class="diff-slot"><pre class="raw-diff">{esc(clean_diff)}</pre></div>'
            if clean_diff
            else ""
        )
        patches.append(
            f"""<div class="change"><b>{esc(p.target_path)}:{p.line_start}</b>
          <span class="tag">{'候选修改' if p.auto_applicable else '人工复核'}</span>{status_tag}
          <p>{esc(_optical_display(redact_secrets(p.proposed_action)))}</p>{preview}</div>"""
        )
    if any(p.auto_applicable for p in f.patch_suggestions):
        review = _REVIEW.get(f.left.quantity.dimension)
        if review:
            patches.insert(0, f'<p class="caution">{review}</p>')
    suggestions = (
        f'<details class="fix"><summary>修改建议　{len(f.patch_suggestions)}</summary>{"".join(patches)}</details>'
        if patches
        else ""
    )
    pair = f"{f.id}　{f.left.source.location_label} ↔ {f.right.source.location_label}"
    pair_short = (
        f"{f.id}　{_short_loc(f.left.source.path, f.left.source.line_start, f.left.source.line_end)}"
        f" ↔ {_short_loc(f.right.source.path, f.right.source.line_start, f.right.source.line_end)}"
    )
    reference = (
        f'<div class="baseline"><b>参考规则</b><span>{esc(_optical_display(redact_secrets(f.canonical_reference)))}</span></div>'
        if f.canonical_reference
        else ""
    )
    witness = ""
    if f.witness_summary:
        w_clean = _optical_display(redact_secrets(f.witness_summary)).replace("左端", "甲侧").replace("右端", "乙侧")
        witness = f'<div class="witness">{esc(w_clean)}</div>'
        if f.left.quantity.dimension == "duration" and {
            f.left.quantity.canonical_unit,
            f.right.quantity.canonical_unit,
        } == {"business_day", "calendar_day"}:
            witness += '<p class="caution">工作日按近似值比较。实际到期日还要核对起算日和节假日历。</p>'
    return f"""<article class="finding" data-id="{esc(f.id)}" data-key="{esc(f.concept_key)}"
        data-title="{esc(f.concept_label)}" data-pair="{esc(pair)}" data-pair-short="{esc(pair_short)}"
        data-left-path="{esc(f.left.source.path)}" data-right-path="{esc(f.right.source.path)}"
        data-probe="{_probe_data(f)}"
        data-type="{esc(f.conflict_type.value)}" data-severity="{esc(f.severity.value)}">
      <header class="case-head"><h2>{esc(f.concept_label)}</h2>
        <span class="risk {f.severity.value}">{_RISK[f.severity]}</span>
        <span>{esc(CONFLICT_LABELS[f.conflict_type])}</span><span class="print-id">{esc(f.id)}</span>
        <span>{'Z3 验证' if f.smt_verified else esc(f.solver_backend)}</span></header>
      {witness}
      <div class="sources">{_source_html(f.left)}{_source_html(f.right)}</div>
      {reference}
      <details class="explain"><summary>判定依据与潜在影响</summary>
        <p class="mono">{esc(f.concept_key)}</p><p>{esc(_optical_display(redact_secrets(f.summary)))}</p><p>{esc(redact_secrets(f.impact))}</p>
      </details>
      {suggestions}
    </article>"""


def _clean_state_html(report: ScanReport) -> str:
    """Render an emerald Pass Certificate for verified 0-drift scans, or a cautious coverage notice if warnings/empty."""
    esc = html.escape
    if report.warnings or not report.invariants:
        return (
            '<div class="pass-cert is-caution">'
            '<div class="pass-cert-head">'
            '<span class="pass-cert-mark" aria-hidden="true">'
            '<svg width="24" height="24" viewBox="0 0 24 24" fill="none"><path d="M12 4L21 20H3L12 4Z" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/><path d="M12 10V14" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><circle cx="12" cy="17.2" r="1.1" fill="currentColor"/></svg>'
            '</span>'
            '<div><h2 class="pass-cert-title">未检出活跃冲突，请核对扫描警告与覆盖范围。</h2></div>'
            '</div>'
            '<p>当前扫描存在解析警告或尚未抽取到有效不变量，请展开上方通知及下方文件清单核查覆盖范围。</p>'
            '</div>'
        )

    by_concept: dict[str, list[AtomicInvariant]] = {}
    for inv in report.invariants:
        by_concept.setdefault(inv.concept_key, []).append(inv)

    rows_html = []
    for ck, invs in sorted(by_concept.items()):
        label = invs[0].concept_label
        vals = sorted({_optical_display(i.quantity.display_compact()) for i in invs})
        meds = sorted({MEDIUM_LABELS[i.source.medium].split()[0] for i in invs})
        files = sorted({Path(i.source.path.replace("\\", "/")).name for i in invs})
        rows_html.append(
            f'<tr>'
            f'<td data-label="业务概念"><strong>{esc(label)}</strong></td>'
            f'<td data-label="对齐基线" class="mono">{esc(" / ".join(vals))}</td>'
            f'<td data-label="覆盖介质">{esc("、".join(meds))}</td>'
            f'<td data-label="核验文件" class="mono">{esc("、".join(files))}</td>'
            f'</tr>'
        )

    return (
        '<section class="pass-cert" aria-label="全介质对齐通过凭证">'
        '<div class="pass-cert-head">'
        '<span class="pass-cert-mark" aria-hidden="true">'
        '<svg width="24" height="24" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="9.5" stroke="currentColor" stroke-width="2"/><path d="M7.5 12.2L10.6 15.2L16.8 9" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>'
        '</span>'
        '<div><h2 class="pass-cert-title">全介质对齐通过凭证</h2></div>'
        '</div>'
        f'<div class="pass-cert-metrics">'
        f'<span>已扫描 <strong>{len(report.artifacts)}</strong> 个文件</span>'
        f'<span>已核验 <strong>{len(report.invariants)}</strong> 条不变量</span>'
        f'<span>对齐概念 <strong>{len(by_concept)}</strong> 项</span>'
        f'<span>活跃漂移 <strong>0</strong> 处</span>'
        f'</div>'
        '<div class="baseline-table-wrap">'
        '<table><thead><tr><th>业务概念</th><th>对齐基线</th><th>覆盖介质</th><th>核验文件</th></tr></thead>'
        f'<tbody>{"".join(rows_html)}</tbody></table>'
        '</div>'
        '</section>'
    )


def render_html_report(report: ScanReport) -> str:
    """Render a portable zero-CDN offline report with Topology 2.0, Star Ruler, and 3-state review workflow."""
    esc = html.escape
    findings = report.findings
    groups: dict[str, list[ContradictionFinding]] = {}
    for f in findings:
        groups.setdefault(f.concept_key, []).append(f)

    group_buttons = []
    for key, rows in groups.items():
        names = {rule.id or rule.source.location_label for row in rows for rule in (row.left, row.right)}
        group_buttons.append(
            f"""<button class="group" data-key="{esc(key)}" type="button">
          <strong>{esc(rows[0].concept_label)}</strong><span>{len(names)} 条关联规则</span>
          <b>{len(rows)} 对</b></button>"""
        )

    counts = Counter(f.severity for f in findings)
    severity_options = "".join(
        f'<option value="{k.value}">{v}（{counts[k]}）</option>' for k, v in _RISK.items() if counts[k]
    )
    kinds = Counter(f.conflict_type for f in findings)
    type_options = "".join(
        f'<option value="{k.value}">{esc(v)}（{kinds[k]}）</option>' for k, v in CONFLICT_LABELS.items() if kinds[k]
    )
    pairs = Counter(
        tuple(
            sorted(
                (
                    MEDIUM_LABELS[f.left.source.medium].split()[0],
                    MEDIUM_LABELS[f.right.source.medium].split()[0],
                )
            )
        )
        for f in findings
    )
    matrix = "".join(f"<span>{esc(a)} × {esc(b)}　{n}</span>" for (a, b), n in pairs.most_common())
    inventory = "".join(
        f"""<tr><td>{esc(MEDIUM_LABELS[a.medium].split()[0])}</td>
        <td class="mono">{esc(a.path)}</td><td data-label="不变量数">{a.invariant_count}</td>
        <td data-label="声明版本">{esc(a.doc_version or '—')}</td>
        <td data-label="生效日期">{esc(a.effective_date or '—')}</td></tr>"""
        for a in report.artifacts
    )

    # Fix P0-3: Render warnings, deadlocks, AND every expired_suppressions entry with full details!
    warnings_li = "".join(f"<li><b>扫描警告</b>　{esc(redact_secrets(w))}</li>" for w in report.warnings)
    deadlocks_li = "".join(
        f'<li><b>联合约束无解</b>　{esc(redact_secrets(str(d.get("summary", ""))))}</li>' for d in report.deadlocks
    )
    expired_li = "".join(
        f'<li><b>过期豁免</b>　{esc(str(e.get("id", "")))}　概念 <span class="mono">{esc(str(e.get("concept_key", "")))}</span>'
        f'　文件 <span class="mono">{esc(str(e.get("path") or "*"))}</span>'
        f'　到期日 {esc(str(e.get("expires") or "已过期"))}'
        f'　原因：{esc(redact_secrets(str(e.get("reason") or "未说明")))}</li>'
        for e in report.expired_suppressions
    )

    notices = ""
    if warnings_li or deadlocks_li or expired_li:
        labels = (
            ("扫描警告", report.warnings),
            ("联合约束无解", report.deadlocks),
            ("过期豁免", report.expired_suppressions),
        )
        notice_text = "　".join(f"{label} {len(items)}" for label, items in labels if items)
        notices = f"""<details class="notice" {'open' if report.warnings else ''}>
          <summary>{notice_text}</summary>
          <ul>{warnings_li}{deadlocks_li}{expired_li}</ul></details>"""

    articles = "".join(_finding_html(f) for f in findings)
    manifest = _inline_json(redact_structure(build_invariants_manifest(report)))
    patch = redact_diff(build_combined_unified_diff(report))

    # Structured redacted payload powering Topology 2.0, Concept Star Ruler, PR Comment & Ignore YAML exports
    report_payload = redact_structure(
        {
            "project_root": report.project_root,
            "generated_at": report.generated_at,
            "engine_version": report.engine_version,
            "stats": report.stats,
            "artifacts": [
                {"path": a.path, "medium": a.medium.value, "invariant_count": a.invariant_count}
                for a in report.artifacts
            ],
            "concept_clusters": report.concept_clusters,
            "findings": [
                {
                    "id": f.id,
                    "severity": f.severity.value,
                    "conflict_type": f.conflict_type.value,
                    "concept_key": f.concept_key,
                    "concept_label": f.concept_label,
                    "left": {
                        "source": {
                            "path": f.left.source.path,
                            "medium": f.left.source.medium.value,
                            "location_label": f.left.source.location_label,
                        },
                        "display": _optical_display(f.left.quantity.display_compact()),
                    },
                    "right": {
                        "source": {
                            "path": f.right.source.path,
                            "medium": f.right.source.medium.value,
                            "location_label": f.right.source.location_label,
                        },
                        "display": _optical_display(f.right.quantity.display_compact()),
                    },
                }
                for f in findings
            ],
        }
    )

    tokens_css = (_UI_DIR / "tokens.css").read_text(encoding="utf8")
    review_css = (_UI_DIR / "review.css").read_text(encoding="utf8")
    topology_js = (_UI_DIR / "topology.js").read_text(encoding="utf8")
    review_js = (_UI_DIR / "review.js").read_text(encoding="utf8")
    clean_block = _clean_state_html(report) if not findings else ""

    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>DriftRadar 跨介质矛盾证据报告</title>
<style>{tokens_css}
{review_css}</style></head>
<body><main>
<header class="bar">
  <div class="brand-wrap">
    <div class="brand"><svg aria-hidden="true" width="30" height="30" viewBox="0 0 36 36" fill="none">
      <circle cx="18" cy="18" r="16" stroke="currentColor" stroke-width="2"/>
      <circle cx="18" cy="18" r="9" stroke="currentColor" stroke-width="2"/>
      <path d="M18 18V2a16 16 0 0 1 15 11Z" fill="currentColor"/><circle cx="12" cy="25" r="3" fill="#f28841"/>
    </svg>DriftRadar</div>
    <div class="intro">
      <h1>规则对照</h1>
      <a href="#evidence"><b>{len(groups)}</b> 概念　<b>{len(findings)}</b> 冲突</a>
      <a href="#files" id="inspect">{len(report.artifacts)} 文件　{len(report.invariants)} 规则</a>
      <span id="review-progress" class="enhanced"></span>
    </div>
  </div>
  <div class="actions enhanced">
    <div id="export-extras" class="export-extras">
      <button id="export-pr-md" type="button">导出 PR 评论</button>
      <button id="export-ignore-yaml" type="button">导出豁免草稿</button>
      <button id="export-invariants" type="button">导出全部规则</button>
    </div>
    <button id="mobile-export-toggle" class="export-toggle-btn btn-soft" type="button" aria-expanded="false">更多导出</button>
    <button id="export-diff" type="button" {'disabled' if not patch.strip() else ''}>{'导出合并补丁' if patch.strip() else '无可导出补丁'}</button>
    <button id="theme" type="button">深色</button>
  </div>
</header>
{notices}
<section id="evidence" aria-label="冲突复核">
  <div class="view-strip enhanced">
    <div class="view-tabs" role="tablist" aria-label="视图切换">
      <button id="view-evidence-btn" class="view-tab" type="button" aria-pressed="true">冲突对照</button>
      <button id="view-topo-btn" class="view-tab" type="button" aria-pressed="false">冲突拓扑</button>
    </div>
    <button id="mobile-filter-toggle" class="filter-toggle-btn btn-soft" type="button" aria-expanded="false">筛选</button>
  </div>
  <section id="topo-panel" class="enhanced" aria-label="跨介质冲突拓扑图" hidden>
    <div id="topo-graph-wrap"></div>
  </section>
  <div id="evidence-main">
    <div id="topo-filter-slot" hidden></div>
    <div id="filters" class="enhanced">
      <input id="search-box" type="search" placeholder="查找编号、文件、原文或数值" aria-label="搜索证据">
      <select id="severity" aria-label="筛选严重度"><option value="all">全部严重度</option>{severity_options}</select>
      <select id="type-filter" aria-label="筛选冲突类型"><option value="all">全部冲突类型</option>{type_options}</select>
      <span id="total" role="status"></span><button class="reset" type="button">重置筛选</button>
    </div>
    <div class="workspace">
      <nav aria-label="业务概念" class="enhanced"><div class="groups">{''.join(group_buttons)}</div>
        <select id="small-group" aria-label="切换业务概念"></select>
      </nav>
      <div class="read">
        <div id="star-ruler-slot" class="enhanced" hidden></div>
        <div id="pager" class="enhanced">
          <select id="pair" aria-label="按编号和来源选择冲突对"></select>
          <div class="step"><button id="prev" type="button" aria-label="上一对">←</button>
            <span id="position" aria-live="polite"></span><button id="next" type="button" aria-label="下一对">→</button></div>
        </div>
        <div id="empty" hidden><h2>没有符合筛选条件的冲突对</h2><button class="reset" type="button">显示全部</button></div>
        <div id="findings-list">{articles or clean_block}</div>
      </div>
    </div>
  </div>
</section>
<details id="files"{' open' if not findings else ''}><summary>文件清单与扫描范围　{len(report.artifacts)}</summary>
  <p>{esc(report.generated_at)}　版本 {esc(report.engine_version)}　Z3 验证 {sum(f.smt_verified for f in findings)} 对　已豁免 {len(report.suppressed_findings)} 对</p>
  <div class="matrix">{matrix}</div>
  <table><thead><tr><th>介质</th><th>文件</th><th>不变量数</th><th>声明版本</th><th>生效日期</th></tr></thead>
    <tbody>{inventory}</tbody></table></details>
</main>
<script type="application/json" id="invariants-manifest">{manifest}</script>
<script type="application/json" id="combined-diff">{_inline_json(patch)}</script>
<script type="application/json" id="report-data">{_inline_json(report_payload)}</script>
<script>{topology_js}
{review_js}</script></body></html>
"""


def write_html_report(report: ScanReport, out_path: Path) -> Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_html_report(report), encoding="utf-8", newline="\n")
    return out_path

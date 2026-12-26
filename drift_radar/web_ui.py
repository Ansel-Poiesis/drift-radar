"""Zero-build interactive HTML/CSS/JS workbench served by `drift-radar serve`.

Designed to high editorial & tool-craft standards:
  - Warm paper canvas (#f5f6f2), sharp typographic hierarchy, tabular numerals, zero CDN links
  - No middot separators, no left accent stripes, no nested cards, no emoji icons
  - Signature interaction: live Z3 Counterexample Sandbox comparing every medium side-by-side
"""

from __future__ import annotations

import html
import json


def render_workbench_html(*, default_target: str, capabilities: dict[str, bool]) -> str:
    target_attr = html.escape(default_target, quote=True)
    caps_json = json.dumps(capabilities, ensure_ascii=False)
    cap_labels = [
        ("Z3 SMT", capabilities.get("z3_smt", False)),
        ("Tree-sitter", capabilities.get("tree_sitter", False)),
        ("SQL AST", capabilities.get("sqlglot", False)),
        ("Excel", capabilities.get("excel", False)),
        ("Word", capabilities.get("word", False)),
        ("PDF", capabilities.get("pdf", False)),
    ]
    cap_pills = "".join(
        f'<span class="cap-pill {"on" if ok else "off"}">{html.escape(name)}</span>'
        for name, ok in cap_labels
    )

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>DriftRadar 跨介质不变量工作台</title>
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%2317171a'/%3E%3Ccircle cx='16' cy='16' r='9' fill='none' stroke='%23f6f5f0' stroke-width='2.2'/%3E%3Ccircle cx='16' cy='16' r='3.5' fill='%23ef4444'/%3E%3C/svg%3E">
  <style>
    :root {{
      --bg: #f5f6f2;
      --surface: #ffffff;
      --surface-alt: #ecf2ef;
      --border: #d3dfd9;
      --border-strong: #b6c8bf;
      --ink: #192e2d;
      --ink-2: #46464f;
      --ink-3: #526666;
      --accent: #096654;
      --accent-soft: #e2f2e9;
      --crit-fg: #991b1b;
      --crit-bg: #fef2f2;
      --crit-bd: #fecaca;
      --high-fg: #9a3412;
      --high-bg: #fff7ed;
      --high-bd: #fed7aa;
      --ok-fg: #166534;
      --ok-bg: #f0fdf4;
      --ok-bd: #bbf7d0;
    }}
    * {{ box-sizing: border-box; min-width:0; scrollbar-width:none; }}
    *::-webkit-scrollbar {{ display:none; }}
    body {{ overflow-wrap:anywhere; }}
    .shell button,.shell .search-box {{ min-height:42px; max-width:100%; }}
    .shell button {{ white-space:nowrap; }}
    :focus-visible {{ outline:3px solid #d77719; outline-offset:3px; }}
    .shell .filter-bar .search-box {{ flex:1 1 225px; min-width:0; }}
    .shell .brand {{ flex-wrap:wrap; }}
    .shell summary {{ cursor:pointer; }}
    @media(max-width:820px) {{
      .shell table.data-table,.shell .data-table tbody,.shell .data-table tr {{ display:block;width:100%; }}
      .shell .data-table thead {{ display:none; }}
      .shell table.data-table td {{ display:grid;grid-template-columns:5rem minmax(0,1fr);gap:.5rem;
          white-space:normal;overflow-wrap:anywhere;text-align:left;border:0;padding:.35rem .15rem; }}
      .shell .data-table td::before {{ content:attr(data-label);font-family:"Microsoft YaHei UI",sans-serif;color:var(--ink-3); }}
      .shell .data-table tr {{ padding:.6rem 0;border-top:1px solid var(--border); }}
    }}
    .shell .mono,.shell pre {{ overflow-wrap:anywhere; white-space:pre-wrap; }}
    .shell .search-box,.shell .btn,.shell .target-input {{ border-radius:9px; }}
    @media(max-width:700px) {{
      body .shell {{ padding:1rem 4% 3rem; }}
      body .shell .kpi-grid {{ grid-template-columns:1fr 1fr;gap:6px; }}
      body .shell .kpi {{ padding:.6rem; }}
      .shell .filter-pills .pill-btn {{ padding:0 .52rem; }}
      .shell .target-input {{ min-width:0; }}
      .shell .nav-tabs .tab-btn {{ padding:0 .52rem; }}
    }}
    html, body {{
      margin: 0;
      padding: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: "Segoe UI", "PingFang SC", "Microsoft YaHei UI", -apple-system, sans-serif;
      font-size: 100%;
      line-height: 1.65;
      -webkit-font-smoothing: antialiased;
    }}
    .mono {{
      font-family: "Cascadia Code", "JetBrains Mono", Consolas, ui-monospace, monospace;
      font-size: 1rem;
    }}
    .num {{ font-variant-numeric: tabular-nums; }}
    .shell {{
      max-width: 1360px;
      margin: 0 auto;
      padding: 28px 28px 72px;
    }}
    .header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: baseline;
      gap: 16px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--border-strong);
      margin-bottom: 20px;
    }}
    .brand {{
      display: flex;
      align-items: baseline;
      gap: 12px;
    }}
    .brand h1 {{
      margin: 0;
      font-size: 24px;
      line-height: 1.2;
      font-weight: 650;
      letter-spacing: -0.015em;
    }}
    .version-tag {{
      font-size: 1rem;
      color: var(--ink-2);
      padding: 2px 8px;
      border-radius: 999px;
      background: var(--surface-alt);
      border: 1px solid var(--border);
    }}
    .cap-row {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }}
    .cap-pill {{
      font-size: 1rem;
      padding: 2px 8px;
      border-radius: 5px;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--ink-2);
    }}
    .cap-pill.on {{
      color: var(--ok-fg);
      background: var(--ok-bg);
      border-color: var(--ok-bd);
    }}
    .cap-pill.off {{
      color: var(--ink-3);
      background: var(--surface-alt);
    }}
    .scan-bar {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      margin-bottom: 16px;
    }}
    .target-input {{
      flex: 1 1 360px;
      min-width: 240px;
      height: 40px;
      padding: 0 12px;
      border: 1px solid var(--border-strong);
      border-radius: 7px;
      background: var(--surface);
      color: var(--ink);
      font-size: 1rem;
    }}
    .target-input:focus {{
      outline: 2px solid var(--accent);
      outline-offset: 1px;
    }}
    .toggle-label {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      height: 40px;
      padding: 0 12px;
      border: 1px solid var(--border);
      border-radius: 7px;
      background: var(--surface);
      font-size: 1rem;
      color: var(--ink-2);
      cursor: pointer;
      white-space: nowrap;
      user-select: none;
    }}
    .btn {{
      appearance: none;
      height: 40px;
      padding: 0 16px;
      border-radius: 7px;
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--ink);
      font-size: 1rem;
      font-weight: 550;
      cursor: pointer;
      white-space: nowrap;
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      transition: background-color 120ms ease, border-color 120ms ease;
    }}
    .btn:hover {{ background: var(--surface-alt); }}
    .btn:disabled {{ opacity: 0.55; cursor: not-allowed; }}
    .btn.primary {{
      background: var(--ink);
      color: #ffffff;
      border-color: var(--ink);
    }}
    .btn.primary:hover {{ background: #2d2d34; }}
    .btn.danger {{
      background: var(--crit-bg);
      color: var(--crit-fg);
      border-color: var(--crit-bd);
    }}
    .btn.small {{
      height: 32px;
      padding: 0 11px;
      font-size: 1rem;
    }}
    .drop-zone {{
      border: 1px dashed var(--border-strong);
      border-radius: 8px;
      background: var(--surface);
      padding: 12px 16px;
      margin-bottom: 18px;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      color: var(--ink-2);
      font-size: 1rem;
    }}
    .drop-zone.dragover {{
      border-color: var(--accent);
      background: var(--accent-soft);
      color: var(--ink);
    }}
    .status-toast {{
      display: none;
      padding: 10px 14px;
      border-radius: 7px;
      margin-bottom: 16px;
      font-size: 1rem;
      border: 1px solid var(--border);
      background: var(--surface);
    }}
    .status-toast.show {{ display: block; }}
    .status-toast.error {{
      background: var(--crit-bg);
      border-color: var(--crit-bd);
      color: var(--crit-fg);
    }}
    .status-toast.ok {{
      background: var(--ok-bg);
      border-color: var(--ok-bd);
      color: var(--ok-fg);
    }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(165px, 1fr));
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
      font-size: 1rem;
      color: var(--ink-2);
      margin-bottom: 4px;
    }}
    .kpi-value {{
      font-size: 28px;
      line-height: 1.15;
      font-weight: 650;
      font-variant-numeric: tabular-nums;
    }}
    .kpi-value.crit {{ color: var(--crit-fg); }}
    .kpi-value.ok {{ color: var(--ok-fg); }}
    .nav-tabs {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      border-bottom: 1px solid var(--border-strong);
      margin-bottom: 20px;
      padding-bottom: 10px;
    }}
    .tab-btn {{
      appearance: none;
      height: 36px;
      padding: 0 14px;
      border-radius: 6px;
      border: 1px solid transparent;
      background: transparent;
      color: var(--ink-2);
      font-size: 1rem;
      font-weight: 550;
      cursor: pointer;
      white-space: nowrap;
    }}
    .tab-btn:hover {{ background: var(--surface-alt); color: var(--ink); }}
    .tab-btn.active {{
      background: var(--ink);
      color: #ffffff;
    }}
    .tab-pane {{ display: none; }}
    .tab-pane.active {{ display: block; }}
    .alert-panel {{
      background: var(--crit-bg);
      border: 1px solid var(--crit-bd);
      border-radius: 8px;
      padding: 14px 18px;
      margin-bottom: 18px;
      color: var(--crit-fg);
    }}
    .alert-panel.warn {{
      background: var(--high-bg);
      border-color: var(--high-bd);
      color: var(--high-fg);
    }}
    .alert-title {{
      font-weight: 650;
      margin-bottom: 6px;
    }}
    .alert-list {{
      margin: 0;
      padding-left: 18px;
      font-size: 1rem;
    }}
    .filter-bar {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      margin-bottom: 16px;
    }}
    .filter-pills {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }}
    .pill-btn {{
      height: 34px;
      padding: 0 12px;
      border-radius: 6px;
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--ink-2);
      font-size: 1rem;
      cursor: pointer;
      white-space: nowrap;
    }}
    .pill-btn.active {{
      background: var(--ink);
      color: #ffffff;
      border-color: var(--ink);
    }}
    .search-box {{
      height: 34px;
      min-width: 220px;
      padding: 0 10px;
      border: 1px solid var(--border-strong);
      border-radius: 6px;
      background: var(--surface);
      font-size: 1rem;
    }}
    .finding {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 18px 20px;
      margin-bottom: 14px;
    }}
    .finding-top {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-start;
      gap: 10px;
      margin-bottom: 10px;
    }}
    .finding-head {{
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
    }}
    .finding-head h3 {{
      margin: 0;
      font-size: 16.5px;
      line-height: 1.3;
      font-weight: 650;
    }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 5px;
      font-size: 1rem;
      font-weight: 600;
      white-space: nowrap;
    }}
    .sev-critical {{ background: var(--crit-bg); color: var(--crit-fg); border: 1px solid var(--crit-bd); }}
    .sev-high {{ background: var(--high-bg); color: var(--high-fg); border: 1px solid var(--high-bd); }}
    .sev-medium {{ background: #fefce8; color: #854d0e; border: 1px solid #fde68a; }}
    .sev-low {{ background: #f4f4f5; color: #3f3f46; border: 1px solid #d4d4d8; }}
    .badge-muted {{ background: var(--surface-alt); color: var(--ink-2); border: 1px solid var(--border); }}
    .witness-box {{
      background: #fefce8;
      border: 1px solid #fde68a;
      border-radius: 7px;
      padding: 9px 12px;
      margin: 10px 0 12px;
      font-size: 1rem;
      color: #713f12;
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
    }}
    .witness-box.unsat {{
      background: var(--crit-bg);
      border-color: var(--crit-bd);
      color: var(--crit-fg);
    }}
    .evidence-grid {{
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 12px;
      margin: 12px 0;
    }}
    @media (max-width: 820px) {{
      .evidence-grid {{ grid-template-columns: 1fr; }}
    }}
    .evidence-col {{
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 7px;
      padding: 12px 14px;
    }}
    .ev-head {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
      margin-bottom: 6px;
    }}
    .ev-val {{
      font-size: 17px;
      font-weight: 650;
      margin-bottom: 4px;
    }}
    .ev-code {{
      margin: 8px 0 0;
      padding: 8px 10px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 5px;
      white-space: pre-wrap;
      word-break: break-word;
      font-family: "Cascadia Code", "JetBrains Mono", Consolas, monospace;
      font-size: 1rem;
      line-height: 1.55;
    }}
    .finding-actions {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
      margin-top: 12px;
      padding-top: 12px;
      border-top: 1px solid var(--border);
    }}
    .diff-view {{
      margin: 10px 0 0;
      padding: 12px 14px;
      background: #18181b;
      color: #f4f4f5;
      border-radius: 7px;
      overflow-x: auto;
      font-family: "Cascadia Code", "JetBrains Mono", Consolas, monospace;
      font-size: 1rem;
      line-height: 1.55;
      white-space: pre;
    }}
    /* Z3 Counterexample Sandbox */
    .sandbox-grid {{
      display: grid;
      grid-template-columns: 340px minmax(0, 1fr);
      gap: 18px;
      align-items: start;
    }}
    @media (max-width: 900px) {{
      .sandbox-grid {{ grid-template-columns: 1fr; }}
    }}
    .panel {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 18px 20px;
    }}
    .panel h2 {{
      margin: 0 0 14px;
      font-size: 17px;
      font-weight: 650;
    }}
    .field-group {{
      margin-bottom: 14px;
    }}
    .field-group label {{
      display: block;
      font-size: 1rem;
      font-weight: 550;
      color: var(--ink-2);
      margin-bottom: 5px;
    }}
    .field-control {{
      width: 100%;
      height: 38px;
      padding: 0 10px;
      border: 1px solid var(--border-strong);
      border-radius: 6px;
      background: var(--surface);
      color: var(--ink);
      font-size: 1rem;
    }}
    .range-row {{
      display: flex;
      align-items: center;
      gap: 10px;
    }}
    .range-row input[type="range"] {{ flex: 1; }}
    .range-row input[type="number"] {{ width: 104px; }}
    .verdict-banner {{
      padding: 12px 16px;
      border-radius: 7px;
      font-weight: 600;
      margin-bottom: 14px;
      border: 1px solid var(--border);
      background: var(--surface-alt);
    }}
    .verdict-banner.split {{
      background: var(--crit-bg);
      border-color: var(--crit-bd);
      color: var(--crit-fg);
    }}
    .verdict-banner.aligned {{
      background: var(--ok-bg);
      border-color: var(--ok-bd);
      color: var(--ok-fg);
    }}
    table.data-table {{
      width: 100%;
      border-collapse: collapse;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
    }}
    table.data-table th, table.data-table td {{
      padding: 10px 12px;
      border-bottom: 1px solid var(--border);
      text-align: left;
      font-size: 1rem;
      vertical-align: top;
    }}
    table.data-table th {{
      background: var(--surface-alt);
      font-weight: 600;
      color: var(--ink-2);
      white-space: nowrap;
    }}
    .nowrap {{ white-space: nowrap; }}
    table.data-table tr:last-child td {{ border-bottom: none; }}
    .verdict-pill {{
      display: inline-block;
      padding: 2px 9px;
      border-radius: 5px;
      font-size: 1rem;
      font-weight: 650;
      white-space: nowrap;
    }}
    .v-allow {{ background: var(--ok-bg); color: var(--ok-fg); border: 1px solid var(--ok-bd); }}
    .v-reject {{ background: var(--crit-bg); color: var(--crit-fg); border: 1px solid var(--crit-bd); }}
    .v-na {{ background: var(--surface-alt); color: var(--ink-3); border: 1px solid var(--border); }}
    .trend-chart {{
      width: 100%;
      height: 190px;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 7px;
      margin-bottom: 16px;
    }}
    .empty {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 28px;
      text-align: center;
      color: var(--ink-2);
    }}
    .modal-backdrop {{
      display: none;
      position: fixed;
      inset: 0;
      background: rgba(23, 23, 26, 0.42);
      align-items: center;
      justify-content: center;
      z-index: 50;
    }}
    .modal-backdrop.open {{ display: flex; }}
    .modal-card {{
      width: 440px;
      max-width: 92vw;
      background: var(--surface);
      border: 1px solid var(--border-strong);
      border-radius: 10px;
      padding: 20px 22px;
    }}
    .modal-actions {{
      display: flex;
      justify-content: flex-end;
      gap: 8px;
      margin-top: 16px;
    }}
    .blame-tag {{
      font-size: 1rem;
      color: var(--ink-3);
      margin-top: 6px;
    }}
    .graph-legend {{
      display: flex;
      flex-wrap: wrap;
      gap: 14px;
      align-items: center;
      font-size: 1rem;
      color: var(--ink-2);
      margin-bottom: 12px;
    }}
    .legend-dot {{
      display: inline-block;
      width: 10px;
      height: 10px;
      border-radius: 999px;
      margin-right: 5px;
      vertical-align: middle;
    }}
    .topo-svg-wrap {{
      width: 100%;
      overflow-x: auto;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px;
    }}
    .topo-node {{ cursor: pointer; }}
    .topo-node:hover rect {{ stroke: var(--accent); stroke-width: 2; }}
    .topo-edge {{ cursor: pointer; opacity: 0.85; }}
    .topo-edge:hover {{ opacity: 1; stroke-width: 3.4; }}
  </style>
</head>
<body>
  <main class="shell">
    <header class="header">
      <div class="brand">
        <h1>DriftRadar 工作台</h1>
        <span class="version-tag mono">v2.3.0</span>
      </div>
      <div class="cap-row" aria-label="引擎能力探针">
        {cap_pills}
      </div>
    </header>

    <section class="scan-bar" aria-label="扫描目录控制">
      <input type="text" id="target-input" class="target-input mono" value="{target_attr}" placeholder="输入待扫描本地目录路径">
      <label class="toggle-label">
        <input type="checkbox" id="open-discovery-toggle">
        <span>开放域聚类</span>
      </label>
      <label class="toggle-label">
        <input type="checkbox" id="blame-toggle">
        <span>Git 归因</span>
      </label>
      <button type="button" class="btn primary" id="scan-btn">立即扫描</button>
    </section>

    <section class="drop-zone" id="drop-zone" aria-label="多文件拖拽体检区">
      <span>将制度、表格、代码、配置或提示词一起拖到这里</span>
      <div>
        <input type="file" id="file-picker" multiple style="display:none">
        <button type="button" class="btn small" id="pick-files-btn">选择文件</button>
      </div>
    </section>

    <div class="status-toast" id="toast" role="status" aria-live="polite"></div>

    <section class="kpi-grid" id="kpi-grid" aria-label="核心指标">
      <div class="kpi"><div class="kpi-label">扫描文件</div><div class="kpi-value num" id="kpi-media">-</div></div>
      <div class="kpi"><div class="kpi-label">抽取规则</div><div class="kpi-value num" id="kpi-invs">-</div></div>
      <div class="kpi"><div class="kpi-label">冲突对</div><div class="kpi-value num" id="kpi-findings">-</div></div>
      <div class="kpi"><div class="kpi-label">严重冲突对</div><div class="kpi-value num crit" id="kpi-critical">-</div></div>
      <div class="kpi"><div class="kpi-label">Z3 验证</div><div class="kpi-value num" id="kpi-smt">-</div></div>
      <div class="kpi"><div class="kpi-label">已豁免</div><div class="kpi-value num ok" id="kpi-suppressed">-</div></div>
    </section>

    <nav class="nav-tabs" aria-label="工作区切换">
      <button type="button" class="tab-btn active" data-tab="findings">冲突对照</button>
      <button type="button" class="tab-btn" data-tab="graph">来源关系</button>
      <button type="button" class="tab-btn" data-tab="sandbox">反例试算</button>
      <button type="button" class="tab-btn" data-tab="patches">补丁预览与写回</button>
      <button type="button" class="tab-btn" data-tab="trend">趋势与豁免</button>
    </nav>

    <!-- Tab 1: Findings -->
    <section class="tab-pane active" id="pane-findings">
      <div id="warnings-slot"></div>
      <div id="deadlock-slot"></div>
      <div id="expired-slot"></div>
      <div class="filter-bar">
        <div class="filter-pills" id="sev-pills">
          <button type="button" class="pill-btn active" data-sev="all">全部</button>
          <button type="button" class="pill-btn" data-sev="critical">严重</button>
          <button type="button" class="pill-btn" data-sev="high">高</button>
          <button type="button" class="pill-btn" data-sev="medium">中</button>
          <button type="button" class="pill-btn" data-sev="low">低</button>
        </div>
        <select id="group-filter" aria-label="按业务概念筛选" class="search-box"></select>
        <input type="search" aria-label="查找冲突" id="finding-search" class="search-box" placeholder="按概念、文件名或反例筛选">
      </div>
      <div class="filter-bar"><span id="matches" role="status"></span>
        <button type="button" class="btn small" id="clear-filter">重置筛选</button></div>
      <div id="findings-container"></div>
    </section>

    <!-- Tab 1.5: Cross-Medium Topology Graph -->
    <section class="tab-pane" id="pane-graph">
      <div class="panel">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:12px;margin-bottom:8px;">
          <h2 style="margin:0;">跨介质依赖与冲突拓扑图</h2>
          <span style="font-size: 1rem;color:var(--ink-3);">选择文件或连线，查看对应的冲突对</span>
        </div>
        <div class="graph-legend">
          <span><span class="legend-dot" style="background:#dc2626"></span>Critical 严重冲突</span>
          <span><span class="legend-dot" style="background:#ea580c"></span>High 高危冲突</span>
          <span><span class="legend-dot" style="background:#ca8a04"></span>Medium / Low 漂移</span>
        </div>
        <div class="topo-svg-wrap" id="topo-graph-wrap"></div>
      </div>
    </section>

    <!-- Tab 2: Z3 Counterexample Sandbox -->
    <section class="tab-pane" id="pane-sandbox">
      <div class="sandbox-grid">
        <div class="panel">
          <h2>试算参数</h2>
          <div class="field-group">
            <label for="sb-concept">业务概念</label>
            <select id="sb-concept" class="field-control"></select>
          </div>
          <div class="field-group" id="sb-num-group">
            <label for="sb-value">模拟输入值（<span id="sb-unit-label">数值</span>）</label>
            <div class="range-row">
              <input type="range" id="sb-range" min="0" max="10000" step="1" value="3500">
              <input type="number" id="sb-value" class="field-control num" value="3500" step="any">
            </div>
          </div>
          <div class="field-group">
            <label for="sb-tier">客户层级（customer_tier）</label>
            <select id="sb-tier" class="field-control">
              <option value="any">不限定（任意层级）</option>
              <option value="vip">vip（尊享 / 大客户）</option>
              <option value="enterprise">enterprise（企业版）</option>
              <option value="pro">pro（专业版）</option>
              <option value="standard">standard（普通 / 标准版）</option>
            </select>
          </div>
          <div class="field-group">
            <label for="sb-phase">合同阶段（contract_phase）</label>
            <select id="sb-phase" class="field-control">
              <option value="any">不限定（任意阶段）</option>
              <option value="first_year">first_year（首年 / 首次开通）</option>
              <option value="renewal">renewal（续约 / 老客）</option>
            </select>
          </div>
          <button type="button" class="btn primary" id="sb-run-btn" style="width:100%">实时试算各介质裁决</button>
        </div>

        <div class="panel">
          <h2>跨介质裁决对照</h2>
          <div class="verdict-banner" id="sb-banner">选择概念并输入业务参数，观察各介质是否分裂</div>
          <div id="sb-results"></div>
        </div>
      </div>
    </section>

    <!-- Tab 3: Patches -->
    <section class="tab-pane" id="pane-patches">
      <div class="panel">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:10px;margin-bottom:14px;">
          <h2 style="margin:0;">候选修改</h2>
          <div style="display:flex;flex-wrap:wrap;gap:8px;">
            <button type="button" class="btn small" id="export-html-btn">导出 HTML 报告</button>
            <button type="button" class="btn small" id="export-sarif-btn">导出 SARIF</button>
            <button type="button" class="btn small" id="copy-diff-btn">复制补丁</button>
            <button type="button" class="btn small" id="download-diff-btn">下载 alignment.diff</button>
            <button type="button" class="btn small" id="dry-apply-btn">预演应用（Dry Run）</button>
            <button type="button" class="btn small danger" id="real-apply-btn">应用补丁</button>
          </div>
        </div>
        <p id="review-note">写回前核对生效日期、适用人群、工具权限和计费基数。补丁只覆盖识别到的规则，各文件分别写回。</p>
        <div id="patch-feedback" role="status"></div>
        <pre class="diff-view" id="patch-diff-box">尚无自动补丁。</pre>
      </div>
    </section>

    <!-- Tab 4: Trend & Suppressions -->
    <section class="tab-pane" id="pane-trend">
      <div class="panel" style="margin-bottom:18px;">
        <h2>历史漂移趋势（SQLite 快照）</h2>
        <div id="trend-chart-wrap"></div>
        <div id="trend-delta-wrap"></div>
      </div>
      <div class="panel">
        <h2>已签收豁免台账（.driftradar-ignore.yaml）</h2>
        <div id="ledger-wrap"></div>
      </div>
    </section>
  </main>

  <!-- Suppression sign-off modal -->
  <div class="modal-backdrop" id="sup-modal" role="dialog" aria-modal="true" aria-labelledby="sup-modal-title">
    <div class="modal-card">
      <h2 id="sup-modal-title" style="margin:0 0 12px;font-size:18px;">签收临时豁免</h2>
      <div class="field-group">
        <label>概念键</label>
        <input type="text" id="sup-concept" class="field-control mono" readonly>
      </div>
      <div class="field-group">
        <label>限定文件（留空则匹配全部文件）</label>
        <input type="text" id="sup-path" class="field-control mono">
      </div>
      <div class="field-group">
        <label>到期日期（过期后 CI 自动恢复告警）</label>
        <input type="date" id="sup-expires" class="field-control" value="2027-03-31">
      </div>
      <div class="field-group">
        <label>豁免原因</label>
        <input type="text" id="sup-reason" class="field-control" placeholder="例如：法务特批老客户迁移缓冲期">
      </div>
      <div class="modal-actions">
        <button type="button" class="btn small" id="sup-cancel-btn">取消</button>
        <button type="button" class="btn small primary" id="sup-confirm-btn">确认写入台账</button>
      </div>
    </div>
  </div>

  <script>
    const CAPABILITIES = {caps_json};
    const CONFLICT_LABELS = {{
      value_conflict: '数值阈值冲突',
      polarity_conflict: '极性方向冲突',
      unit_basis_conflict: '单位口径冲突',
      version_drift: '版本滞后',
      invariant_violation: '跨概念/层级不变量违背'
    }};
    const MEDIUM_LABELS = {{
      code: '代码 Code',
      doc: '制度 Doc',
      prompt: '提示词 Prompt',
      table: '表格 Table'
    }};
    function fmtQty(q) {{
      if (!q) return '';
      if (q.dimension === 'boolean') return q.operator === 'allow' ? '允许 (ALLOW)' : '禁止 (FORBID)';
      if (q.dimension === 'version') return q.version_tuple ? 'v' + q.version_tuple.join('.') : q.raw_value;
      const unitMap = {{
        calendar_day: '自然日',
        business_day: '工作日',
        minute: '分钟',
        second: '秒',
        cny: '元 (CNY)',
        usd: 'USD',
        eur: 'EUR',
        gbp: 'GBP',
        hkd: 'HKD',
        jpy: 'JPY',
        percent: '%',
        count: '次'
      }};
      const u = unitMap[q.canonical_unit] || q.canonical_unit || '';
      const fmtN = (v) => typeof v === 'number' ? Number(v).toLocaleString('en-US', {{ maximumFractionDigits: 2 }}) : String(v ?? '');
      const tags = [];
      if (q.basis === 'tax_inclusive') tags.push('含税');
      else if (q.basis === 'tax_exclusive') tags.push('不含税');
      if (q.polarity === 'before') tags.push('提前');
      else if (q.polarity === 'after') tags.push('延后');
      const suf = tags.length ? ' [' + tags.join(', ') + ']' : '';
      if (q.operator === 'between' && typeof q.value === 'number' && typeof q.upper_value === 'number') {{
        const lo = fmtN(q.value), hi = fmtN(q.upper_value);
        if (u === '%') return '[' + lo + '% ~ ' + hi + '%]' + suf;
        return u ? ('[' + lo + ' ~ ' + hi + '] ' + u + suf) : ('[' + lo + ' ~ ' + hi + ']' + suf);
      }}
      const num = typeof q.value === 'number' ? fmtN(q.value) : q.raw_value;
      const body = u === '%' ? (num + '%') : (u ? (num + ' ' + u) : num);
      return q.operator + ' ' + body + suf;
    }}
    let currentBundle = null;
    let activeSev = 'all';

    function esc(s) {{
      return String(s == null ? '' : s)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    }}

    function showToast(msg, kind) {{
      const el = document.getElementById('toast');
      el.textContent = msg;
      el.className = 'status-toast show ' + (kind || '');
    }}

    function clearToast() {{
      const el = document.getElementById('toast');
      el.className = 'status-toast';
    }}

    // Tabs
    document.querySelectorAll('.tab-btn').forEach(btn => {{
      btn.addEventListener('click', () => {{
        document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
        document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));
        btn.classList.add('active');
        document.getElementById('pane-' + btn.dataset.tab).classList.add('active');
      }});
    }});

    async function runScan() {{
      const btn = document.getElementById('scan-btn');
      const target = document.getElementById('target-input').value.trim();
      const openDiscovery = document.getElementById('open-discovery-toggle').checked;
      const includeBlame = document.getElementById('blame-toggle').checked;
      if (!target) return;
      btn.disabled = true;
      btn.textContent = '编译中...';
      clearToast();
      try {{
        const resp = await fetch('/api/scan', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{ target, open_discovery: openDiscovery, record_history: true, include_blame: includeBlame }})
        }});
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.detail || '扫描失败');
        renderBundle(data);
      }} catch (err) {{
        showToast(err.message || String(err), 'error');
      }} finally {{
        btn.disabled = false;
        btn.textContent = '立即扫描';
      }}
    }}

    async function uploadFiles(fileList) {{
      if (!fileList || !fileList.length) return;
      const form = new FormData();
      for (const f of fileList) form.append('files', f);
      form.append('open_discovery', document.getElementById('open-discovery-toggle').checked ? 'true' : 'false');
      showToast('正在编译上传的 ' + fileList.length + ' 个文件...', '');
      try {{
        const resp = await fetch('/api/upload-scan', {{ method: 'POST', body: form }});
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.detail || '上传扫描失败');
        renderBundle(data);
        showToast('已完成 ' + fileList.length + ' 个上传文件的跨介质编译', 'ok');
      }} catch (err) {{
        showToast(err.message || String(err), 'error');
      }}
    }}

    function renderBundle(bundle) {{
      currentBundle = bundle;
      document.getElementById('patch-feedback').textContent = '';
      const report = bundle.report;
      const st = report.stats || {{}};
      const choices = new Map();
      for (const f of report.findings || []) {{
        if (!choices.has(f.concept_key)) choices.set(f.concept_key, {{name:f.concept_label, count:0}});
        choices.get(f.concept_key).count++;
      }}
      const oldGroup = filter.value;
      filter.replaceChildren(new Option('全部概念（' + choices.size + '）',''));
      for (const [key, entry] of choices) filter.add(new Option(entry.name + '　' + entry.count + ' 对', key));
      if (choices.has(oldGroup)) filter.value = oldGroup;

      document.getElementById('kpi-media').textContent = st.artifacts_scanned ?? 0;
      document.getElementById('kpi-invs').textContent = st.invariants_extracted ?? 0;
      document.getElementById('kpi-findings').textContent = st.findings_total ?? 0;
      document.getElementById('kpi-critical').textContent = st.critical ?? 0;
      document.getElementById('kpi-smt').textContent = st.smt_verified ?? 0;
      document.getElementById('kpi-suppressed').textContent = st.suppressed_total ?? 0;

      renderDeadlocksAndExpired(report);
      renderFindings(report);
      renderTopologyGraph(report);
      populateSandboxConcepts(report);
      renderPatches(bundle);
      renderTrendAndLedger(bundle);
    }}

    const filter = document.getElementById('group-filter');
    filter.onchange = () => {{ if (currentBundle) renderFindings(currentBundle.report); }};
    document.getElementById('clear-filter').onclick = () => filterByPathAndSwitch('');
    function filterByPathAndSwitch(filePath) {{
      filter.value = '';
      activeSev = 'all';
      document.querySelectorAll('#sev-pills .pill-btn').forEach(b => b.classList.toggle('active', b.dataset.sev === 'all'));
      document.getElementById('finding-search').value = filePath;
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === 'findings'));
      document.querySelectorAll('.tab-pane').forEach(p => p.classList.toggle('active', p.id === 'pane-findings'));
      if (currentBundle) renderFindings(currentBundle.report);
    }}

    function renderTopologyGraph(report) {{
      const wrap = document.getElementById('topo-graph-wrap');
      const arts = report.artifacts || [];
      const findings = report.findings || [];
      if (!arts.length) {{
        wrap.innerHTML = '<div class="empty">尚无已扫描介质可绘制拓扑图。</div>';
        return;
      }}

      const cols = [
        {{ key: 'doc', title: '制度文档 Doc', color: '#096654' }},
        {{ key: 'table', title: '报价表格 Table', color: '#0f766e' }},
        {{ key: 'code', title: '代码与配置 Code', color: '#374151' }},
        {{ key: 'prompt', title: 'Agent 提示词 Prompt', color: '#7c2d12' }}
      ];

      const byCol = {{ doc: [], table: [], code: [], prompt: [] }};
      const seenPaths = new Set();
      arts.forEach(a => {{
        const k = byCol[a.medium] ? a.medium : 'code';
        byCol[k].push({{ path: a.path, medium: k, invs: a.invariant_count || 0 }});
        seenPaths.add(a.path);
      }});
      findings.forEach(f => {{
        [f.left.source, f.right.source].forEach(s => {{
          if (!seenPaths.has(s.path)) {{
            const k = byCol[s.medium] ? s.medium : 'doc';
            byCol[k].push({{ path: s.path, medium: k, invs: 1 }});
            seenPaths.add(s.path);
          }}
        }});
      }});

      const sevOrder = {{ critical: 4, high: 3, medium: 2, low: 1 }};
      const edgeMap = new Map();
      const conflictCountByPath = new Map();
      findings.forEach(f => {{
        const a = f.left.source.path, b = f.right.source.path;
        conflictCountByPath.set(a, (conflictCountByPath.get(a) || 0) + 1);
        if (a !== b) conflictCountByPath.set(b, (conflictCountByPath.get(b) || 0) + 1);
        const key = a <= b ? (a + '||' + b) : (b + '||' + a);
        const cur = edgeMap.get(key) || {{ a: a <= b ? a : b, b: a <= b ? b : a, count: 0, maxSev: 'low', concepts: new Set() }};
        cur.count += 1;
        if ((sevOrder[f.severity] || 0) > (sevOrder[cur.maxSev] || 0)) cur.maxSev = f.severity;
        cur.concepts.add(f.concept_key);
        edgeMap.set(key, cur);
      }});

      const activeCols = cols.filter(c => byCol[c.key].length > 0);
      const gapX = 68;
      const nodeW = 248;
      const nodeH = 56;
      const gapY = 28;
      const padX = 28;
      const maxRows = Math.max(1, ...activeCols.map(c => byCol[c.key].length));

      // Separate edges into adjacent-column, same-column, and skip-column (routed via top/bottom bus so they NEVER cross middle nodes!)
      const allEdges = Array.from(edgeMap.values());
      const colIndexOfPath = new Map();
      activeCols.forEach((col, cIdx) => {{
        byCol[col.key].forEach(item => colIndexOfPath.set(item.path, cIdx));
      }});
      const skipTopEdges = [];
      const skipBottomEdges = [];
      const adjEdges = [];
      const sameColEdges = [];
      allEdges.forEach(e => {{
        const ca = colIndexOfPath.get(e.a), cb = colIndexOfPath.get(e.b);
        if (ca == null || cb == null) return;
        const span = Math.abs(ca - cb);
        if (span === 0) sameColEdges.push(e);
        else if (span === 1) adjEdges.push(e);
        else {{
          // Split skip edges evenly across top bus and bottom bus for visual balance
          if (skipTopEdges.length <= skipBottomEdges.length) skipTopEdges.push(e);
          else skipBottomEdges.push(e);
        }}
      }});

      const laneStep = 24;
      const topBusH = skipTopEdges.length ? (skipTopEdges.length * laneStep + 26) : 0;
      const bottomBusH = skipBottomEdges.length ? (skipBottomEdges.length * laneStep + 34) : 24;
      const headerY = 26;
      const padTop = 52 + topBusH;
      const contentBottom = padTop + maxRows * nodeH + Math.max(0, maxRows - 1) * gapY;
      const svgW = Math.max(820, padX * 2 + activeCols.length * nodeW + Math.max(0, activeCols.length - 1) * gapX);
      const svgH = Math.max(300, contentBottom + bottomBusH + 16);

      const posMap = new Map();
      let colsSvg = '';
      let nodesSvg = '';

      activeCols.forEach((col, cIdx) => {{
        const x = padX + cIdx * (nodeW + gapX);
        colsSvg += `<text x="${{x + nodeW / 2}}" y="${{headerY}}" text-anchor="middle" font-size="16" font-weight="650" fill="${{col.color}}">${{esc(col.title)}}</text>`;
        colsSvg += `<line x1="${{x}}" y1="${{headerY + 10}}" x2="${{x + nodeW}}" y2="${{headerY + 10}}" stroke="#d3dfd9" stroke-width="1"/>`;
        const list = byCol[col.key];
        list.forEach((item, rIdx) => {{
          const y = padTop + rIdx * (nodeH + gapY);
          const cnt = conflictCountByPath.get(item.path) || 0;
          posMap.set(item.path, {{ x, y, cx: x + nodeW / 2, cy: y + nodeH / 2, colIdx: cIdx, rowIdx: rIdx }});
          const shortName = item.path.length > 21 ? ('…' + item.path.slice(-20)) : item.path;
          const borderCol = cnt > 0 ? '#dc2626' : '#b6c8bf';
          const bgFill = cnt > 0 ? '#fffaf9' : '#ffffff';
          nodesSvg += `
            <g class="topo-node" data-source="${{esc(item.path)}}" role="button" tabindex="0">
              <title>${{esc(item.path)}}（不变量 ${{item.invs}} 条，涉及冲突 ${{cnt}} 处）</title>
              <rect x="${{x}}" y="${{y}}" width="${{nodeW}}" height="${{nodeH}}" rx="7" fill="${{bgFill}}" stroke="${{borderCol}}" stroke-width="${{cnt > 0 ? 1.6 : 1}}"/>
              <text x="${{x + 11}}" y="${{y + 23}}" font-size="16" font-weight="600" fill="#192e2d" class="mono">${{esc(shortName)}}</text>
              <text x="${{x + 11}}" y="${{y + 42}}" font-size="16" fill="#526666">不变量 ${{item.invs}} 条　冲突 ${{cnt}} 处</text>
            </g>`;
        }});
      }});

      const sevColor = {{ critical: '#dc2626', high: '#ea580c', medium: '#ca8a04', low: '#64748b' }};
      let edgesSvg = '';
      let labelsSvg = '';

      function pushEdge(e, d, lx, ly) {{
        const col = sevColor[e.maxSev] || '#64748b';
        const sw = Math.min(3.2, 1.4 + e.count * 0.3);
        const conceptsTxt = Array.from(e.concepts).join(', ');
        edgesSvg += `<path class="topo-edge" d="${{d}}" fill="none" stroke="${{col}}" stroke-width="${{sw.toFixed(2)}}" data-source="${{esc(e.b)}}" role="button" tabindex="0"><title>${{esc(e.a)}} ↔ ${{esc(e.b)}}：${{e.count}} 处冲突（${{esc(conceptsTxt)}}）</title></path>`;
        labelsSvg += `<g style="pointer-events:none;"><rect x="${{lx - 14}}" y="${{ly - 9}}" width="28" height="18" rx="9" fill="#ffffff" stroke="${{col}}" stroke-width="1.1"/><text x="${{lx}}" y="${{ly + 4}}" text-anchor="middle" font-size="16" font-weight="650" fill="${{col}}">×${{e.count}}</text></g>`;
      }}

      // 1. Adjacent-column edges (clean straight/curved bridges strictly inside the inter-column gutter)
      const gutterIdx = new Map();
      adjEdges.forEach(e => {{
        const pa = posMap.get(e.a), pb = posMap.get(e.b);
        if (!pa || !pb) return;
        const leftP = pa.colIdx < pb.colIdx ? pa : pb;
        const rightP = pa.colIdx < pb.colIdx ? pb : pa;
        const gKey = leftP.colIdx + '->' + rightP.colIdx;
        const rank = gutterIdx.get(gKey) || 0;
        gutterIdx.set(gKey, rank + 1);
        const sx = leftP.x + nodeW, sy = leftP.cy;
        const tx = rightP.x, ty = rightP.cy;
        const dx = (tx - sx) * 0.45;
        const d = `M ${{sx}} ${{sy}} C ${{sx + dx}} ${{sy}}, ${{tx - dx}} ${{ty}}, ${{tx}} ${{ty}}`;
        // Stagger badge along curve so crossing adjacent edges never overlap badges
        const t = [0.5, 0.34, 0.66, 0.42, 0.58][rank % 5];
        const mt = 1 - t;
        const lx = mt*mt*mt*sx + 3*mt*mt*t*(sx+dx) + 3*mt*t*t*(tx-dx) + t*t*t*tx;
        const ly = mt*mt*mt*sy + 3*mt*mt*t*sy + 3*mt*t*t*ty + t*t*t*ty;
        pushEdge(e, d, lx, ly);
      }});

      // 2. Skip-column top bus (orthogonal rounded bus STRICTLY above all nodes)
      skipTopEdges.forEach((e, idx) => {{
        const pa = posMap.get(e.a), pb = posMap.get(e.b);
        if (!pa || !pb) return;
        const leftP = pa.colIdx < pb.colIdx ? pa : pb;
        const rightP = pa.colIdx < pb.colIdx ? pb : pa;
        const laneY = padTop - 20 - idx * laneStep;
        const sx = leftP.cx + (idx % 3 - 1) * 18;
        const tx = rightP.cx + (idx % 3 - 1) * 18;
        const sy = leftP.y;
        const ty = rightP.y;
        const r = 10;
        const d = `M ${{sx}} ${{sy}} L ${{sx}} ${{laneY + r}} Q ${{sx}} ${{laneY}} ${{sx + r}} ${{laneY}} L ${{tx - r}} ${{laneY}} Q ${{tx}} ${{laneY}} ${{tx}} ${{laneY + r}} L ${{tx}} ${{ty}}`;
        const lx = (sx + tx) / 2 + (idx % 2 === 0 ? -16 : 16);
        pushEdge(e, d, lx, laneY);
      }});

      // 3. Skip-column bottom bus (orthogonal rounded bus STRICTLY below all nodes)
      skipBottomEdges.forEach((e, idx) => {{
        const pa = posMap.get(e.a), pb = posMap.get(e.b);
        if (!pa || !pb) return;
        const leftP = pa.colIdx < pb.colIdx ? pa : pb;
        const rightP = pa.colIdx < pb.colIdx ? pb : pa;
        const laneY = contentBottom + 24 + idx * laneStep;
        const sx = leftP.cx + (idx % 3 - 1) * 18;
        const tx = rightP.cx + (idx % 3 - 1) * 18;
        const sy = leftP.y + nodeH;
        const ty = rightP.y + nodeH;
        const r = 10;
        const d = `M ${{sx}} ${{sy}} L ${{sx}} ${{laneY - r}} Q ${{sx}} ${{laneY}} ${{sx + r}} ${{laneY}} L ${{tx - r}} ${{laneY}} Q ${{tx}} ${{laneY}} ${{tx}} ${{laneY - r}} L ${{tx}} ${{ty}}`;
        const lx = (sx + tx) / 2 + (idx % 2 === 0 ? -16 : 16);
        pushEdge(e, d, lx, laneY);
      }});

      // 4. Same-column edges: short vertical bridge in the row gap when adjacent, else clean outer arc
      sameColEdges.forEach((e, idx) => {{
        const pa = posMap.get(e.a), pb = posMap.get(e.b);
        if (!pa || !pb) return;
        const topP = pa.rowIdx < pb.rowIdx ? pa : pb;
        const botP = pa.rowIdx < pb.rowIdx ? pb : pa;
        if (botP.rowIdx - topP.rowIdx === 1) {{
          const vx = topP.cx + (idx % 2 === 0 ? -24 : 24);
          const sy = topP.y + nodeH;
          const ty = botP.y;
          const d = `M ${{vx}} ${{sy}} L ${{vx}} ${{ty}}`;
          pushEdge(e, d, vx, (sy + ty) / 2);
        }} else {{
          const sx = topP.x, sy = topP.cy;
          const tx = botP.x, ty = botP.cy;
          const bend = 24 + (idx % 3) * 12;
          const d = `M ${{sx}} ${{sy}} C ${{sx - bend}} ${{sy}}, ${{tx - bend}} ${{ty}}, ${{tx}} ${{ty}}`;
          pushEdge(e, d, sx - bend * 0.72, (sy + ty) / 2);
        }}
      }});

      wrap.innerHTML = `<svg width="${{svgW}}" viewBox="0 0 ${{svgW}} ${{svgH}}" role="group" aria-label="跨介质冲突拓扑图">${{colsSvg}}${{edgesSvg}}${{nodesSvg}}${{labelsSvg}}</svg>`;
      for (const item of wrap.querySelectorAll('[data-source]')) {{
        item.onclick = () => filterByPathAndSwitch(item.dataset.source);
        item.onkeydown = e => {{
          if (e.key === 'Enter' || e.key === ' ') {{
            e.preventDefault();
            filterByPathAndSwitch(item.dataset.source);
            document.getElementById('finding-search').focus();
          }}
        }};
      }}
    }}

    function renderDeadlocksAndExpired(report) {{
      const warnSlot = document.getElementById('warnings-slot');
      if (report.warnings && report.warnings.length) {{
        warnSlot.innerHTML = '<div class="alert-panel warn"><div class="alert-title">解析容错警告（已安全跳过 ' + report.warnings.length + ' 个异常文件）</div><ul class="alert-list">' +
          report.warnings.map(w => '<li>' + esc(w) + '</li>').join('') + '</ul></div>';
      }} else {{
        warnSlot.innerHTML = '';
      }}

      const dlSlot = document.getElementById('deadlock-slot');
      if (report.deadlocks && report.deadlocks.length) {{
        dlSlot.innerHTML = '<details class="alert-panel"><summary class="alert-title">联合约束无解（' + report.deadlocks.length + '）</summary><ul class="alert-list">' +
          report.deadlocks.map(d => '<li>' + esc(d.summary) + '</li>').join('') + '</ul></details>';
      }} else {{
        dlSlot.innerHTML = '';
      }}

      const expSlot = document.getElementById('expired-slot');
      if (report.expired_suppressions && report.expired_suppressions.length) {{
        expSlot.innerHTML = '<div class="alert-panel warn"><div class="alert-title">已过期豁免提醒（' + report.expired_suppressions.length + ' 条已自动恢复告警）</div><ul class="alert-list">' +
          report.expired_suppressions.map(e => '<li>' + esc(e.id) + ' ' + esc(e.concept_key) + '（到期日 ' + esc(e.expires) + '）' + esc(e.reason) + '</li>').join('') + '</ul></div>';
      }} else {{
        expSlot.innerHTML = '';
      }}
    }}

    function renderFindings(report) {{
      const wrap = document.getElementById('findings-container');
      const q = (document.getElementById('finding-search').value || '').trim().toLowerCase();
      const items = (report.findings || []).filter(f => {{
        const okSev = activeSev === 'all' || f.severity === activeSev;
        const blob = (f.id + ' ' + f.concept_key + ' ' + f.title + ' ' + f.left.source.path + ' ' + f.right.source.path + ' ' + (f.witness_summary || '')).toLowerCase();
        return (!filter.value || f.concept_key === filter.value) && okSev && (!q || blob.includes(q));
      }});

      const visibleGroups = new Set(items.map(f => f.concept_key));
      document.getElementById('matches').textContent = visibleGroups.size + ' 个概念　' + items.length + ' / ' + report.findings.length + ' 对冲突';
      if (!items.length) {{
        wrap.innerHTML = '<div class="empty">没有匹配项，可重置筛选后再查看。</div>';
        return;
      }}

      const isEph = currentBundle && currentBundle.is_ephemeral;
      wrap.innerHTML = items.map(f => {{
        const wHtml = f.witness_summary
          ? '<div class="witness-box ' + (f.interval_disjoint ? 'unsat' : '') + '"><strong>' + (f.smt_verified ? 'Z3 SMT 反例见证' : '反例见证') + '</strong><span>' + esc(f.witness_summary) + '</span></div>'
          : '';
        const diffHtml = f.unified_diff
          ? '<details style="margin-top:8px;"><summary style="cursor:pointer;color:var(--accent);font-size: 1rem;font-weight:550;">查看对齐补丁 Diff</summary><pre class="diff-view">' + esc(f.unified_diff) + '</pre></details>'
          : '';
        const leftLoc = f.left.source.path + ':' + f.left.source.line_start;
        const rightLoc = f.right.source.path + ':' + f.right.source.line_start;
        const fmtBlame = (src) => {{
          if (!src || !src.last_author) return '';
          const parts = ['@' + src.last_author];
          if (src.last_modified_date) parts.push(src.last_modified_date);
          if (typeof src.stale_days === 'number') parts.push('滞后 ' + src.stale_days + ' 天');
          return '<div class="blame-tag mono">Git 归因: ' + esc(parts.join('　')) + '</div>';
        }};
        return `
          <article class="finding">
            <div class="finding-top">
              <div class="finding-head">
                <span class="mono">${{esc(f.id)}}</span>
                <span class="badge sev-${{esc(f.severity)}}">${{esc(f.severity.toUpperCase())}}</span>
                <span class="badge badge-muted">${{esc(CONFLICT_LABELS[f.conflict_type] || f.conflict_type)}}</span>
                <h3>${{esc(f.title)}}</h3>
              </div>
              <span class="badge badge-muted mono">${{esc(f.concept_key)}}</span>
            </div>
            <p style="margin:0 0 6px;color:var(--ink-2);">${{esc(f.summary)}}</p>
            ${{wHtml}}
            <div class="evidence-grid">
              <div class="evidence-col">
                <div class="ev-head">
                  <span class="badge badge-muted">${{esc(MEDIUM_LABELS[f.left.source.medium] || f.left.source.medium)}}</span>
                  <span class="mono" style="color:var(--ink-2);">${{esc(leftLoc)}}</span>
                </div>
                <div class="ev-val">${{esc(fmtQty(f.left.quantity))}}</div>
                <pre class="ev-code">${{esc(f.left.source.excerpt)}}</pre>
                ${{fmtBlame(f.left.source)}}
              </div>
              <div class="evidence-col">
                <div class="ev-head">
                  <span class="badge badge-muted">${{esc(MEDIUM_LABELS[f.right.source.medium] || f.right.source.medium)}}</span>
                  <span class="mono" style="color:var(--ink-2);">${{esc(rightLoc)}}</span>
                </div>
                <div class="ev-val">${{esc(fmtQty(f.right.quantity))}}</div>
                <pre class="ev-code">${{esc(f.right.source.excerpt)}}</pre>
                ${{fmtBlame(f.right.source)}}
              </div>
            </div>
            ${{diffHtml}}
            <div class="finding-actions">
              <button type="button" class="btn small" data-concept="${{esc(f.concept_key)}}" onclick="jumpToSandbox(this.dataset.concept, ${{f.witness_value != null ? f.witness_value : 'null'}})">在 Z3 沙盒中试算</button>
              ${{!isEph ? `<button type="button" class="btn small" data-concept="${{esc(f.concept_key)}}" data-path="${{esc(f.right.source.path)}}" onclick="openSuppressModal(this.dataset.concept, this.dataset.path)">签收临时豁免</button>` : ''}}
            </div>
          </article>
        `;
      }}).join('');
    }}

    function populateSandboxConcepts(report) {{
      const sel = document.getElementById('sb-concept');
      const map = new Map();
      (report.invariants || []).forEach(inv => {{
        if (inv.concept_key === 'policy.version') return;
        if (!map.has(inv.concept_key)) {{
          map.set(inv.concept_key, {{ label: inv.concept_label, dimension: inv.quantity.dimension, values: [] }});
        }}
        const v = inv.quantity.comparable_value ?? inv.quantity.value;
        if (typeof v === 'number') map.get(inv.concept_key).values.push(v);
      }});
      const prev = sel.value;
      sel.innerHTML = Array.from(map.entries()).map(([k, info]) =>
        '<option value="' + esc(k) + '">' + esc(info.label) + ' (' + esc(k) + ')</option>'
      ).join('');
      if (prev && map.has(prev)) sel.value = prev;
      syncSandboxRangeFromConcept();
      if (sel.value) runSandbox();
    }}

    function syncSandboxRangeFromConcept(overrideVal) {{
      if (!currentBundle) return;
      const key = document.getElementById('sb-concept').value;
      const invs = (currentBundle.report.invariants || []).filter(i => i.concept_key === key);
      if (!invs.length) return;
      const dim = invs[0].quantity.dimension;
      const numGroup = document.getElementById('sb-num-group');
      if (dim === 'boolean') {{
        numGroup.style.display = 'none';
        return;
      }}
      numGroup.style.display = 'block';
      const unitMap = {{ currency: '元 (CNY)', duration: '自然日', rate: '%', count: '次' }};
      document.getElementById('sb-unit-label').textContent = unitMap[dim] || dim;

      const vals = invs.map(i => i.quantity.comparable_value ?? i.quantity.value).filter(v => typeof v === 'number');
      const maxV = vals.length ? Math.max(...vals) : 100;
      const minV = vals.length ? Math.min(...vals) : 0;
      const rangeMax = Math.max(10, Math.ceil(maxV * 1.4));
      const rangeEl = document.getElementById('sb-range');
      const numEl = document.getElementById('sb-value');
      rangeEl.min = 0;
      rangeEl.max = rangeMax;
      rangeEl.step = dim === 'rate' ? '0.5' : '1';
      const initVal = overrideVal != null ? overrideVal : Math.round((minV + maxV) / 2);
      rangeEl.value = initVal;
      numEl.value = initVal;
    }}

    function jumpToSandbox(conceptKey, witnessVal) {{
      document.querySelector('[data-tab="sandbox"]').click();
      const sel = document.getElementById('sb-concept');
      sel.value = conceptKey;
      syncSandboxRangeFromConcept(witnessVal);
      runSandbox();
    }}

    async function runSandbox() {{
      if (!currentBundle) return;
      const concept_key = document.getElementById('sb-concept').value;
      if (!concept_key) return;
      const numGroup = document.getElementById('sb-num-group');
      const input_value = numGroup.style.display === 'none' ? null : Number(document.getElementById('sb-value').value);
      const context = {{}};
      const tier = document.getElementById('sb-tier').value;
      const phase = document.getElementById('sb-phase').value;
      if (tier !== 'any') context.customer_tier = tier;
      if (phase !== 'any') context.contract_phase = phase;

      try {{
        const resp = await fetch('/api/sandbox/evaluate', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{
            concept_key,
            input_value,
            context,
            target: currentBundle.is_ephemeral ? null : document.getElementById('target-input').value.trim(),
            open_discovery: document.getElementById('open-discovery-toggle').checked
          }})
        }});
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.detail || '试算失败');

        const banner = document.getElementById('sb-banner');
        banner.textContent = data.summary;
        banner.className = 'verdict-banner ' + (data.divergence ? 'split' : 'aligned');

        const rows = (data.verdicts || []).map(v => {{
          const cls = v.decision === 'allow' ? 'v-allow' : (v.decision === 'reject' ? 'v-reject' : 'v-na');
          const lbl = v.decision === 'allow' ? '放行 ALLOW' : (v.decision === 'reject' ? '拒绝 REJECT' : '不适用 N/A');
          const scopeCell = v.decision === 'not_applicable' ? v.detail : (v.conditions || '全局');
          return `<tr>
            <td data-label="源码定位" class="mono nowrap">${{esc(v.location)}}</td>
            <td data-label="介质" class="nowrap">${{esc(MEDIUM_LABELS[v.medium] || v.medium)}}</td>
            <td data-label="规则约束" class="mono nowrap">${{esc(v.rule_display)}}</td>
            <td data-label="适用条件">${{esc(scopeCell)}}</td>
            <td data-label="裁决" class="nowrap"><span class="verdict-pill ${{cls}}">${{lbl}}</span></td>
          </tr>`;
        }}).join('');
        document.getElementById('sb-results').innerHTML = `
          <table class="data-table">
            <thead><tr><th>源码定位</th><th>介质</th><th>规则约束</th><th>适用条件</th><th>裁决</th></tr></thead>
            <tbody>${{rows}}</tbody>
          </table>
        `;
      }} catch (err) {{
        showToast(err.message || String(err), 'error');
      }}
    }}

    function renderPatches(bundle) {{
      const diffBox = document.getElementById('patch-diff-box');
      diffBox.textContent = (bundle.unified_diff && bundle.unified_diff.trim()) ? bundle.unified_diff : '暂无可导出的自动补丁。请核对仍需人工处理的记录。';
      const disabled = !!bundle.is_ephemeral || !(bundle.unified_diff && bundle.unified_diff.trim());
      for (const id of ['copy-diff-btn','download-diff-btn']) {{
        document.getElementById(id).disabled = !bundle.unified_diff?.trim();
      }}
      document.getElementById('dry-apply-btn').disabled = disabled;
      document.getElementById('real-apply-btn').disabled = disabled;
    }}

    function renderTrendAndLedger(bundle) {{
      const trend = bundle.trend || {{ runs: [] }};
      const chartWrap = document.getElementById('trend-chart-wrap');
      const deltaWrap = document.getElementById('trend-delta-wrap');
      const runs = trend.runs || [];

      if (!runs.length) {{
        chartWrap.innerHTML = '<div class="empty">尚无 SQLite 历史快照（对本地目录执行扫描后自动记录）。</div>';
        deltaWrap.innerHTML = '';
      }} else {{
        const maxVal = Math.max(1, ...runs.map(r => r.findings_total));
        const w = 720, h = 160, pad = 26;
        const stepX = runs.length > 1 ? (w - pad * 2) / (runs.length - 1) : 0;
        const ptsAll = runs.map((r, i) => `${{pad + i * stepX}},${{h - pad - (r.findings_total / maxVal) * (h - pad * 2)}}`).join(' ');
        const ptsCrit = runs.map((r, i) => `${{pad + i * stepX}},${{h - pad - (r.critical / maxVal) * (h - pad * 2)}}`).join(' ');
        const dots = runs.map((r, i) => {{
          const cx = pad + i * stepX;
          const cy = h - pad - (r.findings_total / maxVal) * (h - pad * 2);
          return `<circle cx="${{cx}}" cy="${{cy}}" r="4" fill="#192e2d"><title>#${{r.id}} 总计 ${{r.findings_total}} / Critical ${{r.critical}}</title></circle>`;
        }}).join('');
        chartWrap.innerHTML = `
          <svg viewBox="0 0 ${{w}} ${{h}}" class="trend-chart" role="img" aria-label="历史矛盾趋势折线">
            <polyline fill="none" stroke="#192e2d" stroke-width="2.2" points="${{ptsAll}}"></polyline>
            <polyline fill="none" stroke="#b91c1c" stroke-width="2" stroke-dasharray="5 4" points="${{ptsCrit}}"></polyline>
            ${{dots}}
          </svg>
        `;
        const d = trend.delta;
        if (d) {{
          deltaWrap.innerHTML = `<p style="margin:0;color:var(--ink-2);">最近两次对比（Run #${{d.from_run_id}} → #${{d.to_run_id}}）：新增 <strong>${{d.newly_introduced.length}}</strong> 处，已修复 <strong>${{d.resolved.length}}</strong> 处，持续存量 <strong>${{d.persisting_count}}</strong> 处。</p>`;
        }} else {{
          deltaWrap.innerHTML = `<p style="margin:0;color:var(--ink-2);">已记录 ${{runs.length}} 次扫描快照，再次扫描后将自动计算增量漂移差分。</p>`;
        }}
      }}

      const ledgerWrap = document.getElementById('ledger-wrap');
      const rules = bundle.ledger_suppressions || [];
      if (!rules.length) {{
        ledgerWrap.innerHTML = '<div class="empty">当前目录未配置 .driftradar-ignore.yaml 豁免项。</div>';
      }} else {{
        ledgerWrap.innerHTML = `
          <table class="data-table">
            <thead><tr><th>编号</th><th>概念键</th><th>路径范围</th><th>到期日</th><th>原因</th><th>操作</th></tr></thead>
            <tbody>
              ${{rules.map(r => `<tr>
                <td data-label="编号" class="mono">${{esc(r.id)}}</td>
                <td data-label="概念键" class="mono">${{esc(r.concept_key)}}</td>
                <td data-label="路径范围" class="mono">${{esc(r.path || '*')}}</td>
                <td data-label="到期日" class="mono">${{esc(r.expires || '无期限')}}</td>
                <td data-label="原因">${{esc(r.reason)}}</td>
                <td data-label="操作"><button type="button" class="btn small" data-key="${{esc(r.id)}}" onclick="undoSuppression(this.dataset.key)">撤销</button></td>
              </tr>`).join('')}}
            </tbody>
          </table>
        `;
      }}
    }}

    // Suppression modal
    function openSuppressModal(conceptKey, path) {{
      document.getElementById('sup-concept').value = conceptKey;
      document.getElementById('sup-path').value = path || '';
      document.getElementById('sup-reason').value = '';
      document.getElementById('sup-modal').classList.add('open');
    }}
    document.getElementById('sup-cancel-btn').addEventListener('click', () => {{
      document.getElementById('sup-modal').classList.remove('open');
    }});
    document.getElementById('sup-confirm-btn').addEventListener('click', async () => {{
      const payload = {{
        target: document.getElementById('target-input').value.trim(),
        concept_key: document.getElementById('sup-concept').value.trim(),
        path: document.getElementById('sup-path').value.trim() || null,
        expires: document.getElementById('sup-expires').value || null,
        reason: document.getElementById('sup-reason').value.trim() || '经评审临时豁免',
        open_discovery: document.getElementById('open-discovery-toggle').checked
      }};
      try {{
        const resp = await fetch('/api/suppressions/add', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify(payload)
        }});
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.detail || '写入豁免失败');
        document.getElementById('sup-modal').classList.remove('open');
        renderBundle(data);
        showToast('已签收豁免 ' + data.added_rule.id + ' 并重新编译', 'ok');
      }} catch (err) {{
        showToast(err.message || String(err), 'error');
      }}
    }});

    async function undoSuppression(supId) {{
      const target = encodeURIComponent(document.getElementById('target-input').value.trim());
      const openDisc = document.getElementById('open-discovery-toggle').checked;
      try {{
        const resp = await fetch(`/api/suppressions/${{encodeURIComponent(supId)}}?target=${{target}}&open_discovery=${{openDisc}}`, {{ method: 'DELETE' }});
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.detail || '撤销失败');
        renderBundle(data);
        showToast('已撤销豁免 ' + supId + '，冲突已恢复监控', 'ok');
      }} catch (err) {{
        showToast(err.message || String(err), 'error');
      }}
    }}

    // Patch actions
    async function applyPatches(dryRun) {{
      if (!dryRun && !confirm('确认按当前补丁逐个写回目标文件？可先预演核对。')) return;
      try {{
        const resp = await fetch('/api/patch/apply', {{
          method: 'POST',
          headers: {{ 'Content-Type': 'application/json' }},
          body: JSON.stringify({{
            target: document.getElementById('target-input').value.trim(),
            dry_run: dryRun,
            reviewed_root: currentBundle.report.project_root,
            reviewed_diff: currentBundle.unified_diff,
            open_discovery: document.getElementById('open-discovery-toggle').checked
          }})
        }});
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.detail || '补丁操作失败');
        const r = data.apply_result;
        if (!dryRun) renderBundle(data);
        clearToast();
        document.getElementById('patch-feedback').innerHTML =
          `<div class="verdict-banner aligned" style="margin-bottom:12px;">${{r.dry_run ? '预演结果（未修改磁盘）' : '已按文件写回'}}：涉及 ${{r.files_modified.length}} 个文件，生效 ${{r.edits_applied}} 处，跳过 ${{r.edits_skipped}} 处。</div>`;

      }} catch (err) {{
        document.getElementById('patch-feedback').textContent = err.message || String(err);
      }}
    }}

    document.getElementById('scan-btn').addEventListener('click', runScan);
    document.getElementById('pick-files-btn').addEventListener('click', () => document.getElementById('file-picker').click());
    document.getElementById('file-picker').addEventListener('change', e => uploadFiles(e.target.files));

    const dropZone = document.getElementById('drop-zone');
    dropZone.addEventListener('dragover', e => {{ e.preventDefault(); dropZone.classList.add('dragover'); }});
    dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
    dropZone.addEventListener('drop', e => {{ e.preventDefault(); dropZone.classList.remove('dragover'); uploadFiles(e.dataTransfer.files); }});

    document.querySelectorAll('#sev-pills .pill-btn').forEach(btn => {{
      btn.addEventListener('click', () => {{
        document.querySelectorAll('#sev-pills .pill-btn').forEach(b => b.classList.remove('active'));
        btn.classList.add('active');
        activeSev = btn.dataset.sev;
        if (currentBundle) renderFindings(currentBundle.report);
      }});
    }});
    document.getElementById('finding-search').addEventListener('input', () => {{
      if (currentBundle) renderFindings(currentBundle.report);
    }});

    document.getElementById('sb-concept').addEventListener('change', () => {{ syncSandboxRangeFromConcept(); runSandbox(); }});
    document.getElementById('sb-range').addEventListener('input', e => {{ document.getElementById('sb-value').value = e.target.value; runSandbox(); }});
    document.getElementById('sb-value').addEventListener('input', e => {{ document.getElementById('sb-range').value = e.target.value; runSandbox(); }});
    document.getElementById('sb-tier').addEventListener('change', runSandbox);
    document.getElementById('sb-phase').addEventListener('change', runSandbox);
    document.getElementById('sb-run-btn').addEventListener('click', runSandbox);

    document.getElementById('export-html-btn').addEventListener('click', () => {{
      window.location.href = '/api/export?format=html';
    }});
    document.getElementById('export-sarif-btn').addEventListener('click', () => {{
      window.location.href = '/api/export?format=sarif';
    }});
    document.getElementById('copy-diff-btn').addEventListener('click', async () => {{
      const txt = document.getElementById('patch-diff-box').textContent || '';
      try {{
        await navigator.clipboard.writeText(txt);
        showToast('已复制补丁', 'ok');
      }} catch {{
        showToast('无法使用剪贴板，可下载补丁。', 'error');
      }}
    }});
    document.getElementById('download-diff-btn').addEventListener('click', () => {{
      const txt = document.getElementById('patch-diff-box').textContent || '';
      const blob = new Blob([txt], {{ type: 'text/x-diff' }});
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = 'alignment.diff';
      document.body.appendChild(a); a.click(); a.remove();
      URL.revokeObjectURL(url);
    }});
    document.getElementById('dry-apply-btn').addEventListener('click', () => applyPatches(true));
    document.getElementById('real-apply-btn').addEventListener('click', () => applyPatches(false));

    // Initial auto-scan on load
    runScan();
  </script>
</body>
</html>
"""

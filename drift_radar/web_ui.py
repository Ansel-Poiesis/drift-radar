"""Zero-build interactive HTML/CSS/JS workbench v3.0 served by `drift-radar serve`.

Shares `report_ui/tokens.css` (松青纸墨 oklch light/dark dual theme) and
`report_ui/topology.js` (Interactive Directed SVG Conflict Topology Engine 2.0 +
Structured Red/Green Line-Number Diff + Concept Star Ruler) with the offline HTML reporter.
"""

from __future__ import annotations

import html
from pathlib import Path

from drift_radar import __version__

_UI_DIR = Path(__file__).with_name("report_ui")


def render_workbench_html(*, default_target: str, capabilities: dict[str, bool]) -> str:
    """Assemble the zero-CDN interactive DriftRadar v3.0 Workbench HTML document."""
    target_attr = html.escape(default_target, quote=True)
    cap_labels = [
        ("Z3 SMT", capabilities.get("z3_smt", False)),
        ("Tree-sitter", capabilities.get("tree_sitter", False)),
        ("SQL AST", capabilities.get("sqlglot", False)),
        ("Excel", capabilities.get("excel", False)),
        ("Word", capabilities.get("word", False)),
        ("PDF", capabilities.get("pdf", False)),
    ]
    cap_pills = "".join(
        f'<span class="tag {"tag-ok" if ok else "tag-low"}">{html.escape(name)}　{"就绪" if ok else "未装"}</span>'
        for name, ok in cap_labels
    )

    tokens_css = (_UI_DIR / "tokens.css").read_text(encoding="utf-8")
    workbench_css = (_UI_DIR / "workbench.css").read_text(encoding="utf-8")
    topology_js = (_UI_DIR / "topology.js").read_text(encoding="utf-8")
    workbench_js = (_UI_DIR / "workbench.js").read_text(encoding="utf-8")

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>DriftRadar 跨介质不变量工作台</title>
  <link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%230e3730'/%3E%3Ccircle cx='16' cy='16' r='9' fill='none' stroke='%23f5f6f1' stroke-width='2.2'/%3E%3Ccircle cx='16' cy='16' r='3.5' fill='%23f28841'/%3E%3C/svg%3E">
  <style>
{tokens_css}
{workbench_css}
  </style>
</head>
<body>
  <div id="drop-overlay" class="drop-overlay" hidden>
    <div class="drop-overlay-card">
      <h2 style="margin:0 0 8px;">松开以上传并编译跨介质文件</h2>
      <p style="margin:0;color:var(--quiet);">支持制度文档、报价表格、源码配置与提示词混合体检</p>
    </div>
  </div>

  <main class="shell">
    <header class="topbar">
      <div class="brand">
        <svg aria-hidden="true" width="28" height="28" viewBox="0 0 36 36" fill="none">
          <circle cx="18" cy="18" r="16" stroke="currentColor" stroke-width="2"/>
          <circle cx="18" cy="18" r="9" stroke="currentColor" stroke-width="2"/>
          <path d="M18 18V2a16 16 0 0 1 15 11Z" fill="currentColor"/>
          <circle cx="12" cy="25" r="3" fill="#f28841"/>
        </svg>
        <h1>DriftRadar 工作台</h1>
        <button type="button" id="cap-popover-btn" class="version-btn mono" aria-expanded="false" aria-controls="cap-popover">v{html.escape(__version__)}</button>
      </div>

      <div class="scan-inline" aria-label="扫描目录控制">
        <input type="text" id="target-input" class="target-input mono" value="{target_attr}" placeholder="输入待扫描本地目录路径" aria-label="待扫描本地目录路径">
        <button type="button" class="btn-primary" id="scan-btn">立即扫描</button>
        <button type="button" class="btn-soft" id="scan-opts-btn" aria-expanded="false" aria-controls="scan-drawer">选项与上传</button>
      </div>

      <div class="topbar-actions">
        <button type="button" class="btn-soft mobile-only-btn" id="mobile-scan-toggle" aria-expanded="false" aria-controls="scan-drawer">扫描</button>
        <button type="button" class="btn-soft" id="theme-toggle">深色</button>
      </div>
    </header>

    <section id="cap-popover" class="popover-panel" aria-label="运行环境能力探针" hidden>
      <div class="cap-grid">{cap_pills}</div>
      <button type="button" class="btn-soft" id="cap-popover-close">关闭</button>
    </section>

    <section id="scan-drawer" class="scan-drawer" aria-label="扫描选项与文件上传" hidden>
      <div class="scan-drawer-row mobile-only-btn" style="width:100%;">
        <input type="text" id="mobile-target-input" class="target-input mono" value="{target_attr}" placeholder="输入待扫描本地目录路径" aria-label="移动端扫描目录路径">
        <button type="button" class="btn-primary" id="mobile-scan-run">立即扫描</button>
      </div>
      <div class="scan-drawer-row">
        <label class="toggle-label">
          <input type="checkbox" id="open-discovery-toggle">
          <span>开放域聚类</span>
        </label>
        <label class="toggle-label">
          <input type="checkbox" id="blame-toggle">
          <span>Git 归因</span>
        </label>
        <input type="file" id="file-picker" multiple hidden>
        <button type="button" class="btn-soft" id="pick-files-btn">上传文件体检</button>
        <span style="color:var(--quiet);">也可将多介质文件直接拖入窗口任意位置</span>
      </div>
    </section>

    <div class="status-toast" id="toast" role="status" aria-live="polite" hidden></div>

    <section class="kpi-strip" id="kpi-grid" aria-label="核心指标">
      <span class="kpi-item"><strong class="kpi-val num" id="kpi-media">-</strong><span>文件</span></span>
      <span class="kpi-item"><strong class="kpi-val num" id="kpi-invs">-</strong><span>规则</span></span>
      <span class="kpi-item"><strong class="kpi-val num" id="kpi-findings">-</strong><span>冲突对</span></span>
      <span class="kpi-item"><strong class="kpi-val num" id="kpi-critical">-</strong><span>严重</span></span>
      <span class="kpi-item"><strong class="kpi-val num" id="kpi-smt">-</strong><span>Z3 验证</span></span>
      <span class="kpi-item"><strong class="kpi-val num is-ok" id="kpi-suppressed">-</strong><span>已豁免</span></span>
      <button type="button" class="btn-danger kpi-alert-btn" id="alerts-toggle-btn" aria-expanded="false" aria-controls="alerts-slot" hidden></button>
    </section>
    <div id="alerts-slot" hidden></div>

    <div class="nav-tabs-wrap" id="nav-tabs-wrap">
      <nav class="nav-tabs" aria-label="工作区切换">
        <button type="button" class="tab-btn active" data-tab="findings">冲突对照</button>
        <button type="button" class="tab-btn" data-tab="graph">来源关系</button>
        <button type="button" class="tab-btn" data-tab="sandbox">反例试算</button>
        <button type="button" class="tab-btn" data-tab="patches">补丁与事务</button>
        <button type="button" class="tab-btn" data-tab="trend">趋势与豁免</button>
      </nav>
    </div>

    <!-- Tab 1: Findings -->
    <section class="tab-pane active" id="pane-findings">
      <div id="topo-filter-slot" hidden></div>
      <div id="findings-filter-controls">
        <div class="mobile-filter-row mobile-only-btn">
          <button type="button" class="btn-soft" id="mobile-filter-toggle" aria-expanded="false">筛选</button>
          <span id="mobile-matches" class="matches-meta"></span>
        </div>
        <div class="filter-bar" id="findings-filter-bar">
          <div class="filter-pills" id="sev-pills">
            <button type="button" class="pill-btn active" data-sev="all">全部</button>
            <button type="button" class="pill-btn" data-sev="critical">严重</button>
            <button type="button" class="pill-btn" data-sev="high">高</button>
            <button type="button" class="pill-btn" data-sev="medium">中</button>
            <button type="button" class="pill-btn" data-sev="low">低</button>
          </div>
          <select id="group-filter" aria-label="按业务概念筛选" class="search-box"></select>
          <input type="search" aria-label="查找冲突" id="finding-search" class="search-box" placeholder="按概念、文件名或反例筛选">
          <span id="matches" class="matches-meta" role="status"></span>
          <button type="button" class="btn-soft" id="clear-filter">重置</button>
        </div>
      </div>
      <div id="findings-star-slot" hidden></div>
      <div id="findings-container"></div>
    </section>

    <!-- Tab 2: Cross-Medium Topology Graph 2.0 -->
    <section class="tab-pane" id="pane-graph">
      <div class="panel">
        <h2 style="margin-bottom:10px;">跨介质冲突拓扑图</h2>
        <div id="topo-graph-wrap"></div>
      </div>
    </section>

    <!-- Tab 3: Dynamic Multi-Dimensional Z3 Counterexample Sandbox 2.0 -->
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
              <input type="range" id="sb-range" min="0" max="10000" step="1" value="3500" aria-label="试算滑块">
              <input type="number" id="sb-value" class="field-control num" value="3500" step="any">
            </div>
            <div class="quick-chips" id="sb-boundary-chips" aria-label="快捷边界试算"></div>
          </div>
          <div id="sb-dynamic-dims"></div>
          <div class="sb-btn-stack">
            <button type="button" class="btn-primary" id="sb-witness-btn">一键 Z3 求证分裂反例</button>
            <button type="button" class="btn-soft" id="sb-run-btn">按当前参数试算裁决</button>
          </div>
        </div>

        <div class="panel">
          <h2>跨介质裁决对照</h2>
          <div class="verdict-banner" id="sb-banner">选择概念并输入业务参数，观察各介质是否分裂</div>
          <div id="sb-results"></div>
        </div>
      </div>
    </section>

    <!-- Tab 4: Fine-Grained Patches Cherry-Pick & 2PC Transactions -->
    <section class="tab-pane" id="pane-patches">
      <div class="panel">
        <div class="patch-toolbar">
          <div style="display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;">
            <h2 style="margin:0;">细粒度候选补丁</h2>
            <span id="patch-selected-count" style="color:var(--quiet);"></span>
            <button type="button" class="btn-soft" id="patch-select-all">全选</button>
            <button type="button" class="btn-soft" id="patch-select-none">全不选</button>
          </div>
          <div class="patch-actions">
            <button type="button" class="btn-soft" id="export-html-btn">导出 HTML 报告</button>
            <button type="button" class="btn-soft" id="export-sarif-btn">导出 SARIF</button>
            <button type="button" class="btn-soft" id="copy-diff-btn">复制补丁</button>
            <button type="button" class="btn-soft" id="download-diff-btn">下载 alignment.diff</button>
            <button type="button" class="btn-soft" id="dry-apply-btn">预演应用</button>
            <button type="button" class="btn-danger" id="real-apply-btn">应用已选补丁</button>
          </div>
        </div>

        <div id="patch-confirm-bar" class="inline-confirm" hidden>
          <span id="patch-confirm-text"></span>
          <div style="display:flex;gap:8px;">
            <button type="button" class="btn-soft" id="patch-confirm-no">取消</button>
            <button type="button" class="btn-danger" id="patch-confirm-yes">确认写盘</button>
          </div>
        </div>

        <div id="patch-feedback" role="status"></div>
        <div id="patch-picker-list" class="patch-picker-list"></div>
        <div id="patch-diff-box"></div>
      </div>

      <div class="panel">
        <div class="patch-toolbar">
          <h2 style="margin:0;">近期 2PC 原子写回事务</h2>
          <button type="button" class="btn-danger" id="rollback-latest-btn" disabled>回滚最近事务</button>
        </div>
        <div id="rollback-confirm-bar" class="inline-confirm" hidden>
          <span id="rollback-confirm-text"></span>
          <div style="display:flex;gap:8px;">
            <button type="button" class="btn-soft" id="rollback-confirm-no">取消</button>
            <button type="button" class="btn-danger" id="rollback-confirm-yes">确认回滚</button>
          </div>
        </div>
        <div id="tx-list-wrap"></div>
      </div>
    </section>

    <!-- Tab 5: Trend 2.0 & Suppressions Ledger -->
    <section class="tab-pane" id="pane-trend">
      <div class="panel">
        <h2>历史漂移趋势</h2>
        <div id="trend-chart-wrap"></div>
        <div id="trend-delta-wrap"></div>
      </div>
      <div class="panel">
        <h2>已签收豁免台账</h2>
        <div id="ledger-wrap"></div>
      </div>
    </section>
  </main>

  <!-- Accessible Suppression Sign-Off Modal -->
  <div class="modal-backdrop" id="sup-modal" role="dialog" aria-modal="true" aria-labelledby="sup-modal-title">
    <div class="modal-card">
      <h2 id="sup-modal-title" style="margin:0 0 12px;font-size:1.18rem;">签收临时豁免</h2>
      <div class="field-group">
        <label for="sup-concept">概念键</label>
        <input type="text" id="sup-concept" class="field-control mono" readonly>
      </div>
      <div class="field-group">
        <label for="sup-path">限定文件（留空则匹配全部文件）</label>
        <input type="text" id="sup-path" class="field-control mono">
      </div>
      <div class="field-group">
        <label for="sup-expires">到期日期（过期后 CI 自动恢复告警）</label>
        <input type="date" id="sup-expires" class="field-control" value="2027-03-31">
      </div>
      <div class="field-group">
        <label for="sup-reason">豁免原因</label>
        <input type="text" id="sup-reason" class="field-control" placeholder="例如：法务特批老客户迁移缓冲期">
      </div>
      <div class="modal-actions">
        <button type="button" class="btn-soft" id="sup-cancel-btn">取消</button>
        <button type="button" class="btn-primary" id="sup-confirm-btn">确认写入台账</button>
      </div>
    </div>
  </div>

  <script>
{topology_js}
{workbench_js}
  </script>
</body>
</html>
"""

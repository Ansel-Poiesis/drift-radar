(() => {
  "use strict";

  const DT = window.DriftTopology || {};
  const esc = DT.esc || ((s) => String(s == null ? "" : s));
  const $ = (s) => document.querySelector(s);
  const all = (s) => [...document.querySelectorAll(s)];

  const CONFLICT_LABELS = {
    value_conflict: "数值阈值冲突",
    polarity_conflict: "极性方向冲突",
    unit_basis_conflict: "单位口径冲突",
    version_drift: "版本滞后",
    invariant_violation: "跨概念不变量违背",
  };
  const MEDIUM_LABELS = {
    code: "代码",
    doc: "制度",
    prompt: "提示词",
    table: "表格",
  };
  const SEV_LABELS = {
    critical: "严重",
    high: "高",
    medium: "中",
    low: "低",
  };
  const DIM_LABELS = {
    customer_tier: "客户层级",
    contract_phase: "合同阶段",
    region: "业务区域",
    order_amount: "订单金额",
    channel: "业务渠道",
    user_role: "用户角色",
    plan: "套餐版本",
  };
  const ENUM_VAL_LABELS = {
    vip: "vip（尊享客户）",
    enterprise: "enterprise（企业版）",
    pro: "pro（专业版）",
    standard: "standard（标准版）",
    first_year: "first_year（首年）",
    renewal: "renewal（续约）",
  };

  let currentBundle = null;
  let activeSev = "all";
  let topoFilter = null; // null | { kind: 'node', path } | { kind: 'edge', a, b }
  let activeStarPath = "";
  let topoInstance = null;
  let selectedPatchIds = new Set();
  let activeReviewedDiff = "";
  let pendingRollbackTxId = null;

  // Theme management: prefers-color-scheme + localStorage + manual toggle
  const root = document.documentElement;
  const themeKey = "driftradar_theme";
  const mqDark = window.matchMedia("(prefers-color-scheme: dark)");

  function applyTheme(dark, persist) {
    root.dataset.mode = dark ? "dark" : "light";
    const btn = $("#theme-toggle");
    if (btn) btn.textContent = dark ? "浅色" : "深色";
    if (persist) {
      try {
        localStorage.setItem(themeKey, dark ? "dark" : "light");
      } catch (_) {}
    }
    if (topoInstance && $("#pane-graph")?.classList.contains("active")) {
      topoInstance.repaint();
    }
    if (currentBundle) {
      renderTrendAndLedger(currentBundle);
    }
  }

  let savedTheme = null;
  try {
    savedTheme = localStorage.getItem(themeKey);
  } catch (_) {}
  applyTheme(savedTheme ? savedTheme === "dark" : mqDark.matches, false);
  mqDark.addEventListener("change", (ev) => {
    let manual = null;
    try {
      manual = localStorage.getItem(themeKey);
    } catch (_) {}
    if (!manual) applyTheme(ev.matches, false);
  });
  $("#theme-toggle")?.addEventListener("click", () => applyTheme(root.dataset.mode !== "dark", true));

  function showToast(msg, kind) {
    const el = $("#toast");
    if (!el) return;
    el.textContent = msg;
    el.className = "status-toast " + (kind || "");
    el.hidden = false;
  }

  function clearToast() {
    const el = $("#toast");
    if (!el) return;
    el.hidden = true;
  }

  function getTargetPath() {
    const desktopVal = ($("#target-input")?.value || "").trim();
    const mobileVal = ($("#mobile-target-input")?.value || "").trim();
    return desktopVal || mobileVal;
  }

  function syncTargetInputs(val) {
    if ($("#target-input")) $("#target-input").value = val;
    if ($("#mobile-target-input")) $("#mobile-target-input").value = val;
  }

  $("#target-input")?.addEventListener("input", (e) => {
    if ($("#mobile-target-input")) $("#mobile-target-input").value = e.target.value;
  });
  $("#mobile-target-input")?.addEventListener("input", (e) => {
    if ($("#target-input")) $("#target-input").value = e.target.value;
  });

  // Popover & Drawers
  $("#cap-popover-btn")?.addEventListener("click", () => {
    const pop = $("#cap-popover");
    if (!pop) return;
    pop.hidden = !pop.hidden;
    $("#cap-popover-btn").setAttribute("aria-expanded", String(!pop.hidden));
  });
  $("#cap-popover-close")?.addEventListener("click", () => {
    if ($("#cap-popover")) $("#cap-popover").hidden = true;
    $("#cap-popover-btn")?.setAttribute("aria-expanded", "false");
  });

  function toggleScanDrawer() {
    const dr = $("#scan-drawer");
    if (!dr) return;
    dr.hidden = !dr.hidden;
    $("#scan-opts-btn")?.setAttribute("aria-expanded", String(!dr.hidden));
    $("#mobile-scan-toggle")?.setAttribute("aria-expanded", String(!dr.hidden));
  }
  $("#scan-opts-btn")?.addEventListener("click", toggleScanDrawer);
  $("#mobile-scan-toggle")?.addEventListener("click", toggleScanDrawer);

  // Mobile horizontal nav-tabs scroll cue (reveals 5th tab "趋势与豁免" discoverability on 320/390px)
  const navTabsWrap = $("#nav-tabs-wrap");
  const navTabsEl = navTabsWrap ? navTabsWrap.querySelector(".nav-tabs") : $(".nav-tabs");
  function syncNavTabsScrollCue() {
    if (!navTabsWrap || !navTabsEl) return;
    const maxScroll = navTabsEl.scrollWidth - navTabsEl.clientWidth;
    navTabsWrap.classList.toggle("can-scroll-left", navTabsEl.scrollLeft > 4);
    navTabsWrap.classList.toggle("can-scroll-right", maxScroll > 4 && navTabsEl.scrollLeft < maxScroll - 4);
  }
  if (navTabsEl) {
    navTabsEl.addEventListener("scroll", syncNavTabsScrollCue, { passive: true });
    window.addEventListener("resize", syncNavTabsScrollCue, { passive: true });
    requestAnimationFrame(syncNavTabsScrollCue);
  }

  // Mobile findings filter drawer
  const filterBar = $("#findings-filter-bar");
  const mobileFilterBtn = $("#mobile-filter-toggle");
  if (filterBar && mobileFilterBtn) {
    if (window.innerWidth <= 768) filterBar.classList.add("is-collapsed");
    mobileFilterBtn.addEventListener("click", () => {
      const collapsed = filterBar.classList.toggle("is-collapsed");
      mobileFilterBtn.setAttribute("aria-expanded", String(!collapsed));
      mobileFilterBtn.textContent = collapsed ? "筛选" : "收起筛选";
    });
  }

  // Global drag-and-drop file upload overlay (zero resting vertical height)
  const dropOverlay = $("#drop-overlay");
  let dragDepth = 0;
  window.addEventListener("dragenter", (ev) => {
    if (ev.dataTransfer && Array.from(ev.dataTransfer.types || []).includes("Files")) {
      ev.preventDefault();
      dragDepth += 1;
      if (dropOverlay) dropOverlay.hidden = false;
    }
  });
  window.addEventListener("dragover", (ev) => {
    if (dragDepth > 0) ev.preventDefault();
  });
  window.addEventListener("dragleave", () => {
    dragDepth = Math.max(0, dragDepth - 1);
    if (dragDepth === 0 && dropOverlay) dropOverlay.hidden = true;
  });
  window.addEventListener("drop", (ev) => {
    if (dragDepth > 0 || (ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files.length)) {
      ev.preventDefault();
      dragDepth = 0;
      if (dropOverlay) dropOverlay.hidden = true;
      if (ev.dataTransfer && ev.dataTransfer.files.length) {
        uploadFiles(ev.dataTransfer.files);
      }
    }
  });

  // Tab navigation
  function activateTab(tabName) {
    all(".tab-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === tabName));
    all(".tab-pane").forEach((p) => p.classList.toggle("active", p.id === "pane-" + tabName));
    if (tabName === "graph" && topoInstance) {
      topoInstance.repaint();
    }
  }
  all(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => activateTab(btn.dataset.tab));
  });

  async function runScan() {
    const btn = $("#scan-btn");
    const mBtn = $("#mobile-scan-run");
    const target = getTargetPath();
    const openDiscovery = Boolean($("#open-discovery-toggle")?.checked);
    const includeBlame = Boolean($("#blame-toggle")?.checked);
    if (!target) return;
    if (btn) {
      btn.disabled = true;
      btn.textContent = "编译中";
    }
    if (mBtn) {
      mBtn.disabled = true;
      mBtn.textContent = "编译中";
    }
    clearToast();
    try {
      const resp = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target,
          open_discovery: openDiscovery,
          record_history: true,
          include_blame: includeBlame,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "扫描失败");
      syncTargetInputs(target);
      renderBundle(data);
      if ($("#scan-drawer") && !$("#scan-drawer").hidden && window.innerWidth <= 768) {
        $("#scan-drawer").hidden = true;
      }
    } catch (err) {
      showToast(err.message || String(err), "error");
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = "立即扫描";
      }
      if (mBtn) {
        mBtn.disabled = false;
        mBtn.textContent = "立即扫描";
      }
    }
  }

  async function uploadFiles(fileList) {
    if (!fileList || !fileList.length) return;
    const form = new FormData();
    for (const f of fileList) form.append("files", f);
    form.append("open_discovery", $("#open-discovery-toggle")?.checked ? "true" : "false");
    showToast("正在编译上传的 " + fileList.length + " 个文件...", "");
    try {
      const resp = await fetch("/api/upload-scan", { method: "POST", body: form });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "上传扫描失败");
      renderBundle(data);
      showToast("已完成 " + fileList.length + " 个上传文件的跨介质编译", "ok");
    } catch (err) {
      showToast(err.message || String(err), "error");
    }
  }

  const groupFilter = $("#group-filter");

  function renderBundle(bundle) {
    currentBundle = bundle;
    topoFilter = null;
    activeStarPath = "";
    if ($("#patch-feedback")) $("#patch-feedback").innerHTML = "";
    if ($("#patch-confirm-bar")) $("#patch-confirm-bar").hidden = true;
    if ($("#rollback-confirm-bar")) $("#rollback-confirm-bar").hidden = true;

    const report = bundle.report || {};
    const st = report.stats || {};

    // Populate concept filter dropdown
    const choices = new Map();
    for (const f of report.findings || []) {
      if (!choices.has(f.concept_key)) choices.set(f.concept_key, { name: f.concept_label, count: 0 });
      choices.get(f.concept_key).count += 1;
    }
    const oldGroup = groupFilter ? groupFilter.value : "";
    if (groupFilter) {
      groupFilter.replaceChildren(new Option("全部概念（" + choices.size + "）", ""));
      for (const [key, entry] of choices) {
        groupFilter.add(new Option(entry.name + "　" + entry.count + " 对", key));
      }
      if (choices.has(oldGroup)) groupFilter.value = oldGroup;
    }

    // Update slim KPI strip (critical == 0 uses neutral/ok style, NEVER alarm red!)
    const setKpi = (id, v) => {
      const el = $(id);
      if (el) el.textContent = v;
    };
    const critCount = st.critical ?? 0;
    const findCount = st.findings_total ?? 0;
    setKpi("#kpi-media", st.artifacts_scanned ?? 0);
    setKpi("#kpi-invs", st.invariants_extracted ?? 0);
    setKpi("#kpi-findings", findCount);
    setKpi("#kpi-critical", critCount);
    setKpi("#kpi-smt", st.smt_verified ?? 0);
    setKpi("#kpi-suppressed", st.suppressed_total ?? 0);

    const critEl = $("#kpi-critical");
    if (critEl) {
      critEl.classList.toggle("is-crit", critCount > 0);
      critEl.classList.toggle("is-ok", critCount === 0);
    }
    const findEl = $("#kpi-findings");
    if (findEl) {
      findEl.classList.toggle("is-ok", findCount === 0);
    }

    renderAlertsStrip(report);
    renderFindings(report);
    renderTopologyGraph(report);
    populateSandboxFromSchema(bundle);
    renderPatchesAndTransactions(bundle);
    renderTrendAndLedger(bundle);
  }

  function renderAlertsStrip(report) {
    const slot = $("#alerts-slot");
    const btn = $("#alerts-toggle-btn");
    if (!slot) return;
    const warnings = report.warnings || [];
    const deadlocks = report.deadlocks || [];
    const expired = report.expired_suppressions || [];
    if (!warnings.length && !deadlocks.length && !expired.length) {
      slot.innerHTML = "";
      slot.hidden = true;
      if (btn) btn.hidden = true;
      return;
    }
    const parts = [];
    if (warnings.length) parts.push(`警告 ${warnings.length}`);
    if (deadlocks.length) parts.push(`无解 ${deadlocks.length}`);
    if (expired.length) parts.push(`过期豁免 ${expired.length}`);

    const lis = [];
    warnings.forEach((w) => lis.push(`<li><strong>扫描警告</strong>　${esc(w)}</li>`));
    deadlocks.forEach((d) => lis.push(`<li><strong>联合约束无解</strong>　${esc(d.summary || "")}</li>`));
    expired.forEach((e) => {
      lis.push(
        `<li><strong>过期豁免</strong>　${esc(e.id || "")}　概念 <span class="mono">${esc(e.concept_key || "")}</span>` +
        `　文件 <span class="mono">${esc(e.path || "*")}</span>` +
        `　到期日 ${esc(e.expires || "已过期")}　原因：${esc(e.reason || "未说明")}</li>`
      );
    });

    slot.innerHTML = `<div class="notice-strip" style="padding:8px 14px;"><ul>${lis.join("")}</ul></div>`;
    slot.hidden = true;
    if (btn) {
      btn.textContent = parts.join("　");
      btn.hidden = false;
      btn.setAttribute("aria-expanded", "false");
    }
  }

  $("#alerts-toggle-btn")?.addEventListener("click", () => {
    const slot = $("#alerts-slot");
    const btn = $("#alerts-toggle-btn");
    if (!slot || !btn) return;
    slot.hidden = !slot.hidden;
    btn.setAttribute("aria-expanded", String(!slot.hidden));
  });

  function renderTopoFilterBadge() {
    const slot = $("#topo-filter-slot");
    if (!slot) return;
    if (!topoFilter) {
      slot.innerHTML = "";
      slot.hidden = true;
      return;
    }
    const label = topoFilter.kind === "edge"
      ? `拓扑双向筛选：${DT.baseName(topoFilter.a)} ↔ ${DT.baseName(topoFilter.b)}`
      : `拓扑文件筛选：${DT.baseName(topoFilter.path)}`;
    slot.hidden = false;
    slot.innerHTML =
      `<div class="topo-filter-pill"><span>${esc(label)}</span>` +
      `<button type="button" id="clear-topo-filter">取消拓扑筛选</button></div>`;
    $("#clear-topo-filter")?.addEventListener("click", () => {
      topoFilter = null;
      renderTopoFilterBadge();
      if (currentBundle) renderFindings(currentBundle.report);
    });
  }

  function renderTopologyGraph(report) {
    const wrap = $("#topo-graph-wrap");
    if (!wrap || !DT.render) return;
    topoInstance = DT.render(wrap, report, {
      onSelectNode: ({ path, conceptKey }) => {
        topoFilter = { kind: "node", path };
        activeStarPath = "";
        if (groupFilter) groupFilter.value = conceptKey && conceptKey !== "all" ? conceptKey : "";
        renderTopoFilterBadge();
        activateTab("findings");
        if (currentBundle) renderFindings(currentBundle.report);
      },
      onSelectEdge: ({ a, b, conceptKey }) => {
        topoFilter = { kind: "edge", a, b };
        activeStarPath = "";
        if (groupFilter) groupFilter.value = conceptKey && conceptKey !== "all" ? conceptKey : "";
        renderTopoFilterBadge();
        activateTab("findings");
        if (currentBundle) renderFindings(currentBundle.report);
      },
    });
  }
  // Expose for compatibility checks
  window.renderTopologyGraph = renderTopologyGraph;

  function renderCleanCertificate(report) {
    const warnings = report.warnings || [];
    const invs = report.invariants || [];
    if (warnings.length || !invs.length) {
      return (
        `<section class="pass-cert is-caution">` +
          `<div class="pass-cert-head">` +
            `<span class="pass-cert-mark" aria-hidden="true">` +
              `<svg width="24" height="24" viewBox="0 0 24 24" fill="none"><path d="M12 4L21 20H3L12 4Z" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/><path d="M12 10V14" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><circle cx="12" cy="17.2" r="1.1" fill="currentColor"/></svg>` +
            `</span>` +
            `<h2 class="pass-cert-title">未检出活跃冲突，请核对扫描警告与覆盖范围</h2>` +
          `</div>` +
          `<p style="margin:0;color:var(--ink-2);">当前目标存在解析警告或尚未抽取到业务不变量，建议展开上方提示并确认扫描目录。</p>` +
        `</section>`
      );
    }

    const byConcept = new Map();
    invs.forEach((inv) => {
      if (!byConcept.has(inv.concept_key)) byConcept.set(inv.concept_key, []);
      byConcept.get(inv.concept_key).push(inv);
    });

    const rowsHtml = Array.from(byConcept.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([, list]) => {
        const label = list[0].concept_label || list[0].concept_key;
        const vals = Array.from(new Set(list.map((i) => DT.formatQty(i.quantity)))).join(" / ");
        const meds = Array.from(new Set(list.map((i) => MEDIUM_LABELS[i.source.medium] || i.source.medium))).join("、");
        const files = Array.from(new Set(list.map((i) => DT.baseName(i.source.path)))).join("、");
        return `<tr>` +
          `<td data-label="业务概念"><strong>${esc(label)}</strong></td>` +
          `<td data-label="对齐基线" class="mono">${esc(vals)}</td>` +
          `<td data-label="覆盖介质">${esc(meds)}</td>` +
          `<td data-label="核验文件" class="mono">${esc(files)}</td>` +
        `</tr>`;
      })
      .join("");

    return (
      `<section class="pass-cert" aria-label="全介质对齐通过凭证">` +
        `<div class="pass-cert-head">` +
          `<span class="pass-cert-mark" aria-hidden="true">` +
            `<svg width="24" height="24" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="9.5" stroke="currentColor" stroke-width="2"/><path d="M7.5 12.2L10.6 15.2L16.8 9" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>` +
          `</span>` +
          `<h2 class="pass-cert-title">全介质对齐通过凭证</h2>` +
        `</div>` +
        `<div class="pass-cert-metrics">` +
          `<span>已扫描 <strong>${(report.artifacts || []).length}</strong> 个文件</span>` +
          `<span>已核验 <strong>${invs.length}</strong> 条不变量</span>` +
          `<span>对齐概念 <strong>${byConcept.size}</strong> 项</span>` +
          `<span>活跃漂移 <strong>0</strong> 处</span>` +
        `</div>` +
        `<table class="data-table"><thead><tr><th>业务概念</th><th>对齐基线</th><th>覆盖介质</th><th>核验文件</th></tr></thead><tbody>${rowsHtml}</tbody></table>` +
      `</section>`
    );
  }

  function renderFindings(report) {
    const wrap = $("#findings-container");
    const starSlot = $("#findings-star-slot");
    if (!wrap) return;

    const allFindings = report.findings || [];
    const filterControls = $("#findings-filter-controls");

    // True 0-conflict state: render Emerald Pass Certificate (NEVER filter-miss copy!)
    if (!allFindings.length) {
      if (starSlot) {
        starSlot.innerHTML = "";
        starSlot.hidden = true;
      }
      if (filterControls) filterControls.hidden = true;
      if ($("#matches")) $("#matches").textContent = "0 处活跃冲突";
      wrap.innerHTML = renderCleanCertificate(report);
      return;
    }

    if (filterControls) filterControls.hidden = false;

    const q = ($("#finding-search")?.value || "").trim().toLowerCase();
    const selConcept = groupFilter ? groupFilter.value : "";

    // Concept Star Ruler when a specific concept is selected (or only 1 concept exists)
    const clusters = report.concept_clusters || [];
    const targetClusterKey = selConcept || (clusters.length === 1 ? clusters[0].concept_key : "");
    const activeCluster = targetClusterKey ? clusters.find((c) => c.concept_key === targetClusterKey) : null;
    if (starSlot && activeCluster && DT.renderStarRuler) {
      starSlot.hidden = false;
      starSlot.innerHTML = DT.renderStarRuler(activeCluster, { selectedPath: activeStarPath });
      starSlot.querySelectorAll("[data-star-path]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const p = btn.dataset.starPath;
          if (btn.dataset.starRole === "anchor") {
            activeStarPath = "";
          } else {
            activeStarPath = activeStarPath === p ? "" : p;
          }
          renderFindings(report);
        });
      });
    } else if (starSlot) {
      starSlot.innerHTML = "";
      starSlot.hidden = true;
    }

    const items = allFindings.filter((f) => {
      if (activeSev !== "all" && f.severity !== activeSev) return false;
      if (selConcept && f.concept_key !== selConcept) return false;
      const lp = f.left.source.path;
      const rp = f.right.source.path;
      if (topoFilter) {
        if (topoFilter.kind === "edge") {
          const hit = (lp === topoFilter.a && rp === topoFilter.b) || (lp === topoFilter.b && rp === topoFilter.a);
          if (!hit) return false;
        } else if (lp !== topoFilter.path && rp !== topoFilter.path) {
          return false;
        }
      }
      if (activeStarPath && lp !== activeStarPath && rp !== activeStarPath) return false;
      if (q) {
        const blob = (
          f.id + " " + f.concept_key + " " + f.concept_label + " " + f.title + " " +
          lp + " " + rp + " " + (f.witness_summary || "")
        ).toLowerCase();
        if (!blob.includes(q)) return false;
      }
      return true;
    });

    const visibleGroups = new Set(items.map((f) => f.concept_key));
    const matchText = `${visibleGroups.size} 概念　${items.length}/${allFindings.length} 对`;
    if ($("#matches")) $("#matches").textContent = matchText;
    if ($("#mobile-matches")) $("#mobile-matches").textContent = matchText;

    if (!items.length) {
      wrap.innerHTML =
        `<div class="empty">` +
          `<p style="margin:0 0 12px;">当前筛选条件未命中冲突对。</p>` +
          `<button type="button" class="btn-soft" data-action="reset-all-filters">重置全部筛选</button>` +
        `</div>`;
      return;
    }

    const isEph = currentBundle && currentBundle.is_ephemeral;
    const fmtBlame = (src) => {
      if (!src || !src.last_author) return "";
      const parts = ["@" + src.last_author];
      if (src.last_modified_date) parts.push(src.last_modified_date);
      if (typeof src.stale_days === "number") parts.push("滞后 " + src.stale_days + " 天");
      return `<div class="blame-tag mono">归因　${esc(parts.join("　"))}</div>`;
    };

    wrap.innerHTML = items
      .map((f) => {
        const wHtml = f.witness_summary
          ? `<div class="witness-strip${f.interval_disjoint ? " is-unsat" : ""}">` +
              `<strong>${f.smt_verified ? "Z3 反例见证" : "反例见证"}</strong>` +
              `<span>${esc(DT.formatOptical(f.witness_summary))}</span>` +
            `</div>`
          : "";
        const diffHtml = f.unified_diff
          ? `<details style="margin-top:8px;"><summary style="color:var(--green);font-weight:600;">查看对齐补丁差异</summary>${DT.renderStructuredDiff(f.unified_diff)}</details>`
          : "";
        const leftLoc = f.left.source.path + ":" + f.left.source.line_start;
        const rightLoc = f.right.source.path + ":" + f.right.source.line_start;
        const sevCn = SEV_LABELS[f.severity] || f.severity;
        const refTag = f.refinement_relation === "strict_refinement"
          ? '<span class="tag">严格收紧</span>'
          : "";
        const witnessValAttr = f.witness_value != null ? String(f.witness_value) : "";

        return `
          <article class="finding" data-finding-id="${esc(f.id)}">
            <div class="finding-top">
              <div class="finding-head">
                <span class="mono" style="color:var(--quiet);">${esc(f.id)}</span>
                <span class="tag tag-${esc(f.severity)}">${esc(sevCn)}</span>
                <span class="tag">${esc(CONFLICT_LABELS[f.conflict_type] || f.conflict_type)}</span>
                ${refTag}
                <h3>${esc(DT.formatOptical(f.title))}</h3>
              </div>
              <button type="button" class="btn-soft" data-action="focus-concept" data-concept="${esc(f.concept_key)}">${esc(f.concept_label)}</button>
            </div>
            <p class="finding-summary">${esc(DT.formatOptical(f.summary))}</p>
            ${wHtml}
            <div class="sources">
              <div class="source">
                <div class="ev-head">
                  <span class="tag">${esc(MEDIUM_LABELS[f.left.source.medium] || f.left.source.medium)}</span>
                  <span class="mono ev-loc">${esc(leftLoc)}</span>
                </div>
                <div class="ev-val">${esc(DT.formatQty(f.left.quantity))}</div>
                <pre class="ev-code">${esc(f.left.source.excerpt)}</pre>
                ${fmtBlame(f.left.source)}
              </div>
              <div class="source">
                <div class="ev-head">
                  <span class="tag">${esc(MEDIUM_LABELS[f.right.source.medium] || f.right.source.medium)}</span>
                  <span class="mono ev-loc">${esc(rightLoc)}</span>
                </div>
                <div class="ev-val">${esc(DT.formatQty(f.right.quantity))}</div>
                <pre class="ev-code">${esc(f.right.source.excerpt)}</pre>
                ${fmtBlame(f.right.source)}
              </div>
            </div>
            ${diffHtml}
            <div class="finding-actions">
              <button type="button" class="btn-soft" data-action="sandbox" data-concept="${esc(f.concept_key)}" data-witness="${esc(witnessValAttr)}">在 Z3 沙盒中试算</button>
              ${!isEph ? `<button type="button" class="btn-soft" data-action="suppress" data-concept="${esc(f.concept_key)}" data-path="${esc(f.right.source.path)}">签收临时豁免</button>` : ""}
            </div>
          </article>
        `;
      })
      .join("");
  }

  function resetAllFilters() {
    if (groupFilter) groupFilter.value = "";
    activeSev = "all";
    topoFilter = null;
    activeStarPath = "";
    all("#sev-pills .pill-btn").forEach((b) => b.classList.toggle("active", b.dataset.sev === "all"));
    if ($("#finding-search")) $("#finding-search").value = "";
    renderTopoFilterBadge();
    if (currentBundle) renderFindings(currentBundle.report);
  }

  // Event delegation for finding cards (zero inline onclick)
  $("#findings-container")?.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-action]");
    if (!btn) return;
    const act = btn.dataset.action;
    if (act === "reset-all-filters") {
      resetAllFilters();
    } else if (act === "focus-concept") {
      if (groupFilter) {
        groupFilter.value = groupFilter.value === btn.dataset.concept ? "" : btn.dataset.concept;
        activeStarPath = "";
        if (currentBundle) renderFindings(currentBundle.report);
      }
    } else if (act === "sandbox") {
      const ck = btn.dataset.concept;
      const wv = btn.dataset.witness !== "" ? Number(btn.dataset.witness) : null;
      jumpToSandbox(ck, Number.isFinite(wv) ? wv : null);
    } else if (act === "suppress") {
      openSuppressModal(btn.dataset.concept, btn.dataset.path, btn);
    }
  });

  // =========================================================================
  // Dynamic Multi-Dimensional Z3 Counterexample Sandbox 2.0
  // =========================================================================
  let sandboxSchemaMap = new Map();

  function populateSandboxFromSchema(bundle) {
    const schema = bundle.sandbox_schema || { concepts: [] };
    sandboxSchemaMap = new Map();
    const sel = $("#sb-concept");
    if (!sel) return;
    const prev = sel.value;

    const concepts = (schema.concepts || []).filter((c) => c.concept_key !== "policy.version");
    concepts.forEach((c) => sandboxSchemaMap.set(c.concept_key, c));

    sel.innerHTML = concepts
      .map((c) => `<option value="${esc(c.concept_key)}">${esc(c.concept_label)}（${esc(c.concept_key)}）</option>`)
      .join("");
    if (prev && sandboxSchemaMap.has(prev)) sel.value = prev;
    renderSandboxControlsForConcept();
    if (sel.value) runSandbox(false);
  }

  function renderSandboxControlsForConcept(overrideVal, overrideCtx) {
    const key = $("#sb-concept")?.value;
    const info = sandboxSchemaMap.get(key);
    const numGroup = $("#sb-num-group");
    const dynWrap = $("#sb-dynamic-dims");
    const quickWrap = $("#sb-boundary-chips");
    if (!info) {
      if (numGroup) numGroup.hidden = true;
      if (dynWrap) dynWrap.innerHTML = "";
      return;
    }

    if (info.dimension === "boolean" || info.dimension === "version") {
      if (numGroup) numGroup.hidden = true;
    } else {
      if (numGroup) numGroup.hidden = false;
      const unitMap = { cny: "元", usd: "USD", calendar_day: "自然日", business_day: "工作日", percent: "%", count: "次", minute: "分钟", second: "秒" };
      if ($("#sb-unit-label")) {
        $("#sb-unit-label").textContent = unitMap[info.canonical_unit] || info.canonical_unit || info.dimension;
      }
      const minV = typeof info.value_min === "number" ? info.value_min : 0;
      const maxV = typeof info.value_max === "number" ? info.value_max : 100;
      const rangeMin = minV < 0 ? Math.floor(minV * 1.3) : 0;
      const rangeMax = Math.max(rangeMin + 10, Math.ceil(maxV * 1.4));
      const rangeEl = $("#sb-range");
      const numEl = $("#sb-value");
      if (rangeEl && numEl) {
        rangeEl.min = String(rangeMin);
        rangeEl.max = String(rangeMax);
        rangeEl.step = info.dimension === "rate" ? "0.5" : "1";
        const seedVal = info.witness_seed && typeof info.witness_seed.witness_value === "number"
          ? info.witness_seed.witness_value
          : Math.round((minV + maxV) / 2);
        const initVal = overrideVal != null ? overrideVal : seedVal;
        rangeEl.value = String(initVal);
        numEl.value = String(initVal);
      }

      // Boundary quick-probe chips
      if (quickWrap && currentBundle) {
        const vals = Array.from(
          new Set(
            (currentBundle.report.invariants || [])
              .filter((i) => i.concept_key === key)
              .map((i) => i.quantity.comparable_value ?? i.quantity.value)
              .filter((v) => typeof v === "number" && Number.isFinite(v))
          )
        ).sort((a, b) => a - b);
        quickWrap.innerHTML = vals
          .map((v) => `<button type="button" class="quick-chip num" data-sb-quick="${v}">${v.toLocaleString("en-US")}</button>`)
          .join("");
      }
    }

    // Dynamic multi-dimensional condition controls from sandbox_schema!
    if (dynWrap) {
      const dims = info.dimensions || [];
      const seedCtx = overrideCtx || (info.witness_seed && info.witness_seed.witness_context) || {};
      if (!dims.length) {
        dynWrap.innerHTML = '<p style="margin:0 0 10px;color:var(--quiet);">当前概念无额外条件维度（全局生效）。</p>';
      } else {
        dynWrap.innerHTML = dims
          .map((d) => {
            const lbl = DIM_LABELS[d.var] ? `${DIM_LABELS[d.var]}（${d.var}）` : d.var;
            const initV = seedCtx[d.var] != null ? String(seedCtx[d.var]) : "";
            if (d.kind === "number") {
              const sampleChips = (d.samples || [])
                .map((n) => `<button type="button" class="quick-chip num" data-dim-var="${esc(d.var)}" data-dim-val="${n}">${n}</button>`)
                .join("");
              return (
                `<div class="field-group">` +
                  `<label for="sb-dim-${esc(d.var)}">${esc(lbl)}</label>` +
                  `<input type="number" step="any" id="sb-dim-${esc(d.var)}" class="field-control num" data-sb-dim="${esc(d.var)}" placeholder="不限定" value="${esc(initV)}">` +
                  (sampleChips ? `<div class="quick-chips">${sampleChips}</div>` : "") +
                `</div>`
              );
            }
            const optsHtml = ['<option value="any">不限定</option>']
              .concat(
                (d.values || []).map((v) => {
                  const text = ENUM_VAL_LABELS[v] || v;
                  return `<option value="${esc(v)}"${initV.toLowerCase() === String(v).toLowerCase() ? " selected" : ""}>${esc(text)}</option>`;
                })
              )
              .join("");
            return (
              `<div class="field-group">` +
                `<label for="sb-dim-${esc(d.var)}">${esc(lbl)}</label>` +
                `<select id="sb-dim-${esc(d.var)}" class="field-control" data-sb-dim="${esc(d.var)}">${optsHtml}</select>` +
              `</div>`
            );
          })
          .join("");
      }
    }
  }

  function jumpToSandbox(conceptKey, witnessVal) {
    activateTab("sandbox");
    const sel = $("#sb-concept");
    if (sel && sandboxSchemaMap.has(conceptKey)) {
      sel.value = conceptKey;
    }
    renderSandboxControlsForConcept(witnessVal);
    runSandbox(false);
  }

  async function runSandbox(synthesizeWitness) {
    if (!currentBundle) return;
    const concept_key = $("#sb-concept")?.value;
    if (!concept_key) return;
    const numGroup = $("#sb-num-group");
    let input_value = null;
    if (!synthesizeWitness && numGroup && !numGroup.hidden) {
      const rawN = Number($("#sb-value")?.value);
      if (Number.isFinite(rawN)) input_value = rawN;
    }

    const context = {};
    if (!synthesizeWitness) {
      all("[data-sb-dim]").forEach((el) => {
        const v = String(el.value || "").trim();
        if (v && v !== "any") {
          context[el.dataset.sbDim] = el.type === "number" ? Number(v) : v;
        }
      });
    }

    try {
      const resp = await fetch("/api/sandbox/evaluate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          concept_key,
          input_value,
          context,
          scan_id: currentBundle.scan_id,
          target: currentBundle.is_ephemeral ? null : getTargetPath(),
          open_discovery: Boolean($("#open-discovery-toggle")?.checked),
          synthesize_witness: Boolean(synthesizeWitness),
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "试算失败");

      // If Z3 synthesized a witness, reflect its values back into controls!
      if (synthesizeWitness && data.synthesized_witness) {
        const sw = data.synthesized_witness;
        if (sw.witness_value != null && $("#sb-value") && $("#sb-range")) {
          $("#sb-value").value = String(sw.witness_value);
          $("#sb-range").value = String(sw.witness_value);
        }
        if (sw.witness_context) {
          Object.entries(sw.witness_context).forEach(([k, v]) => {
            const ctrl = document.querySelector(`[data-sb-dim="${CSS.escape(k)}"]`);
            if (ctrl) ctrl.value = String(v);
          });
        }
      }

      const banner = $("#sb-banner");
      if (banner) {
        const extra = synthesizeWitness && data.synthesized_witness && data.synthesized_witness.witness_summary
          ? "　" + DT.formatOptical(data.synthesized_witness.witness_summary)
          : "";
        banner.textContent = data.summary + extra;
        banner.className = "verdict-banner " + (data.divergence ? "split" : "aligned");
      }

      function formatLocationHtml(loc) {
        const raw = String(loc || "");
        const m = raw.match(/^(.*?)(:\d+(?:-\d+)?)$/);
        if (!m) return esc(raw);
        return `<span class="loc-path">${esc(m[1])}</span><span class="nowrap">${esc(m[2])}</span>`;
      }

      const rows = (data.verdicts || [])
        .map((v, idx) => {
          const cls = v.decision === "allow" ? "v-allow" : v.decision === "reject" ? "v-reject" : "v-na";
          const lbl = v.decision === "allow" ? "放行" : v.decision === "reject" ? "拒绝" : "不适用";
          const scopeCell = v.decision === "not_applicable" ? v.detail : (v.conditions || "全局");
          return (
            `<tr class="verdict-row" data-verdict-idx="${idx}">` +
              `<td data-label="源码定位" class="mono">${formatLocationHtml(v.location)}<div class="verdict-excerpt mono" hidden>${esc(v.excerpt || "")}</div></td>` +
              `<td data-label="介质" class="nowrap">${esc(MEDIUM_LABELS[v.medium] || v.medium)}</td>` +
              `<td data-label="规则约束" class="mono nowrap">${esc(DT.formatOptical(v.rule_display))}</td>` +
              `<td data-label="适用条件">${esc(scopeCell)}</td>` +
              `<td data-label="裁决"><span class="verdict-pill ${cls}">${lbl}</span></td>` +
            `</tr>`
          );
        })
        .join("");

      if ($("#sb-results")) {
        $("#sb-results").innerHTML =
          `<table class="data-table">` +
            `<thead><tr><th>源码定位（点击展开上下文）</th><th>介质</th><th>规则约束</th><th>适用条件</th><th>裁决</th></tr></thead>` +
            `<tbody>${rows}</tbody>` +
          `</table>`;
      }
    } catch (err) {
      showToast(err.message || String(err), "error");
    }
  }

  $("#sb-results")?.addEventListener("click", (ev) => {
    const tr = ev.target.closest("tr.verdict-row");
    if (!tr) return;
    const ex = tr.querySelector(".verdict-excerpt");
    if (ex) ex.hidden = !ex.hidden;
  });

  $("#sb-boundary-chips")?.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-sb-quick]");
    if (!btn) return;
    if ($("#sb-value")) $("#sb-value").value = btn.dataset.sbQuick;
    if ($("#sb-range")) $("#sb-range").value = btn.dataset.sbQuick;
    runSandbox(false);
  });

  $("#sb-dynamic-dims")?.addEventListener("change", () => runSandbox(false));
  $("#sb-dynamic-dims")?.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-dim-var]");
    if (!btn) return;
    const ctrl = document.querySelector(`[data-sb-dim="${CSS.escape(btn.dataset.dimVar)}"]`);
    if (ctrl) {
      ctrl.value = btn.dataset.dimVal;
      runSandbox(false);
    }
  });

  // =========================================================================
  // Fine-Grained Patch Cherry-Pick + Inline Confirm + 2PC Transactions Rollback
  // =========================================================================
  function getPatchableFindings(report) {
    return (report.findings || []).filter((f) =>
      (f.patch_suggestions || []).some((p) => p.auto_applicable)
    );
  }

  function renderPatchesAndTransactions(bundle) {
    const report = bundle.report || {};
    const patchable = getPatchableFindings(report);
    selectedPatchIds = new Set(patchable.map((f) => f.id));
    activeReviewedDiff = bundle.unified_diff || "";

    const picker = $("#patch-picker-list");
    if (picker) {
      if (!patchable.length) {
        picker.innerHTML = '<div class="empty">当前扫描结果没有可自动应用的候选补丁。</div>';
      } else {
        picker.innerHTML = patchable
          .map((f) => {
            const autoPs = (f.patch_suggestions || []).filter((p) => p.auto_applicable);
            const first = autoPs[0];
            const fileEditMap = new Map();
            autoPs.forEach((p) => {
              const rec = fileEditMap.get(p.target_path) || { path: p.target_path, lines: [], count: 0 };
              rec.count += 1;
              if (p.line_start != null && !rec.lines.includes(p.line_start)) rec.lines.push(p.line_start);
              fileEditMap.set(p.target_path, rec);
            });
            const fileList = Array.from(fileEditMap.values());
            const allSyntaxOk = autoPs.every((p) => p.verification_status === "syntax_ok");
            const badStatus = autoPs.find((p) => p.verification_status && p.verification_status !== "syntax_ok");
            const vBadge = allSyntaxOk
              ? '<span class="tag tag-ok">语法门禁通过</span>'
              : (badStatus ? `<span class="tag tag-high">${esc(badStatus.verification_status)}</span>` : '<span class="tag">待核验</span>');
            const scopeBadge = `<span class="tag">${fileList.length} 个文件 / ${autoPs.length} 处改动</span>`;
            const targetChips = fileList
              .map((rec) => {
                const lnTxt = rec.lines.length ? ":" + rec.lines.join(",") : "";
                return `<span class="mono" style="color:var(--quiet);">${esc(rec.path + lnTxt)}（${rec.count} 处）</span>`;
              })
              .join('<span style="color:var(--edge-strong);" aria-hidden="true">+</span>');
            const multiNote = fileList.length > 1
              ? `<div style="color:var(--quiet);margin-top:2px;">涉及写盘文件：${esc(fileList.map((r) => `${r.path} (${r.count} 处)`).join("、"))}</div>`
              : "";
            return (
              `<label class="patch-item">` +
                `<input type="checkbox" class="patch-check" value="${esc(f.id)}" checked>` +
                `<div class="patch-item-body">` +
                  `<div class="patch-item-head">` +
                    `<span class="mono">${esc(f.id)}</span>` +
                    `<strong>${esc(f.concept_label)}</strong>` +
                    scopeBadge +
                    vBadge +
                  `</div>` +
                  `<div class="patch-item-targets">${targetChips}</div>` +
                  `<div style="color:var(--ink-2);">${esc(DT.formatOptical(first.proposed_action))}</div>` +
                  multiNote +
                `</div>` +
              `</label>`
            );
          })
          .join("");
      }
    }

    renderActiveDiffBox(activeReviewedDiff);
    updatePatchButtonsState();
    renderTransactionsList(bundle);
  }

  function renderActiveDiffBox(diffText) {
    const box = $("#patch-diff-box");
    if (!box) return;
    if (diffText && diffText.trim()) {
      box.innerHTML = DT.renderStructuredDiff(diffText);
    } else {
      box.innerHTML = '<div class="empty">当前未选中可写回的补丁项。</div>';
    }
  }

  function updatePatchButtonsState() {
    const isEph = Boolean(currentBundle && currentBundle.is_ephemeral);
    const hasDiff = Boolean(activeReviewedDiff && activeReviewedDiff.trim());
    const hasSel = selectedPatchIds.size > 0;
    const countEl = $("#patch-selected-count");
    if (countEl && currentBundle) {
      const total = getPatchableFindings(currentBundle.report).length;
      countEl.textContent = `已选 ${selectedPatchIds.size} / ${total} 项`;
    }
    if ($("#copy-diff-btn")) $("#copy-diff-btn").disabled = !hasDiff;
    if ($("#download-diff-btn")) $("#download-diff-btn").disabled = !hasDiff;
    if ($("#dry-apply-btn")) $("#dry-apply-btn").disabled = isEph || !hasSel;
    if ($("#real-apply-btn")) $("#real-apply-btn").disabled = isEph || !hasSel || !hasDiff;
  }

  async function refreshSelectedDiffPreflight() {
    if (!currentBundle || currentBundle.is_ephemeral) return;
    const ids = Array.from(selectedPatchIds);
    if (!ids.length) {
      activeReviewedDiff = "";
      renderActiveDiffBox("");
      updatePatchButtonsState();
      return;
    }
    try {
      const resp = await fetch("/api/patch/apply", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target: getTargetPath(),
          dry_run: true,
          scan_id: currentBundle.scan_id,
          finding_ids: ids,
          open_discovery: Boolean($("#open-discovery-toggle")?.checked),
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "预演刷新失败");
      activeReviewedDiff = data.unified_diff || "";
      renderActiveDiffBox(activeReviewedDiff);
      updatePatchButtonsState();
      return data;
    } catch (err) {
      showToast(err.message || String(err), "error");
      return null;
    }
  }

  $("#patch-picker-list")?.addEventListener("change", (ev) => {
    const cb = ev.target.closest(".patch-check");
    if (!cb) return;
    if (cb.checked) selectedPatchIds.add(cb.value);
    else selectedPatchIds.delete(cb.value);
    if ($("#patch-confirm-bar")) $("#patch-confirm-bar").hidden = true;
    refreshSelectedDiffPreflight();
  });

  $("#patch-select-all")?.addEventListener("click", () => {
    all(".patch-check").forEach((cb) => {
      cb.checked = true;
      selectedPatchIds.add(cb.value);
    });
    refreshSelectedDiffPreflight();
  });
  $("#patch-select-none")?.addEventListener("click", () => {
    all(".patch-check").forEach((cb) => (cb.checked = false));
    selectedPatchIds.clear();
    if ($("#patch-confirm-bar")) $("#patch-confirm-bar").hidden = true;
    refreshSelectedDiffPreflight();
  });

  async function executePatchApply(dryRun) {
    if (!currentBundle) return;
    const ids = Array.from(selectedPatchIds);
    if (!ids.length) return;
    try {
      const resp = await fetch("/api/patch/apply", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target: getTargetPath(),
          dry_run: dryRun,
          scan_id: currentBundle.scan_id,
          reviewed_root: currentBundle.report.project_root,
          reviewed_diff: activeReviewedDiff,
          finding_ids: ids,
          open_discovery: Boolean($("#open-discovery-toggle")?.checked),
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "补丁操作失败");
      const r = data.apply_result;
      if (dryRun) {
        activeReviewedDiff = data.unified_diff || activeReviewedDiff;
        renderActiveDiffBox(activeReviewedDiff);
        updatePatchButtonsState();
      } else {
        if ($("#patch-confirm-bar")) $("#patch-confirm-bar").hidden = true;
        renderBundle(data);
      }
      clearToast();
      if ($("#patch-feedback")) {
        const txText = r.tx_id ? `　事务编号 ${esc(r.tx_id)}` : "";
        $("#patch-feedback").innerHTML =
          `<div class="verdict-banner aligned">${r.dry_run ? "预演通过（未修改磁盘）" : "2PC 原子写回完成"}：涉及 ${r.files_modified.length} 个文件，生效 ${r.edits_applied} 处，跳过 ${r.edits_skipped} 处${txText}</div>`;
      }
    } catch (err) {
      if ($("#patch-feedback")) {
        $("#patch-feedback").innerHTML = `<div class="verdict-banner split">${esc(err.message || String(err))}</div>`;
      }
    }
  }

  $("#dry-apply-btn")?.addEventListener("click", () => executePatchApply(true));
  $("#real-apply-btn")?.addEventListener("click", () => {
    const bar = $("#patch-confirm-bar");
    const msg = $("#patch-confirm-text");
    if (!bar || !msg) return;
    const fileCounts = new Map();
    let totalEdits = 0;
    if (currentBundle && currentBundle.report) {
      getPatchableFindings(currentBundle.report)
        .filter((f) => selectedPatchIds.has(f.id))
        .forEach((f) => {
          (f.patch_suggestions || [])
            .filter((p) => p.auto_applicable)
            .forEach((p) => {
              fileCounts.set(p.target_path, (fileCounts.get(p.target_path) || 0) + 1);
              totalEdits += 1;
            });
        });
    }
    const filesDesc = Array.from(fileCounts.entries())
      .map(([fp, cnt]) => `${fp} (${cnt} 处)`)
      .join("、");
    msg.textContent = fileCounts.size
      ? `确认将已选 ${selectedPatchIds.size} 项补丁原子写回 ${fileCounts.size} 个本地文件（共 ${totalEdits} 处改动：${filesDesc}）？写回自动生成 2PC 快照，支持一键回滚。`
      : `确认将已选 ${selectedPatchIds.size} 项补丁原子写回本地文件？写回自动生成 2PC 快照，支持一键回滚。`;
    bar.hidden = false;
    $("#patch-confirm-yes")?.focus();
  });
  $("#patch-confirm-no")?.addEventListener("click", () => {
    if ($("#patch-confirm-bar")) $("#patch-confirm-bar").hidden = true;
  });
  $("#patch-confirm-yes")?.addEventListener("click", () => executePatchApply(false));

  function renderTransactionsList(bundle) {
    const wrap = $("#tx-list-wrap");
    const rbLatestBtn = $("#rollback-latest-btn");
    const txs = bundle.transactions || [];
    const committed = txs.filter((t) => t.status === "committed");
    if (rbLatestBtn) rbLatestBtn.disabled = Boolean(bundle.is_ephemeral) || !committed.length;
    if (!wrap) return;
    if (!txs.length) {
      wrap.innerHTML = '<div class="empty">尚无 2PC 补丁写回事务记录。</div>';
      return;
    }
    wrap.innerHTML = txs
      .map((tx) => {
        const files = (tx.files || []).map((f) => f.rel_path).join("、");
        const isCommitted = tx.status === "committed";
        const statusBadge = isCommitted
          ? '<span class="tag tag-ok">已提交</span>'
          : '<span class="tag">已回滚</span>';
        const rbBtn = isCommitted && !bundle.is_ephemeral
          ? `<button type="button" class="btn-soft" data-rollback-tx="${esc(tx.tx_id)}">回滚此事务</button>`
          : "";
        return (
          `<div class="tx-item">` +
            `<div>` +
              `<div style="display:flex;flex-wrap:wrap;gap:6px 10px;align-items:center;">` +
                `<span class="mono">${esc(tx.tx_id)}</span>${statusBadge}` +
                `<span style="color:var(--quiet);">${esc(tx.created_at || "")}</span>` +
              `</div>` +
              `<div class="mono" style="color:var(--ink-2);margin-top:4px;">涉及文件：${esc(files || "无")}</div>` +
            `</div>` +
            rbBtn +
          `</div>`
        );
      })
      .join("");
  }

  function promptRollback(txId) {
    pendingRollbackTxId = txId || null;
    const bar = $("#rollback-confirm-bar");
    const msg = $("#rollback-confirm-text");
    if (!bar || !msg) return;
    msg.textContent = txId
      ? `确认将事务 ${txId} 涉及的全部文件按字节恢复至写回前状态？`
      : "确认回滚最近一次已提交的 2PC 补丁事务？";
    bar.hidden = false;
    $("#rollback-confirm-yes")?.focus();
  }

  $("#rollback-latest-btn")?.addEventListener("click", () => promptRollback(null));
  $("#tx-list-wrap")?.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-rollback-tx]");
    if (!btn) return;
    promptRollback(btn.dataset.rollbackTx);
  });
  $("#rollback-confirm-no")?.addEventListener("click", () => {
    pendingRollbackTxId = null;
    if ($("#rollback-confirm-bar")) $("#rollback-confirm-bar").hidden = true;
  });
  $("#rollback-confirm-yes")?.addEventListener("click", async () => {
    try {
      const resp = await fetch("/api/patch/rollback", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target: getTargetPath(),
          tx_id: pendingRollbackTxId,
          open_discovery: Boolean($("#open-discovery-toggle")?.checked),
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "回滚失败");
      pendingRollbackTxId = null;
      if ($("#rollback-confirm-bar")) $("#rollback-confirm-bar").hidden = true;
      renderBundle(data);
      const rb = data.rollback_result || {};
      const restoredFiles = rb.restored_files || rb.files_restored || [];
      showToast(`已回滚事务 ${rb.tx_id || ""}，恢复 ${restoredFiles.length} 个文件`, "ok");
    } catch (err) {
      showToast(err.message || String(err), "error");
    }
  });

  // =========================================================================
  // Trend Chart 2.0 (Axes, Integer Y Ticks, X Run Labels, Legend, Dark Mode)
  // =========================================================================
  function renderTrendAndLedger(bundle) {
    const trend = bundle.trend || { runs: [] };
    const chartWrap = $("#trend-chart-wrap");
    const deltaWrap = $("#trend-delta-wrap");
    const runs = trend.runs || [];
    const st = (bundle.report && bundle.report.stats) || {};
    const liveActive = st.findings_total ?? 0;
    const liveSup = st.suppressed_total ?? 0;

    if (chartWrap && deltaWrap) {
      if (!runs.length) {
        chartWrap.innerHTML = '<div class="empty">尚无 SQLite 历史快照（对本地目录执行扫描后自动记录）。</div>';
        deltaWrap.innerHTML = "";
      } else {
        const cs = getComputedStyle(document.documentElement);
        const colGreen = (cs.getPropertyValue("--green") || "#075e4d").trim();
        const colWarn = (cs.getPropertyValue("--topo-crit") || "#b91c1c").trim();
        const colEdge = (cs.getPropertyValue("--edge") || "#cdd9d3").trim();
        const colQuiet = (cs.getPropertyValue("--quiet") || "#425756").trim();

        const maxVal = Math.max(2, ...runs.map((r) => r.findings_total || 0));
        const yMax = Math.ceil(maxVal / 2) * 2;
        const w = 780;
        const h = 220;
        const padL = 56;
        const padR = 24;
        const padT = 22;
        const padB = 42;
        const plotW = w - padL - padR;
        const plotH = h - padT - padB;

        const yTicks = [0, Math.round(yMax / 2), yMax];
        let gridSvg = "";
        yTicks.forEach((tv) => {
          const y = padT + plotH - (tv / yMax) * plotH;
          gridSvg += `<line x1="${padL}" y1="${y.toFixed(1)}" x2="${w - padR}" y2="${y.toFixed(1)}" stroke="${colEdge}" stroke-width="1"/>`;
          gridSvg += `<text x="${padL - 10}" y="${(y + 5).toFixed(1)}" text-anchor="end" font-size="16" fill="${colQuiet}">${tv}</text>`;
        });

        const stepX = runs.length > 1 ? plotW / (runs.length - 1) : 0;
        const xFor = (i) => (runs.length > 1 ? padL + i * stepX : padL + plotW / 2);
        const yFor = (v) => padT + plotH - ((v || 0) / yMax) * plotH;

        const ptsAll = runs.map((r, i) => `${xFor(i).toFixed(1)},${yFor(r.findings_total).toFixed(1)}`).join(" ");
        const ptsCrit = runs.map((r, i) => `${xFor(i).toFixed(1)},${yFor(r.critical).toFixed(1)}`).join(" ");

        let xTicksSvg = "";
        const maxLabels = Math.min(runs.length, 6);
        const stride = Math.max(1, Math.ceil(runs.length / maxLabels));
        runs.forEach((r, i) => {
          if (i % stride === 0 || i === runs.length - 1) {
            xTicksSvg += `<text x="${xFor(i).toFixed(1)}" y="${h - 12}" text-anchor="middle" font-size="16" fill="${colQuiet}">#${r.id}</text>`;
          }
        });

        const dots = runs
          .map((r, i) => {
            const cx = xFor(i).toFixed(1);
            const cyAll = yFor(r.findings_total).toFixed(1);
            const cyCrit = yFor(r.critical).toFixed(1);
            return (
              `<circle cx="${cx}" cy="${cyAll}" r="5" fill="${colGreen}"><title>Run #${r.id}（${esc(r.scanned_at || "")}）总冲突 ${r.findings_total} / 严重 ${r.critical}</title></circle>` +
              `<circle cx="${cx}" cy="${cyCrit}" r="4" fill="${colWarn}"><title>Run #${r.id} 严重冲突 ${r.critical}</title></circle>`
            );
          })
          .join("");

        chartWrap.innerHTML =
          `<div class="trend-legend">` +
            `<span><span class="trend-legend-line" style="background:${colGreen};"></span>总冲突数</span>` +
            `<span><span class="trend-legend-line" style="border-top:3px dashed ${colWarn};height:0;"></span>严重冲突</span>` +
            `<span style="color:var(--quiet);">当前实时状态：生效活跃冲突 <strong>${liveActive}</strong> 对　已豁免 <strong>${liveSup}</strong> 对</span>` +
          `</div>` +
          `<svg viewBox="0 0 ${w} ${h}" class="trend-chart" role="img" aria-label="历史矛盾趋势折线图">` +
            gridSvg +
            `<line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + plotH}" stroke="${colEdge}" stroke-width="1.2"/>` +
            `<polyline fill="none" stroke="${colGreen}" stroke-width="2.6" points="${ptsAll}"/>` +
            `<polyline fill="none" stroke="${colWarn}" stroke-width="2.2" stroke-dasharray="6 4" points="${ptsCrit}"/>` +
            dots +
            xTicksSvg +
          `</svg>`;

        const d = trend.delta;
        const latestRun = runs[runs.length - 1];
        let supAlignNote = "";
        if (latestRun && latestRun.findings_total !== liveActive) {
          supAlignNote = liveSup > 0
            ? `（当前已应用 ${liveSup} 条豁免，实时活跃冲突为 ${liveActive} 对；再次执行扫描后将写入最新 SQLite 快照）`
            : `（当前实时活跃冲突为 ${liveActive} 对，与最近快照 ${latestRun.findings_total} 对存在差异；再次扫描后将同步写入最新 SQLite 快照）`;
        }
        if (d) {
          deltaWrap.innerHTML =
            `<p style="margin:0;color:var(--ink-2);">最近两次 SQLite 快照对比（Run #${d.from_run_id} → #${d.to_run_id}）：新增 <strong>${d.newly_introduced.length}</strong> 对，已修复 <strong>${d.resolved.length}</strong> 对，存量 <strong>${d.persisting_count}</strong> 对。${esc(supAlignNote)}</p>`;
        } else {
          deltaWrap.innerHTML =
            `<p style="margin:0;color:var(--ink-2);">已记录 ${runs.length} 次扫描快照，再次扫描后将自动计算增量漂移差分。${esc(supAlignNote)}</p>`;
        }
      }
    }

    const ledgerWrap = $("#ledger-wrap");
    const rules = bundle.ledger_suppressions || [];
    if (ledgerWrap) {
      if (!rules.length) {
        ledgerWrap.innerHTML = '<div class="empty">当前目录未配置 .driftradar-ignore.yaml 豁免项。</div>';
      } else {
        ledgerWrap.innerHTML =
          `<table class="data-table">` +
            `<thead><tr><th>编号</th><th>概念键</th><th>路径范围</th><th>到期日</th><th>原因</th><th>操作</th></tr></thead>` +
            `<tbody>${rules.map((r) =>
              `<tr>` +
                `<td data-label="编号" class="mono">${esc(r.id)}</td>` +
                `<td data-label="概念键" class="mono">${esc(r.concept_key)}</td>` +
                `<td data-label="路径范围" class="mono">${esc(r.path || "*")}</td>` +
                `<td data-label="到期日" class="mono">${esc(r.expires || "无期限")}</td>` +
                `<td data-label="原因">${esc(r.reason)}</td>` +
                `<td data-label="操作"><button type="button" class="btn-soft" data-undo-sup="${esc(r.id)}">撤销</button></td>` +
              `</tr>`
            ).join("")}</tbody>` +
          `</table>`;
      }
    }
  }

  $("#ledger-wrap")?.addEventListener("click", (ev) => {
    const btn = ev.target.closest("[data-undo-sup]");
    if (!btn) return;
    undoSuppression(btn.dataset.undoSup);
  });

  // =========================================================================
  // Accessible Suppression Modal (Escape, Backdrop Close, Focus Trap & Restore)
  // =========================================================================
  const supModal = $("#sup-modal");
  let lastModalTrigger = null;

  function openSuppressModal(conceptKey, path, triggerEl) {
    lastModalTrigger = triggerEl || document.activeElement;
    if ($("#sup-concept")) $("#sup-concept").value = conceptKey;
    if ($("#sup-path")) $("#sup-path").value = path || "";
    if ($("#sup-reason")) $("#sup-reason").value = "";
    if (supModal) {
      supModal.classList.add("open");
      ($("#sup-reason") || $("#sup-path"))?.focus();
    }
  }

  function closeSuppressModal() {
    if (supModal) supModal.classList.remove("open");
    if (lastModalTrigger && typeof lastModalTrigger.focus === "function") {
      lastModalTrigger.focus();
    }
    lastModalTrigger = null;
  }

  $("#sup-cancel-btn")?.addEventListener("click", closeSuppressModal);
  supModal?.addEventListener("click", (ev) => {
    if (ev.target === supModal) closeSuppressModal();
  });
  document.addEventListener("keydown", (ev) => {
    if (!supModal || !supModal.classList.contains("open")) return;
    if (ev.key === "Escape") {
      ev.preventDefault();
      closeSuppressModal();
      return;
    }
    if (ev.key === "Tab") {
      const focusables = all("#sup-modal button, #sup-modal input, #sup-modal select").filter((el) => !el.disabled);
      if (!focusables.length) return;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (ev.shiftKey && document.activeElement === first) {
        ev.preventDefault();
        last.focus();
      } else if (!ev.shiftKey && document.activeElement === last) {
        ev.preventDefault();
        first.focus();
      }
    }
  });

  $("#sup-confirm-btn")?.addEventListener("click", async () => {
    const payload = {
      target: getTargetPath(),
      concept_key: ($("#sup-concept")?.value || "").trim(),
      path: ($("#sup-path")?.value || "").trim() || null,
      expires: ($("#sup-expires")?.value || "") || null,
      reason: ($("#sup-reason")?.value || "").trim() || "经评审临时豁免",
      open_discovery: Boolean($("#open-discovery-toggle")?.checked),
      reviewed_root: currentBundle?.report?.project_root || null,
    };
    try {
      const resp = await fetch("/api/suppressions/add", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "写入豁免失败");
      closeSuppressModal();
      renderBundle(data);
      showToast("已签收豁免 " + data.added_rule.id + " 并重新编译", "ok");
    } catch (err) {
      showToast(err.message || String(err), "error");
    }
  });

  async function undoSuppression(supId) {
    const target = encodeURIComponent(getTargetPath());
    const openDisc = Boolean($("#open-discovery-toggle")?.checked);
    try {
      const resp = await fetch(`/api/suppressions/${encodeURIComponent(supId)}?target=${target}&open_discovery=${openDisc}`, {
        method: "DELETE",
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.detail || "撤销失败");
      renderBundle(data);
      showToast("已撤销豁免 " + supId + "，冲突已恢复监控", "ok");
    } catch (err) {
      showToast(err.message || String(err), "error");
    }
  }

  // Event wiring
  $("#scan-btn")?.addEventListener("click", runScan);
  $("#mobile-scan-run")?.addEventListener("click", runScan);
  $("#pick-files-btn")?.addEventListener("click", () => $("#file-picker")?.click());
  $("#file-picker")?.addEventListener("change", (e) => uploadFiles(e.target.files));

  groupFilter?.addEventListener("change", () => {
    activeStarPath = "";
    if (currentBundle) renderFindings(currentBundle.report);
  });
  $("#clear-filter")?.addEventListener("click", resetAllFilters);

  all("#sev-pills .pill-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      all("#sev-pills .pill-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeSev = btn.dataset.sev;
      if (currentBundle) renderFindings(currentBundle.report);
    });
  });
  $("#finding-search")?.addEventListener("input", () => {
    if (currentBundle) renderFindings(currentBundle.report);
  });

  $("#sb-concept")?.addEventListener("change", () => {
    renderSandboxControlsForConcept();
    runSandbox(false);
  });
  $("#sb-range")?.addEventListener("input", (e) => {
    if ($("#sb-value")) $("#sb-value").value = e.target.value;
    runSandbox(false);
  });
  $("#sb-value")?.addEventListener("input", (e) => {
    if ($("#sb-range")) $("#sb-range").value = e.target.value;
    runSandbox(false);
  });
  $("#sb-run-btn")?.addEventListener("click", () => runSandbox(false));
  $("#sb-witness-btn")?.addEventListener("click", () => runSandbox(true));

  $("#export-html-btn")?.addEventListener("click", () => {
    const q = currentBundle?.scan_id ? `&scan_id=${encodeURIComponent(currentBundle.scan_id)}` : "";
    window.location.href = `/api/export?format=html${q}`;
  });
  $("#export-sarif-btn")?.addEventListener("click", () => {
    const q = currentBundle?.scan_id ? `&scan_id=${encodeURIComponent(currentBundle.scan_id)}` : "";
    window.location.href = `/api/export?format=sarif${q}`;
  });
  $("#copy-diff-btn")?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(activeReviewedDiff || "");
      showToast("已复制所选补丁 Diff", "ok");
    } catch (_) {
      showToast("无法使用剪贴板，请直接下载 alignment.diff", "error");
    }
  });
  $("#download-diff-btn")?.addEventListener("click", () => {
    const blob = new Blob([activeReviewedDiff || ""], { type: "text/x-diff;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "alignment.diff";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  // Initial scan on load
  runScan();
})();

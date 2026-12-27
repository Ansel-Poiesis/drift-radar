(() => {
  "use strict";

  const DT = window.DriftTopology || {};
  const $ = (s) => document.querySelector(s);
  const all = (s) => [...document.querySelectorAll(s)];

  const reportDataEl = $("#report-data");
  const reportData = reportDataEl ? JSON.parse(reportDataEl.textContent) : {
    project_root: "",
    generated_at: "",
    engine_version: "",
    artifacts: [],
    findings: [],
    concept_clusters: [],
    stats: {},
  };

  const cards = all(".finding");
  const groups = all(".group");
  const select = $("#pair");
  const compact = $("#small-group");
  const severity = $("#severity");
  const type = $("#type-filter");
  const search = $("#search-box");
  const toolbar = $("#filters");
  const pager = $("#pager");
  const starSlot = $("#star-ruler-slot");
  const topoPanel = $("#topo-panel");
  const evidenceMain = $("#evidence-main");
  const topoFilterSlot = $("#topo-filter-slot");

  const clusterByKey = new Map();
  (reportData.concept_clusters || []).forEach((c) => {
    if (c && c.concept_key) clusterByKey.set(c.concept_key, c);
  });

  const findingMetaById = new Map();
  (reportData.findings || []).forEach((f) => {
    findingMetaById.set(f.id, f);
  });

  function normalize(text) {
    return String(text || "").toLowerCase().replace(/(\d),(?=\d)/g, "$1");
  }

  const index = new Map(
    cards.map((el) => [el, normalize([el.dataset.key, el.dataset.id, el.dataset.leftPath, el.dataset.rightPath, el.textContent].join(" "))])
  );

  // Hydrate structured red/green line-number diffs for every finding card
  if (DT.renderStructuredDiff) {
    all(".diff-slot").forEach((slot) => {
      const pre = slot.querySelector("pre.raw-diff");
      if (pre) {
        slot.innerHTML = DT.renderStructuredDiff(pre.textContent || "");
      }
    });
  }

  // Deterministic report fingerprint for localStorage persistence
  function hashText(str) {
    let h = 2166136261;
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(36);
  }
  const storageKey = "driftradar_review_v3_" + hashText(
    (reportData.project_root || "") + "|" + cards.map((c) => c.dataset.id).join(",")
  );

  const STATUS_LABELS = {
    fix: "确认修复",
    suppress: "申请豁免",
    accept: "已知接受",
  };

  let decisions = {};
  try {
    const saved = localStorage.getItem(storageKey);
    if (saved) decisions = JSON.parse(saved) || {};
  } catch (_) {
    decisions = {};
  }

  const MAX_UNDO = 50;
  const undoStack = [];
  let toastTimer = null;

  function saveDecisions() {
    try {
      localStorage.setItem(storageKey, JSON.stringify(decisions));
    } catch (_) {
      // Ignore private-mode storage errors
    }
  }

  function showUndoToast(msg) {
    let toast = $("#undo-toast");
    if (!toast) {
      toast = document.createElement("div");
      toast.id = "undo-toast";
      toast.className = "undo-toast";
      toast.setAttribute("role", "status");
      toast.setAttribute("aria-live", "polite");
      document.body.appendChild(toast);
    }
    const undoBtnHtml = undoStack.length
      ? '<button type="button" id="undo-toast-btn">撤销 (Ctrl+Z)</button>'
      : "";
    toast.innerHTML = `<span>${DT.esc ? DT.esc(msg) : msg}</span>${undoBtnHtml}`;
    toast.hidden = false;
    const btn = toast.querySelector("#undo-toast-btn");
    if (btn) btn.onclick = performUndo;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      toast.hidden = true;
    }, 4500);
  }

  function updateReviewProgress() {
    const el = $("#review-progress");
    if (!el || !cards.length) return;
    let fix = 0;
    let sup = 0;
    let acc = 0;
    Object.values(decisions).forEach((d) => {
      if (!d || !d.status) return;
      if (d.status === "fix") fix += 1;
      else if (d.status === "suppress") sup += 1;
      else if (d.status === "accept") acc += 1;
    });
    const done = fix + sup + acc;
    el.textContent = done > 0
      ? `已审 ${done}/${cards.length}（修${fix} 豁${sup} 受${acc}）`
      : `待审 ${cards.length} 对`;
    el.title = done > 0
      ? `已审阅 ${done}/${cards.length}（确认修复 ${fix}，申请豁免 ${sup}，已知接受 ${acc}）`
      : `待审阅 ${cards.length} 对冲突`;
  }

  function renderReviewBar(card) {
    if (!card) return;
    let bar = card.querySelector(".review-bar");
    if (!bar) {
      bar = document.createElement("div");
      bar.className = "review-bar enhanced";
      bar.setAttribute("aria-label", "审阅裁决标记");
      card.querySelector(".case-head").after(bar);
    }
    const fid = card.dataset.id;
    const cur = decisions[fid] || {};
    const status = cur.status || "";
    const note = cur.note || "";
    const choices = [
      ["fix", "确认修复"],
      ["suppress", "申请豁免"],
      ["accept", "已知接受"],
    ];
    const btnsHtml = choices
      .map(
        ([k, lbl]) =>
          `<button type="button" class="review-btn" data-choice="${k}" aria-pressed="${status === k ? "true" : "false"}">${lbl}</button>`
      )
      .join("");
    const noteHtml =
      status === "suppress"
        ? `<div class="review-note-wrap"><input type="text" class="review-note-input" placeholder="填写豁免原因（导出 .driftradar-ignore.yaml 时自动带入）" value="${DT.esc(note)}" aria-label="豁免原因"></div>`
        : "";
    bar.innerHTML = `<div class="review-btns">${btnsHtml}</div>${noteHtml}`;

    bar.querySelectorAll(".review-btn").forEach((btn) => {
      btn.onclick = () => {
        const nextStatus = status === btn.dataset.choice ? "" : btn.dataset.choice;
        commitDecision(fid, nextStatus, nextStatus === "suppress" ? note : "");
      };
    });

    const noteInput = bar.querySelector(".review-note-input");
    if (noteInput) {
      noteInput.onchange = () => {
        commitDecision(fid, "suppress", noteInput.value.trim());
      };
    }
  }

  function commitDecision(fid, nextStatus, nextNote) {
    const prevSnapshot = JSON.parse(JSON.stringify(decisions));
    undoStack.push({ snapshot: prevSnapshot, fid });
    if (undoStack.length > MAX_UNDO) undoStack.shift();

    if (!nextStatus) {
      delete decisions[fid];
    } else {
      decisions[fid] = { status: nextStatus, note: nextNote || "" };
    }
    saveDecisions();
    updateReviewProgress();
    const card = cards.find((c) => c.dataset.id === fid);
    if (card) renderReviewBar(card);
    const label = nextStatus ? STATUS_LABELS[nextStatus] : "清除标记";
    showUndoToast(`${fid} 已更新：${label}`);
  }

  function performUndo() {
    if (!undoStack.length) {
      showUndoToast("没有可撤销的审阅操作");
      return;
    }
    const last = undoStack.pop();
    decisions = last.snapshot || {};
    saveDecisions();
    updateReviewProgress();
    if (active) renderReviewBar(active);
    showUndoToast(`已撤销 ${last.fid} 的审阅操作（剩余可撤销 ${undoStack.length} 步）`);
  }

  // Upgraded Counterexample Probe 2.0 (single-bound + between interval + multi-dim context + boolean + cross-unit)
  function evalRule(rule, value) {
    const op = rule.op;
    if (op === "between") {
      const loOk = rule.lower_inc === false ? value > rule.val : value >= rule.val;
      const hiOk = rule.upper_inc === false ? value < rule.upper : value <= rule.upper;
      return loOk && hiOk;
    }
    if (op === "<") return value < rule.val;
    if (op === "<=") return value <= rule.val;
    if (op === ">") return value > rule.val;
    if (op === ">=") return value >= rule.val;
    if (op === "==") return Math.abs(value - rule.val) < 1e-9;
    if (op === "!=") return Math.abs(value - rule.val) >= 1e-9;
    return false;
  }

  const formatNum = (n) => Number(n).toLocaleString("zh-CN", { maximumFractionDigits: 12 });

  function formatProbeRuleLabel(rule) {
    if (rule.op === "between") {
      const lb = rule.lower_inc === false ? "(" : "[";
      const rb = rule.upper_inc === false ? ")" : "]";
      return `${lb}${formatNum(rule.val)} ~ ${formatNum(rule.upper)}${rb}`;
    }
    if (rule.op === "allow") return "允许";
    if (rule.op === "forbid") return "禁止";
    return (DT.formatOptical ? DT.formatOptical(rule.op) : rule.op) + " " + formatNum(rule.val);
  }

  const probe = document.createElement("section");
  probe.className = "probe";
  let trial = null;

  function calculate() {
    if (!trial || trial.mode !== "numeric") return;
    const input = probe.querySelector("#trial");
    const outcomes = probe.querySelector(".outcomes");
    const value = input.valueAsNumber;
    const valid = input.validity.valid && Number.isFinite(value);
    input.setAttribute("aria-invalid", String(!valid));
    [...outcomes.children].forEach((row, i) => {
      const rule = trial.rules[i];
      const result = valid && evalRule(rule, value);
      row.dataset.pass = valid ? String(result) : "";
      row.lastChild.textContent = valid ? (result ? "符合" : "不符合") : "待输入";
    });
  }

  function setInput(val) {
    const input = probe.querySelector("#trial");
    if (!input) return;
    input.value = val;
    calculate();
  }

  function showTrial(card) {
    probe.remove();
    if (!card || !card.dataset.probe) return;
    try {
      trial = JSON.parse(card.dataset.probe);
    } catch (_) {
      return;
    }
    const mediums = card.querySelectorAll(".medium");
    const sideName = (i) => (i ? "乙　" : "甲　") + (mediums[i] ? mediums[i].firstChild.textContent : "");

    const ctxChips = (trial.context || [])
      .map((item) => `<span class="probe-ctx-chip">${DT.esc(item)}</span>`)
      .join("");
    const ctxHtml = ctxChips ? `<div class="probe-context">${ctxChips}</div>` : "";
    const noteHtml = trial.note ? `<div class="probe-note">${DT.esc(trial.note)}</div>` : "";

    if (trial.mode === "boolean") {
      probe.className = "probe is-static";
      const rowsHtml = trial.rules
        .map((r, i) => {
          const isAllow = r.op === "allow";
          return `<div data-pass="${isAllow ? "true" : "false"}"><span>${DT.esc(sideName(i))}</span><span>${DT.esc(formatProbeRuleLabel(r))}</span><strong>${isAllow ? "放行" : "拒绝"}</strong></div>`;
        })
        .join("");
      probe.innerHTML = `${ctxHtml}<div class="outcomes" aria-live="polite">${rowsHtml}</div>${noteHtml}`;
      card.querySelector(".sources").before(probe);
      return;
    }

    probe.className = "probe";
    probe.innerHTML =
      `<div class="experiment">` +
        `<label for="trial">试算输入</label>` +
        `<div class="entry"><input id="trial" type="number" step="any" required><span id="unit">${DT.esc(trial.unit || "")}</span></div>` +
        `<button type="button" id="restore">恢复反例</button>` +
      `</div>` +
      `<div class="outcomes" aria-live="polite"></div>` +
      ctxHtml +
      noteHtml;

    const outcomes = probe.querySelector(".outcomes");
    outcomes.replaceChildren(
      ...trial.rules.map((rule, i) => {
        const row = document.createElement("div");
        const side = document.createElement("span");
        const edge = document.createElement("button");
        side.textContent = sideName(i);
        edge.type = "button";
        edge.textContent = formatProbeRuleLabel(rule);
        edge.setAttribute("aria-label", "试算" + (i ? "乙" : "甲") + "侧边界 " + rule.val);
        edge.title = "点击试算边界";
        edge.onclick = () => setInput(rule.val);
        row.append(side, edge, document.createElement("strong"));
        return row;
      })
    );
    const input = probe.querySelector("#trial");
    input.oninput = calculate;
    probe.querySelector("#restore").onclick = () => setInput(trial.input);
    card.querySelector(".sources").before(probe);
    setInput(trial.input);
  }

  // Topology filtering state (node or exact bidirectional A <-> B pair)
  let topoFilter = null; // null | { kind: 'node', path } | { kind: 'edge', a, b }
  let active = null;
  let filtered = new Map();
  let rows = [];
  let activeStarPath = "";

  function renderTopoFilterBadge() {
    if (!topoFilterSlot) return;
    if (!topoFilter) {
      topoFilterSlot.innerHTML = "";
      topoFilterSlot.hidden = true;
      return;
    }
    const label = topoFilter.kind === "edge"
      ? `拓扑双向筛选：${DT.baseName(topoFilter.a)} ↔ ${DT.baseName(topoFilter.b)}`
      : `拓扑文件筛选：${DT.baseName(topoFilter.path)}`;
    topoFilterSlot.hidden = false;
    topoFilterSlot.innerHTML =
      `<div class="topo-filter-pill"><span>${DT.esc(label)}</span>` +
      `<button type="button" id="clear-topo-filter">取消筛选</button></div>`;
    const btn = $("#clear-topo-filter");
    if (btn) {
      btn.onclick = () => {
        topoFilter = null;
        renderTopoFilterBadge();
        apply();
      };
    }
  }

  function renderConceptStar(conceptKey) {
    if (!starSlot || !DT.renderStarRuler) return;
    const cluster = clusterByKey.get(conceptKey);
    if (!cluster) {
      starSlot.innerHTML = "";
      starSlot.hidden = true;
      return;
    }
    starSlot.hidden = false;
    starSlot.innerHTML = DT.renderStarRuler(cluster, { selectedPath: activeStarPath });
    starSlot.querySelectorAll("[data-star-path]").forEach((btn) => {
      btn.onclick = () => {
        const p = btn.dataset.starPath;
        if (btn.dataset.starRole === "anchor") {
          activeStarPath = "";
          show(rows[0]);
          renderConceptStar(conceptKey);
          return;
        }
        activeStarPath = activeStarPath === p ? "" : p;
        if (activeStarPath) {
          const hit = rows.find((c) => c.dataset.leftPath === p || c.dataset.rightPath === p);
          if (hit) show(hit);
        }
        renderConceptStar(conceptKey);
      };
    });
  }

  function show(card) {
    if (active) active.hidden = true;
    active = card;
    showTrial(card);
    if (!card) {
      if (starSlot) starSlot.hidden = true;
      return;
    }
    card.hidden = false;
    renderReviewBar(card);
    const key = card.dataset.key;
    groups.forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.key === key)));
    if (compact) compact.value = key;
    if (rows !== filtered.get(key)) {
      rows = filtered.get(key) || [];
      activeStarPath = "";
      select.replaceChildren(...rows.map((el) => new Option(el.dataset.pairShort || el.dataset.pair, el.dataset.id)));
    }
    select.value = card.dataset.id;
    const i = rows.indexOf(card);
    $("#position").textContent = (i + 1) + " / " + rows.length;
    $("#prev").disabled = i <= 0;
    $("#next").disabled = i >= rows.length - 1;
    renderConceptStar(key);
  }

  function matchesTopoFilter(el) {
    if (!topoFilter) return true;
    const lp = el.dataset.leftPath || "";
    const rp = el.dataset.rightPath || "";
    if (topoFilter.kind === "edge") {
      return (lp === topoFilter.a && rp === topoFilter.b) || (lp === topoFilter.b && rp === topoFilter.a);
    }
    return lp === topoFilter.path || rp === topoFilter.path;
  }

  function apply(preferred) {
    const q = normalize(search ? search.value.trim() : "");
    filtered = new Map();
    let count = 0;
    for (const el of cards) {
      if (type && type.value !== "all" && type.value !== el.dataset.type) continue;
      if (severity && severity.value !== "all" && severity.value !== el.dataset.severity) continue;
      if (!matchesTopoFilter(el)) continue;
      if (q && !index.get(el).includes(q)) continue;
      const key = el.dataset.key;
      if (!filtered.has(key)) filtered.set(key, []);
      filtered.get(key).push(el);
      count += 1;
    }
    const choices = [];
    for (const b of groups) {
      const key = b.dataset.key;
      const size = filtered.get(key)?.length || 0;
      b.hidden = size === 0;
      const ruleIds = new Set(
        (filtered.get(key) || []).flatMap((row) =>
          [...row.querySelectorAll(".source")].map(
            (side) => side.querySelector(".medium span").textContent || side.querySelector(".loc").textContent
          )
        )
      );
      b.querySelector("span").textContent = ruleIds.size + " 条关联规则";
      b.querySelector("b").textContent = size + " 对";
      if (size) choices.push(new Option(b.querySelector("strong").textContent + "　" + size + " 对", key));
    }
    if (compact) compact.replaceChildren(...choices);
    if ($("#total")) $("#total").textContent = "匹配 " + count + " / " + cards.length + " 对";
    if ($("#empty")) $("#empty").hidden = count > 0;
    if ($("nav[aria-label='业务概念']")) $("nav[aria-label='业务概念']").hidden = !count;
    if (pager) pager.hidden = !count;
    const ws = $(".workspace");
    if (ws) ws.classList.toggle("empty", !count);
    const sameGroup = filtered.get(active?.dataset.key);
    show(preferred || (sameGroup?.includes(active) ? active : sameGroup?.[0]) || filtered.values().next().value?.[0]);
  }

  function reset(preferred) {
    if (type) type.value = "all";
    if (severity) severity.value = "all";
    if (search) search.value = "";
    topoFilter = null;
    renderTopoFilterBadge();
    apply(preferred);
  }

  // Mobile filter & secondary export drawer toggles
  const filterToggle = $("#mobile-filter-toggle");
  if (filterToggle && toolbar) {
    if (window.innerWidth <= 700) toolbar.classList.add("is-collapsed");
    filterToggle.onclick = () => {
      const collapsed = toolbar.classList.toggle("is-collapsed");
      filterToggle.setAttribute("aria-expanded", String(!collapsed));
      filterToggle.textContent = collapsed ? "筛选" : "收起筛选";
    };
  }

  // View Switching: Evidence vs Topology 2.0
  let topoInstance = null;
  function switchView(mode) {
    const isTopo = mode === "topo";
    const btnEv = $("#view-evidence-btn");
    const btnTp = $("#view-topo-btn");
    if (btnEv) btnEv.setAttribute("aria-pressed", String(!isTopo));
    if (btnTp) btnTp.setAttribute("aria-pressed", String(isTopo));
    if (topoPanel) topoPanel.hidden = !isTopo;
    if (evidenceMain) evidenceMain.hidden = isTopo;
    if (filterToggle) filterToggle.hidden = isTopo || !cards.length;
    if (isTopo && topoInstance) {
      topoInstance.repaint();
    }
  }

  const topoWrap = $("#topo-graph-wrap");
  if (topoWrap && DT.render) {
    topoInstance = DT.render(topoWrap, reportData, {
      onSelectNode: ({ path }) => {
        topoFilter = { kind: "node", path };
        renderTopoFilterBadge();
        switchView("evidence");
        apply();
      },
      onSelectEdge: ({ a, b }) => {
        topoFilter = { kind: "edge", a, b };
        renderTopoFilterBadge();
        switchView("evidence");
        apply();
      },
    });
  }

  if ($("#view-evidence-btn")) $("#view-evidence-btn").onclick = () => switchView("evidence");
  if ($("#view-topo-btn")) $("#view-topo-btn").onclick = () => switchView("topo");

  const exportToggle = $("#mobile-export-toggle");
  const exportExtras = $("#export-extras");
  if (exportToggle && exportExtras) {
    if (window.innerWidth <= 700) exportExtras.classList.add("is-collapsed");
    exportToggle.onclick = () => {
      const collapsed = exportExtras.classList.toggle("is-collapsed");
      exportToggle.setAttribute("aria-expanded", String(!collapsed));
      exportToggle.textContent = collapsed ? "更多导出" : "收起导出";
    };
  }

  function address() {
    const target = cards.find((c) => "#" + c.dataset.id === location.hash);
    if (target) {
      switchView("evidence");
      reset(target);
    }
    if (location.hash === "#files" && $("#files")) $("#files").open = true;
  }

  if (cards.length) {
    cards.forEach((c) => (c.hidden = true));
    updateReviewProgress();
    apply();
    address();
    window.addEventListener("hashchange", address);
    groups.forEach((b) => {
      b.onclick = () => {
        show(filtered.get(b.dataset.key)[0]);
        if (pager.getBoundingClientRect().top < 0) pager.scrollIntoView({ block: "start" });
      };
    });
    if (compact) compact.onchange = () => show(filtered.get(compact.value)[0]);
    if (select) select.onchange = () => show(rows[select.selectedIndex]);
    if ($("#prev")) $("#prev").onclick = () => show(rows[select.selectedIndex - 1]);
    if ($("#next")) $("#next").onclick = () => show(rows[select.selectedIndex + 1]);
    if (type) type.onchange = () => apply();
    if (severity) severity.onchange = () => apply();
    if (search) search.oninput = () => apply();
    all(".reset").forEach((b) => {
      b.onclick = () => {
        reset(cards[0]);
        if (search) search.focus({ preventScroll: true });
      };
    });
  } else {
    if ($("nav[aria-label='业务概念']")) $("nav[aria-label='业务概念']").hidden = true;
    if (pager) pager.hidden = true;
    if (toolbar) toolbar.hidden = true;
    if (filterToggle) filterToggle.hidden = true;
    if ($(".workspace")) $(".workspace").classList.add("empty");
  }

  if ($("#inspect")) $("#inspect").onclick = () => {
    if ($("#files")) $("#files").open = true;
  };

  // Theme management (auto prefers-color-scheme + localStorage + topology repaint)
  const root = document.documentElement;
  const themeKey = "driftradar_theme";
  function applyTheme(dark, persist) {
    root.dataset.mode = dark ? "dark" : "light";
    if ($("#theme")) $("#theme").textContent = dark ? "浅色" : "深色";
    if (persist) {
      try {
        localStorage.setItem(themeKey, dark ? "dark" : "light");
      } catch (_) {}
    }
    if (topoInstance) topoInstance.repaint();
  }
  let savedTheme = null;
  try {
    savedTheme = localStorage.getItem(themeKey);
  } catch (_) {}
  const prefersDark = matchMedia("(prefers-color-scheme: dark)").matches;
  applyTheme(savedTheme ? savedTheme === "dark" : prefersDark, false);
  if ($("#theme")) $("#theme").onclick = () => applyTheme(root.dataset.mode !== "dark", true);

  // Exports: JSON manifest, unified diff, GitHub PR Comment Markdown, .driftradar-ignore.yaml draft
  function triggerDownload(text, filename, mime) {
    const url = URL.createObjectURL(new Blob([text], { type: mime }));
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function downloadJsonTag(id, name) {
    const data = JSON.parse($("#" + id).textContent);
    const text = typeof data === "string" ? data : JSON.stringify(data, null, 2) + "\n";
    triggerDownload(text, name, name.endsWith(".diff") ? "text/x-diff;charset=utf-8" : "application/json;charset=utf-8");
  }

  function safeMdCell(v) {
    return String(v == null ? "" : v)
      .replace(/\r?\n/g, " ")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/\|/g, "\\|")
      .replace(/`/g, "\\`");
  }

  function mdInlineCode(v) {
    const safe = String(v == null ? "" : v)
      .replace(/\r?\n/g, " ")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/\|/g, "\\|");
    if (!safe) return "` `";
    const runs = safe.match(/`+/g);
    const maxRun = runs ? Math.max(...runs.map((r) => r.length)) : 0;
    const fence = "`".repeat(maxRun + 1);
    if (safe.startsWith("`") || safe.endsWith("`") || safe.startsWith(" ") || safe.endsWith(" ")) {
      return `${fence} ${safe} ${fence}`;
    }
    return `${fence}${safe}${fence}`;
  }

  function yamlQuote(v) {
    const cleaned = String(v == null ? "" : v).replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, "");
    return JSON.stringify(cleaned)
      .replace(/\u0085/g, "\\u0085")
      .replace(/\u2028/g, "\\u2028")
      .replace(/\u2029/g, "\\u2029");
  }

  function buildPrCommentMarkdown() {
    const st = reportData.stats || {};
    const lines = [
      "## DriftRadar 跨介质规则一致性审阅报告",
      "",
      `- 扫描文件：${st.artifacts_scanned || (reportData.artifacts || []).length} 个`,
      `- 抽取不变量：${st.invariants_extracted || 0} 条`,
      `- 活跃冲突对：${(reportData.findings || []).length} 对（严重 ${st.critical || 0} / 高 ${st.high || 0} / 中 ${st.medium || 0} / 低 ${st.low || 0}）`,
      "",
      "| 编号 | 级别 | 概念 | 甲侧证据 | 乙侧证据 | 审阅结论 |",
      "|---|---|---|---|---|---|",
    ];
    (reportData.findings || []).forEach((f) => {
      const dec = decisions[f.id];
      const statusText = dec && dec.status
        ? STATUS_LABELS[dec.status] + (dec.note ? "：" + dec.note : "")
        : "待审阅";
      lines.push(
        `| ${mdInlineCode(f.id)} | ${safeMdCell(DT.SEV_CN[f.severity] || f.severity)} | ${safeMdCell(f.concept_label)} | ${mdInlineCode(f.left.source.location_label)} (${safeMdCell(f.left.display)}) | ${mdInlineCode(f.right.source.location_label)} (${safeMdCell(f.right.display)}) | ${safeMdCell(statusText)} |`
      );
    });
    lines.push("");
    return lines.join("\n");
  }

  function buildIgnoreYamlDraft() {
    const expiry = new Date(Date.now() + 90 * 86400 * 1000).toISOString().slice(0, 10);
    const supIds = Object.entries(decisions)
      .filter(([, d]) => d && d.status === "suppress")
      .map(([fid, d]) => ({ fid, note: d.note || "离线审阅申请临时豁免" }));

    const entries = [];
    if (supIds.length) {
      supIds.forEach((item, idx) => {
        const f = findingMetaById.get(item.fid);
        if (!f) return;
        entries.push(
          `  - id: SUP-DRAFT-${String(idx + 1).padStart(3, "0")}\n` +
          `    concept_key: ${yamlQuote(f.concept_key)}\n` +
          `    path: ${yamlQuote(f.right.source.path)}\n` +
          `    expires: ${yamlQuote(expiry)}\n` +
          `    reason: ${yamlQuote(item.note)}`
        );
      });
    } else if (active) {
      const f = findingMetaById.get(active.dataset.id);
      if (f) {
        entries.push(
          `  # 尚未标记「申请豁免」条目，以下为当前聚焦冲突的草稿模板\n` +
          `  - id: SUP-DRAFT-001\n` +
          `    concept_key: ${yamlQuote(f.concept_key)}\n` +
          `    path: ${yamlQuote(f.right.source.path)}\n` +
          `    expires: ${yamlQuote(expiry)}\n` +
          `    reason: ${yamlQuote("请填写业务豁免原因")}`
        );
      }
    }
    if (!entries.length) {
      return "suppressions: []\n";
    }
    return "suppressions:\n" + entries.join("\n") + "\n";
  }

  if ($("#export-invariants")) $("#export-invariants").onclick = () => downloadJsonTag("invariants-manifest", "invariants.v1.json");
  if ($("#export-diff")) $("#export-diff").onclick = () => downloadJsonTag("combined-diff", "alignment.diff");
  if ($("#export-pr-md")) $("#export-pr-md").onclick = () => {
    triggerDownload(buildPrCommentMarkdown(), "driftradar-pr-comment.md", "text/markdown;charset=utf-8");
    showUndoToast("已导出 GitHub PR Comment Markdown");
  };
  if ($("#export-ignore-yaml")) $("#export-ignore-yaml").onclick = () => {
    triggerDownload(buildIgnoreYamlDraft(), ".driftradar-ignore.yaml", "text/yaml;charset=utf-8");
    showUndoToast("已导出 .driftradar-ignore.yaml 豁免草稿");
  };

  // Global keyboard shortcuts (J/K, 1/2/3, /, Ctrl+Z, Escape)
  document.addEventListener("keydown", (ev) => {
    const tag = (ev.target && ev.target.tagName) || "";
    const inField = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || (ev.target && ev.target.isContentEditable);

    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "z" && !ev.shiftKey && !inField) {
      ev.preventDefault();
      performUndo();
      return;
    }
    if (ev.key === "Escape") {
      if (topoFilter) {
        topoFilter = null;
        renderTopoFilterBadge();
        apply();
      }
      return;
    }
    if (inField || !cards.length || !active || (topoPanel && !topoPanel.hidden)) return;
    if (ev.key === "/") {
      ev.preventDefault();
      if (toolbar && toolbar.classList.contains("is-collapsed")) {
        toolbar.classList.remove("is-collapsed");
      }
      if (search) search.focus();
    } else if (ev.key === "j" || ev.key === "J") {
      const idx = rows.indexOf(active);
      if (idx >= 0 && idx < rows.length - 1) show(rows[idx + 1]);
    } else if (ev.key === "k" || ev.key === "K") {
      const idx = rows.indexOf(active);
      if (idx > 0) show(rows[idx - 1]);
    } else if (ev.key === "1") {
      const cur = decisions[active.dataset.id]?.status;
      commitDecision(active.dataset.id, cur === "fix" ? "" : "fix", "");
    } else if (ev.key === "2") {
      const cur = decisions[active.dataset.id]?.status;
      commitDecision(active.dataset.id, cur === "suppress" ? "" : "suppress", decisions[active.dataset.id]?.note || "");
    } else if (ev.key === "3") {
      const cur = decisions[active.dataset.id]?.status;
      commitDecision(active.dataset.id, cur === "accept" ? "" : "accept", "");
    }
  });

  root.classList.add("interactive");
})();

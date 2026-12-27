(() => {
  "use strict";

  function esc(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  const MEDIUM_CN = {
    doc: "制度",
    table: "表格",
    code: "代码",
    prompt: "提示词",
  };

  const MEDIUM_COL_TITLE = {
    doc: "制度文档",
    table: "规则表格",
    code: "代码配置",
    prompt: "提示词",
  };

  const MEDIUM_RANK = { doc: 4, table: 3, code: 2, prompt: 1 };
  const SEV_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };
  const SEV_CN = { critical: "严重", high: "高", medium: "中", low: "低" };

  function formatOptical(text) {
    if (text == null) return "";
    return String(text)
      .replace(/<=/g, "≤")
      .replace(/>=/g, "≥")
      .replace(/!=/g, "≠")
      .replace(/元\s*\(CNY\)/g, "元")
      .replace(/允许\s*\(ALLOW\)/g, "允许")
      .replace(/禁止\s*\(FORBID\)/g, "禁止");
  }

  function formatQty(q) {
    if (!q) return "";
    if (q.dimension === "boolean") {
      return q.operator === "allow" ? "允许" : "禁止";
    }
    if (q.dimension === "version") {
      return q.version_tuple ? "v" + q.version_tuple.join(".") : formatOptical(q.raw_value);
    }
    const unitMap = {
      calendar_day: "自然日",
      business_day: "工作日",
      minute: "分钟",
      second: "秒",
      cny: "元",
      usd: "USD",
      eur: "EUR",
      gbp: "GBP",
      hkd: "HKD",
      jpy: "JPY",
      percent: "%",
      bps: "bps",
      req_per_sec: "req/s",
      req_per_min: "req/min",
      byte: "B",
      kb: "KB",
      mb: "MB",
      gb: "GB",
      kib: "KiB",
      mib: "MiB",
      gib: "GiB",
      count: "次",
      score: "",
      ratio: "",
    };
    let u = unitMap[q.canonical_unit] !== undefined ? unitMap[q.canonical_unit] : (q.canonical_unit || "");
    const fmtN = (v) => {
      if (typeof v !== "number" || !Number.isFinite(v)) return String(v ?? "");
      if (Math.abs(v - Math.round(v)) < 1e-9) return Math.round(v).toLocaleString("en-US");
      const maxD = q.dimension === "duration" ? 6 : 2;
      return v.toLocaleString("en-US", { maximumFractionDigits: maxD });
    };
    const tags = [];
    if (q.basis === "tax_inclusive") tags.push("含税");
    else if (q.basis === "tax_exclusive") tags.push("不含税");
    if (q.polarity === "before") tags.push("提前");
    else if (q.polarity === "after") tags.push("延后");
    const suf = tags.length ? " [" + tags.join(" ") + "]" : "";
    if (q.operator === "between" && typeof q.value === "number" && typeof q.upper_value === "number") {
      const lb = q.lower_inclusive === false ? "(" : "[";
      const rb = q.upper_inclusive === false ? ")" : "]";
      const lo = fmtN(q.value);
      const hi = fmtN(q.upper_value);
      if (u === "%") return lb + lo + "% ~ " + hi + "%" + rb + suf;
      return u ? (lb + lo + " ~ " + hi + rb + " " + u + suf) : (lb + lo + " ~ " + hi + rb + suf);
    }
    let val = q.value;
    if (typeof val === "number" && q.canonical_unit === "calendar_day" && val > 0 && val < 1) {
      val = val * 24;
      u = "小时";
    }
    const num = typeof val === "number" ? fmtN(val) : formatOptical(q.raw_value);
    const body = u === "%" ? (num + "%") : (u ? (num + " " + u) : num);
    return formatOptical(q.operator) + " " + body + suf;
  }

  function baseName(p) {
    const clean = String(p || "").replace(/\\/g, "/");
    const idx = clean.lastIndexOf("/");
    return idx >= 0 ? clean.slice(idx + 1) : clean;
  }

  function isWideCp(cp) {
    return (
      (cp >= 0x1100 && cp <= 0x115f) ||
      (cp >= 0x2e80 && cp <= 0xa4cf) ||
      (cp >= 0xac00 && cp <= 0xd7a3) ||
      (cp >= 0xf900 && cp <= 0xfaff) ||
      (cp >= 0xfe10 && cp <= 0xfe6f) ||
      (cp >= 0xff00 && cp <= 0xff60) ||
      (cp >= 0x20000 && cp <= 0x2fffd)
    );
  }

  function charVisualUnits(cp, mono) {
    if (isWideCp(cp)) return mono ? 1.78 : 1.95;
    if (mono) return 1.0;
    const ch = String.fromCodePoint(cp);
    if ("WMQGDHNUO@%&".includes(ch)) return 1.15;
    if ("ilI1.:;!|'/-_tfjr()[]".includes(ch)) return 0.64;
    return 0.96;
  }

  function estimatePx(str, pxPerUnit, mono) {
    let units = 0;
    for (const ch of String(str || "")) {
      units += charVisualUnits(ch.codePointAt(0), mono);
    }
    return units * pxPerUnit;
  }

  function truncateVisual(str, maxPx, pxPerUnit, mono) {
    const text = String(str || "");
    if (estimatePx(text, pxPerUnit, mono) <= maxPx) return text;
    const ellPx = pxPerUnit * (mono ? 1.15 : 1.1);
    const budget = Math.max(pxPerUnit * 3, maxPx - ellPx);
    const chars = Array.from(text);
    // Keep file extension visible when truncating filenames
    const dotIdx = text.lastIndexOf(".");
    const ext = dotIdx > 0 && text.length - dotIdx <= 6 ? text.slice(dotIdx) : "";
    const extPx = ext ? estimatePx(ext, pxPerUnit, mono) : 0;
    if (ext && extPx < budget * 0.45) {
      const stemBudget = budget - extPx;
      let acc = "";
      let used = 0;
      for (const ch of Array.from(text.slice(0, dotIdx))) {
        const w = charVisualUnits(ch.codePointAt(0), mono) * pxPerUnit;
        if (used + w > stemBudget) break;
        acc += ch;
        used += w;
      }
      return (acc || chars[0] || "") + "…" + ext;
    }
    let out = "";
    let used = 0;
    for (const ch of chars) {
      const w = charVisualUnits(ch.codePointAt(0), mono) * pxPerUnit;
      if (used + w > budget) break;
      out += ch;
      used += w;
    }
    return (out || chars[0] || "") + "…";
  }

  function renderStructuredDiff(diffText) {
    const raw = String(diffText || "").replace(/\r\n/g, "\n");
    if (!raw.trim()) {
      return '<div class="diff-table-wrap"><div class="diff-code"><div class="diff-row diff-ctx"><span class="diff-ln"></span><span class="diff-ln"></span><span class="diff-sig"></span><span class="diff-txt">暂无可展示的补丁差异。</span></div></div></div>';
    }
    const lines = raw.split("\n");
    if (lines.length && lines[lines.length - 1] === "") lines.pop();
    let oldLine = 0;
    let newLine = 0;
    const rows = [];
    for (const line of lines) {
      if (line.startsWith("--- ") || line.startsWith("+++ ")) {
        rows.push(
          `<div class="diff-row diff-file"><span class="diff-ln"></span><span class="diff-ln"></span><span class="diff-sig"></span><span class="diff-txt">${esc(line)}</span></div>`
        );
      } else if (line.startsWith("@@")) {
        const m = /^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/.exec(line);
        if (m) {
          oldLine = parseInt(m[1], 10);
          newLine = parseInt(m[2], 10);
        }
        rows.push(
          `<div class="diff-row diff-hunk"><span class="diff-ln"></span><span class="diff-ln"></span><span class="diff-sig">@@</span><span class="diff-txt">${esc(line)}</span></div>`
        );
      } else if (line.startsWith("+")) {
        rows.push(
          `<div class="diff-row diff-add"><span class="diff-ln"></span><span class="diff-ln">${newLine || ""}</span><span class="diff-sig">+</span><span class="diff-txt">${esc(line.slice(1))}</span></div>`
        );
        if (newLine) newLine += 1;
      } else if (line.startsWith("-")) {
        rows.push(
          `<div class="diff-row diff-del"><span class="diff-ln">${oldLine || ""}</span><span class="diff-ln"></span><span class="diff-sig">-</span><span class="diff-txt">${esc(line.slice(1))}</span></div>`
        );
        if (oldLine) oldLine += 1;
      } else {
        const content = line.startsWith(" ") ? line.slice(1) : line;
        rows.push(
          `<div class="diff-row diff-ctx"><span class="diff-ln">${oldLine || ""}</span><span class="diff-ln">${newLine || ""}</span><span class="diff-sig"></span><span class="diff-txt">${esc(content)}</span></div>`
        );
        if (oldLine) oldLine += 1;
        if (newLine) newLine += 1;
      }
    }
    return `<div class="diff-table-wrap"><div class="diff-code">${rows.join("")}</div></div>`;
  }

  function renderStarRuler(cluster, options) {
    if (!cluster || !cluster.anchor) return "";
    const opts = options || {};
    const selectedPath = opts.selectedPath || "";
    const anchor = cluster.anchor;
    const aligned = cluster.aligned_nodes || [];
    const drifting = cluster.drifting_nodes || [];
    const chips = [];

    const anchorTitle = `${anchor.location}（${MEDIUM_CN[anchor.medium] || anchor.medium}）`;
    chips.push(
      `<button type="button" class="star-chip is-anchor${selectedPath === anchor.path ? " is-selected" : ""}" data-star-path="${esc(anchor.path)}" data-star-role="anchor" title="${esc(anchorTitle)}">` +
        `<span class="tag tag-anchor">权威锚点</span>` +
        `<span class="star-chip-val">${esc(formatOptical(anchor.display))}</span>` +
        `<span class="star-chip-loc mono">${esc(baseName(anchor.location))}</span>` +
      `</button>`
    );

    aligned.forEach((n) => {
      chips.push(
        `<span class="star-chip is-aligned" title="${esc(n.location)}">` +
          `<span class="tag tag-ok">已对齐</span>` +
          `<span class="star-chip-val">${esc(formatOptical(n.display))}</span>` +
          `<span class="star-chip-loc mono">${esc(baseName(n.location))}</span>` +
        `</span>`
      );
    });

    drifting.forEach((n) => {
      const sev = n.severity || "high";
      const sevLabel = SEV_CN[sev] || sev;
      const fids = (n.finding_ids || []).join(",");
      chips.push(
        `<button type="button" class="star-chip${selectedPath === n.path ? " is-selected" : ""}" data-star-path="${esc(n.path)}" data-star-fids="${esc(fids)}" title="${esc(n.location)}（${esc(MEDIUM_CN[n.medium] || n.medium)}）">` +
          `<span class="tag tag-${esc(sev)}">${esc(sevLabel)}</span>` +
          `<span class="star-chip-val">${esc(formatOptical(n.display))}</span>` +
          `<span class="star-chip-loc mono">${esc(baseName(n.location))}</span>` +
        `</button>`
      );
    });

    const minFix = cluster.min_fixes_required != null ? `收敛最少需改 ${cluster.min_fixes_required} 处` : "";
    const summaryMeta = `${cluster.finding_count || 0} 对冲突　${drifting.length} 处漂移　${aligned.length} 处对齐${minFix ? "　" + minFix : ""}`;
    const isOpen = window.innerWidth > 700;

    return (
      `<details class="star-ruler"${isOpen ? " open" : ""} aria-label="概念全介质标尺">` +
        `<summary class="star-ruler-head">` +
          `<span class="star-ruler-title">全介质标尺　${esc(cluster.concept_label || cluster.concept_key)}</span>` +
          `<span class="star-ruler-meta">${esc(summaryMeta)}</span>` +
        `</summary>` +
        `<div class="star-chips">${chips.join("")}</div>` +
      `</details>`
    );
  }

  let uidCounter = 0;

  function render(container, report, options) {
    if (!container) return null;
    const opts = options || {};
    const uid = "dt" + (++uidCounter);
    const state = {
      conceptKey: opts.initialConcept || "all",
      zoom: 1,
      activePath: null,
      activeEdge: null,
    };

    const allArtifacts = (report && report.artifacts) || [];
    const allFindings = (report && report.findings) || [];
    const allClusters = (report && report.concept_clusters) || [];

    const conceptMap = new Map();
    allFindings.forEach((f) => {
      if (!conceptMap.has(f.concept_key)) {
        conceptMap.set(f.concept_key, { label: f.concept_label || f.concept_key, count: 0 });
      }
      conceptMap.get(f.concept_key).count += 1;
    });

    const anchorPathsByConcept = new Map();
    const globalAnchors = new Set();
    allClusters.forEach((c) => {
      if (c && c.anchor && c.anchor.path) {
        anchorPathsByConcept.set(c.concept_key, c.anchor.path);
        globalAnchors.add(c.anchor.path);
      }
    });

    function getThemeColors() {
      const cs = getComputedStyle(document.documentElement);
      const pick = (v, fb) => (cs.getPropertyValue(v) || "").trim() || fb;
      return {
        ink: pick("--ink", "#162a29"),
        quiet: pick("--quiet", "#425756"),
        edge: pick("--edge", "#cdd9d3"),
        edgeStrong: pick("--edge-strong", "#a8bbb2"),
        green: pick("--green", "#075e4d"),
        crit: pick("--topo-crit", "#b91c1c"),
        high: pick("--topo-high", "#c2410c"),
        med: pick("--topo-med", "#a16207"),
        low: pick("--topo-low", "#475569"),
        nodeBg: pick("--topo-node-bg", "#ffffff"),
        nodeHot: pick("--topo-node-hot", "#fff8f6"),
        nodeAnchor: pick("--topo-node-anchor", "#f2fbf7"),
        pillBg: pick("--topo-pill-bg", "#ffffff"),
      };
    }

    function buildGraphModel() {
      const findings = state.conceptKey === "all"
        ? allFindings
        : allFindings.filter((f) => f.concept_key === state.conceptKey);

      const activeAnchors = new Set();
      if (state.conceptKey === "all") {
        globalAnchors.forEach((p) => activeAnchors.add(p));
      } else if (anchorPathsByConcept.has(state.conceptKey)) {
        activeAnchors.add(anchorPathsByConcept.get(state.conceptKey));
      }

      const byCol = { doc: [], table: [], code: [], prompt: [] };
      const nodeMap = new Map();
      const involvedInConcept = new Set();
      findings.forEach((f) => {
        involvedInConcept.add(f.left.source.path);
        involvedInConcept.add(f.right.source.path);
      });

      allArtifacts.forEach((a) => {
        if (state.conceptKey !== "all" && !involvedInConcept.has(a.path) && !activeAnchors.has(a.path)) {
          return;
        }
        const m = byCol[a.medium] ? a.medium : "code";
        const item = { path: a.path, medium: m, invs: a.invariant_count || 0, isAnchor: activeAnchors.has(a.path) };
        byCol[m].push(item);
        nodeMap.set(a.path, item);
      });

      findings.forEach((f) => {
        [f.left.source, f.right.source].forEach((s) => {
          if (!nodeMap.has(s.path)) {
            const m = byCol[s.medium] ? s.medium : "doc";
            const item = { path: s.path, medium: m, invs: 1, isAnchor: activeAnchors.has(s.path) };
            byCol[m].push(item);
            nodeMap.set(s.path, item);
          }
        });
      });

      const conflictCountByPath = new Map();
      const maxSevByPath = new Map();
      const pairMap = new Map();

      findings.forEach((f) => {
        const pa = f.left.source.path;
        const pb = f.right.source.path;
        conflictCountByPath.set(pa, (conflictCountByPath.get(pa) || 0) + 1);
        if (pa !== pb) conflictCountByPath.set(pb, (conflictCountByPath.get(pb) || 0) + 1);

        [pa, pb].forEach((p) => {
          const curS = maxSevByPath.get(p) || "low";
          if ((SEV_ORDER[f.severity] || 0) >= (SEV_ORDER[curS] || 0)) {
            maxSevByPath.set(p, f.severity);
          }
        });

        // Determine directed flow: authoritative anchor -> drifting node
        const cAnchor = anchorPathsByConcept.get(f.concept_key);
        let src = pa;
        let dst = pb;
        if (cAnchor && pb === cAnchor && pa !== cAnchor) {
          src = pb;
          dst = pa;
        } else if (!cAnchor || (pa !== cAnchor && pb !== cAnchor)) {
          const ra = MEDIUM_RANK[f.left.source.medium] || 1;
          const rb = MEDIUM_RANK[f.right.source.medium] || 1;
          if (rb > ra) {
            src = pb;
            dst = pa;
          }
        }

        const key = pa <= pb ? pa + "||" + pb : pb + "||" + pa;
        let edge = pairMap.get(key);
        if (!edge) {
          edge = {
            key,
            a: pa <= pb ? pa : pb,
            b: pa <= pb ? pb : pa,
            src,
            dst,
            srcVotes: 0,
            count: 0,
            maxSev: "low",
            concepts: new Set(),
            findingIds: [],
          };
          pairMap.set(key, edge);
        }
        edge.count += 1;
        edge.concepts.add(f.concept_label || f.concept_key);
        edge.findingIds.push(f.id);
        if ((SEV_ORDER[f.severity] || 0) > (SEV_ORDER[edge.maxSev] || 0)) {
          edge.maxSev = f.severity;
        }
        if (src === edge.a) edge.srcVotes += 1;
        else edge.srcVotes -= 1;
      });

      const edges = Array.from(pairMap.values()).map((e) => {
        if (e.srcVotes < 0) {
          e.src = e.b;
          e.dst = e.a;
        } else {
          e.src = e.a;
          e.dst = e.b;
        }
        return e;
      });

      // Deduplicate short display labels when two files share basename
      const baseCounts = new Map();
      nodeMap.forEach((n) => {
        const bn = baseName(n.path);
        baseCounts.set(bn, (baseCounts.get(bn) || 0) + 1);
      });
      nodeMap.forEach((n) => {
        const bn = baseName(n.path);
        if ((baseCounts.get(bn) || 0) > 1) {
          const parts = n.path.replace(/\\/g, "/").split("/");
          n.displayBase = parts.length >= 2 ? parts[parts.length - 2] + "/" + bn : bn;
        } else {
          n.displayBase = bn;
        }
        n.conflicts = conflictCountByPath.get(n.path) || 0;
        n.maxSev = maxSevByPath.get(n.path) || "low";
      });

      return { byCol, nodeMap, edges, findings };
    }

    function renderMobileView(model) {
      const cols = [
        { key: "doc", title: MEDIUM_COL_TITLE.doc },
        { key: "table", title: MEDIUM_COL_TITLE.table },
        { key: "code", title: MEDIUM_COL_TITLE.code },
        { key: "prompt", title: MEDIUM_COL_TITLE.prompt },
      ].filter((c) => model.byCol[c.key].length > 0);

      if (!cols.length) {
        return '<div class="empty">尚无已扫描文件可展示冲突关系。</div>';
      }

      const partnersByPath = new Map();
      model.edges.forEach((e) => {
        if (!partnersByPath.has(e.a)) partnersByPath.set(e.a, []);
        if (!partnersByPath.has(e.b)) partnersByPath.set(e.b, []);
        partnersByPath.get(e.a).push({ other: e.b, edge: e, dir: e.src === e.a ? "→" : "←" });
        if (e.a !== e.b) {
          partnersByPath.get(e.b).push({ other: e.a, edge: e, dir: e.src === e.b ? "→" : "←" });
        }
      });

      const banner = model.edges.length === 0
        ? '<div class="tag tag-ok" style="justify-self:start;">全介质零漂移，无冲突边</div>'
        : "";

      const groupsHtml = cols.map((col) => {
        const items = model.byCol[col.key];
        const rowsHtml = items.map((item) => {
          const partners = partnersByPath.get(item.path) || [];
          const heatClass = item.conflicts > 0 ? "tag-" + item.maxSev : "tag-ok";
          const heatText = item.conflicts > 0 ? `${item.conflicts} 处冲突` : "无冲突";
          const anchorHtml = item.isAnchor ? '<span class="tag tag-anchor">锚点</span>' : "";
          const partnerBtns = partners.map((p) => {
            const pSev = p.edge.maxSev || "low";
            return `<button type="button" class="topo-partner-btn" data-edge-a="${esc(p.edge.a)}" data-edge-b="${esc(p.edge.b)}" data-edge-fids="${esc(p.edge.findingIds.join(","))}">` +
              `<span class="topo-partner-dir" aria-hidden="true">${esc(p.dir)}</span>` +
              `<span class="topo-partner-name">${esc(baseName(p.other))}</span>` +
              `<span class="tag tag-${esc(pSev)}">×${p.edge.count}</span>` +
            `</button>`;
          }).join("");

          return (
            `<div class="topo-mobile-item">` +
              `<div class="topo-mobile-row">` +
                `<button type="button" class="btn-ghost topo-mobile-name" style="padding:4px 6px;min-height:40px;white-space:normal;text-align:left;" data-node-path="${esc(item.path)}">${esc(item.displayBase)}</button>` +
                `<div style="display:flex;flex-wrap:wrap;gap:6px;align-items:center;">${anchorHtml}<span class="tag ${heatClass}">${heatText}</span></div>` +
              `</div>` +
              `<div style="color:var(--quiet);font-size:1rem;padding-left:6px;">${item.invs} 条规则</div>` +
              (partnerBtns ? `<div class="topo-mobile-partners">${partnerBtns}</div>` : "") +
            `</div>`
          );
        }).join("");

        return (
          `<section class="topo-mobile-group">` +
            `<div class="topo-mobile-group-head"><span>${esc(col.title)}</span><span>${items.length} 个文件</span></div>` +
            rowsHtml +
          `</section>`
        );
      }).join("");

      return `<div class="topo-mobile-grid">${banner}${groupsHtml}</div>`;
    }

    function boxesOverlap(a, b) {
      return !(a.x + a.w <= b.x || b.x + b.w <= a.x || a.y + a.h <= b.y || b.y + b.h <= a.y);
    }

    function renderDesktopSvg(model, stageWidth) {
      const colors = getThemeColors();
      const sevStroke = {
        critical: colors.crit,
        high: colors.high,
        medium: colors.med,
        low: colors.low,
      };
      const colsDef = [
        { key: "doc", title: MEDIUM_COL_TITLE.doc },
        { key: "table", title: MEDIUM_COL_TITLE.table },
        { key: "code", title: MEDIUM_COL_TITLE.code },
        { key: "prompt", title: MEDIUM_COL_TITLE.prompt },
      ];
      const activeCols = colsDef.filter((c) => model.byCol[c.key].length > 0);
      if (!activeCols.length) {
        return { html: '<div class="empty">尚无已扫描介质可绘制拓扑图。</div>', svgW: 0, overflows: false };
      }

      const nCols = activeCols.length;
      const availW = Math.max(stageWidth || 920, 720);
      const compact = availW < 1140;
      const dense = model.edges.length > 20;
      const padOuter = compact ? (dense ? 22 : 20) : 40;
      const gapX = nCols >= 4 ? (compact ? (dense ? 64 : 62) : 84) : (compact ? 74 : 94);
      const rawNodeW = Math.floor((availW - padOuter * 2 - Math.max(0, nCols - 1) * gapX) / nCols);
      const minNodeW = compact && dense && nCols >= 4 ? 166 : 168;
      const nodeW = Math.max(minNodeW, Math.min(nCols <= 2 ? 290 : 254, rawNodeW));
      const nodeH = 74;
      const gapY = dense ? 38 : 30;
      const maxRows = Math.max(1, ...activeCols.map((c) => model.byCol[c.key].length));

      const colIndexOfPath = new Map();
      activeCols.forEach((col, cIdx) => {
        model.byCol[col.key].forEach((item) => colIndexOfPath.set(item.path, cIdx));
      });

      const adjEdges = [];
      const skipTopEdges = [];
      const skipBotEdges = [];
      const sameColEdges = [];

      model.edges.forEach((e) => {
        const ca = colIndexOfPath.get(e.a);
        const cb = colIndexOfPath.get(e.b);
        if (ca == null || cb == null) return;
        const span = Math.abs(ca - cb);
        if (span === 0) sameColEdges.push(e);
        else if (span === 1) adjEdges.push(e);
        else if (skipTopEdges.length <= skipBotEdges.length) skipTopEdges.push(e);
        else skipBotEdges.push(e);
      });

      const laneStep = 34;
      const headerY = 28;
      const topBusH = skipTopEdges.length ? skipTopEdges.length * laneStep + 34 : 0;
      const botBusH = skipBotEdges.length ? skipBotEdges.length * laneStep + 38 : 28;
      const padTop = 58 + topBusH;
      const contentBottom = padTop + maxRows * nodeH + Math.max(0, maxRows - 1) * gapY;
      const svgW = Math.max(680, padOuter * 2 + nCols * nodeW + Math.max(0, nCols - 1) * gapX);
      let svgH = Math.max(260, contentBottom + botBusH + 16);

      const posMap = new Map();
      const obstacles = [];
      let defsSvg = "";
      let colsSvg = "";
      let nodesSvg = "";

      // Arrowhead markers per severity
      ["critical", "high", "medium", "low"].forEach((sev) => {
        const col = sevStroke[sev];
        defsSvg += `<marker id="${uid}-arr-${sev}" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M 1 1.5 L 9 5 L 1 8.5 z" fill="${col}"/></marker>`;
      });

      // Column headers & nodes
      let clipIdx = 0;
      activeCols.forEach((col, cIdx) => {
        const x = padOuter + cIdx * (nodeW + gapX);
        colsSvg += `<text x="${x + nodeW / 2}" y="${headerY}" text-anchor="middle" font-size="16" font-weight="700" fill="${colors.green}">${esc(col.title)}</text>`;
        colsSvg += `<line x1="${x}" y1="${headerY + 12}" x2="${x + nodeW}" y2="${headerY + 12}" stroke="${colors.edge}" stroke-width="1"/>`;
        obstacles.push({ x: x - 4, y: 4, w: nodeW + 8, h: headerY + 14 });

        model.byCol[col.key].forEach((item, rIdx) => {
          const y = padTop + rIdx * (nodeH + gapY);
          const clipId = `${uid}-clip-${++clipIdx}`;
          posMap.set(item.path, {
            x,
            y,
            w: nodeW,
            h: nodeH,
            cx: x + nodeW / 2,
            cy: y + nodeH / 2,
            colIdx: cIdx,
            rowIdx: rIdx,
            leftPorts: 0,
            rightPorts: 0,
          });
          obstacles.push({ x: x - 5, y: y - 5, w: nodeW + 10, h: nodeH + 10 });

          const textPadL = 12;
          const anchorReserve = item.isAnchor ? 26 : 0;
          const maxTitlePx = nodeW - textPadL * 2 - anchorReserve - 4;
          const titleStr = truncateVisual(item.displayBase, maxTitlePx, 10.6, true);
          const subRaw = `${item.invs} 规则　${item.conflicts} 冲突`;
          const subCompact = `${item.invs} 规　${item.conflicts} 冲`;
          const subStr = estimatePx(subRaw, 9.2, false) <= nodeW - textPadL * 2 - 4
            ? subRaw
            : truncateVisual(subCompact, nodeW - textPadL * 2 - 4, 9.2, false);

          const strokeCol = item.conflicts > 0
            ? sevStroke[item.maxSev] || colors.crit
            : (item.isAnchor ? colors.green : colors.edgeStrong);
          const fillCol = item.isAnchor
            ? colors.nodeAnchor
            : (item.conflicts > 0 ? colors.nodeHot : colors.nodeBg);

          defsSvg += `<clipPath id="${clipId}"><rect x="${x + 8}" y="${y + 4}" width="${nodeW - 16}" height="${nodeH - 8}" rx="4"/></clipPath>`;

          // Crisp geometric 5-point SVG star for SSOT Anchor (zero Emoji!)
          const starCx = x + nodeW - 18;
          const starCy = y + 20;
          const starSvg = item.isAnchor
            ? `<polygon points="${starCx},${starCy - 7} ${starCx + 2.1},${starCy - 2.2} ${starCx + 7.2},${starCy - 2.2} ${starCx + 3.1},${starCy + 1.1} ${starCx + 4.6},${starCy + 6.2} ${starCx},${starCy + 3.1} ${starCx - 4.6},${starCy + 6.2} ${starCx - 3.1},${starCy + 1.1} ${starCx - 7.2},${starCy - 2.2} ${starCx - 2.1},${starCy - 2.2}" fill="${colors.green}" aria-hidden="true"><title>权威锚点</title></polygon>`
            : "";

          const tip = `${item.path}${item.isAnchor ? "（权威锚点）" : ""}：${item.invs} 条规则，${item.conflicts} 处冲突`;
          nodesSvg +=
            `<g class="topo-node" data-node-path="${esc(item.path)}" data-anchor="${item.isAnchor ? "true" : "false"}" role="button" tabindex="0">` +
              `<title>${esc(tip)}</title>` +
              `<rect x="${x}" y="${y}" width="${nodeW}" height="${nodeH}" rx="10" fill="${fillCol}" stroke="${strokeCol}" stroke-width="${item.conflicts > 0 || item.isAnchor ? 1.8 : 1.1}"/>` +
              starSvg +
              `<g clip-path="url(#${clipId})">` +
                `<text x="${x + textPadL}" y="${y + 26}" font-size="16" font-weight="650" fill="${colors.ink}" class="mono">${esc(titleStr)}</text>` +
                `<text x="${x + textPadL}" y="${y + 56}" font-size="16" fill="${colors.quiet}">${esc(subStr)}</text>` +
              `</g>` +
            `</g>`;
        });
      });

      function allocPortY(nodePos, side) {
        const key = side === "left" ? "leftPorts" : "rightPorts";
        const idx = nodePos[key];
        nodePos[key] = idx + 1;
        const offsets = [0, -14, 14, -22, 22, -8, 8];
        return nodePos.cy + offsets[idx % offsets.length];
      }

      // Track vertical lane usage strictly inside inter-column gutters so skip-column verticals NEVER overlap
      const gutterChannelCount = new Map();
      function allocGutterX(gutterIdx) {
        // gutterIdx = i means between col i and col i+1; -1 means left outer; nCols-1 means right outer
        const rank = gutterChannelCount.get(gutterIdx) || 0;
        gutterChannelCount.set(gutterIdx, rank + 1);
        let gLeft;
        let gRight;
        if (gutterIdx < 0) {
          gLeft = 8;
          gRight = padOuter - 8;
        } else if (gutterIdx >= nCols - 1) {
          gLeft = padOuter + (nCols - 1) * (nodeW + gapX) + nodeW + 8;
          gRight = svgW - 8;
        } else {
          gLeft = padOuter + gutterIdx * (nodeW + gapX) + nodeW + 10;
          gRight = gLeft + gapX - 20;
        }
        const span = Math.max(8, gRight - gLeft);
        const slots = 5;
        const frac = ((rank % slots) + 0.5) / slots;
        return gLeft + span * frac;
      }

      const placedEdges = [];
      let edgesSvg = "";
      let pillsSvg = "";

      function placePill(label, candidates) {
        const pillH = 28;
        const pillW = Math.max(44, label.length * 11 + 18);
        const base = candidates[0] || { x: svgW / 2, y: svgH / 2 };
        let chosen = null;

        function tryAt(rawX, rawY, allowBelowCanvas) {
          const cx = Math.max(pillW / 2 + 4, Math.min(svgW - pillW / 2 - 4, rawX));
          const maxY = allowBelowCanvas ? rawY : (svgH - pillH / 2 - 4);
          const cy = Math.max(headerY + 20 + pillH / 2, Math.min(maxY, rawY));
          const box = { x: cx - pillW / 2 - 3, y: cy - pillH / 2 - 3, w: pillW + 6, h: pillH + 6 };
          if (!obstacles.some((o) => boxesOverlap(o, box))) {
            return { cx, cy, pillW, pillH, box };
          }
          return null;
        }

        // 1. Primary candidates strictly along the edge curve
        for (const pt of candidates) {
          const hit = tryAt(pt.x, pt.y, false);
          if (hit) {
            chosen = hit;
            break;
          }
        }

        // 2. 16-direction expanding spiral around curve midpoint (hard obstacle exclusion!)
        if (!chosen) {
          const dirs = [
            [0, -1], [0, 1], [1, 0], [-1, 0],
            [1, -1], [-1, -1], [1, 1], [-1, 1],
            [0.5, -1], [-0.5, -1], [0.5, 1], [-0.5, 1],
            [1, -0.5], [-1, -0.5], [1, 0.5], [-1, 0.5],
          ];
          outer: for (let dist = 14; dist <= 320; dist += 14) {
            for (const [ux, uy] of dirs) {
              const hit = tryAt(base.x + ux * dist, base.y + uy * dist, false);
              if (hit) {
                chosen = hit;
                break outer;
              }
            }
          }
        }

        // 3. Full-canvas grid search picking nearest unobstructed slot (NEVER falls back onto a node or pill!)
        if (!chosen) {
          let bestDist = Infinity;
          const minX = pillW / 2 + 6;
          const maxX = svgW - pillW / 2 - 6;
          const minY = headerY + 22 + pillH / 2;
          const maxY = svgH - pillH / 2 - 6;
          for (let gy = minY; gy <= maxY; gy += 18) {
            for (let gx = minX; gx <= maxX; gx += 26) {
              const d2 = (gx - base.x) * (gx - base.x) + (gy - base.y) * (gy - base.y);
              if (d2 >= bestDist) continue;
              const hit = tryAt(gx, gy, false);
              if (hit) {
                bestDist = d2;
                chosen = hit;
              }
            }
          }
        }

        // 4. Outer-corridor bottom expansion row (guarantees mathematically 0 pill-pill & 0 pill-node overlap!)
        if (!chosen) {
          const minX = pillW / 2 + 8;
          const maxX = svgW - pillW / 2 - 8;
          const xs = [];
          for (let gx = minX; gx <= maxX; gx += pillW + 10) xs.push(gx);
          xs.sort((a, b) => Math.abs(a - base.x) - Math.abs(b - base.x));
          for (let row = 0; row < 12 && !chosen; row += 1) {
            const parkY = svgH + 10 + row * (pillH + 10);
            for (const gx of xs) {
              const hit = tryAt(gx, parkY, true);
              if (hit) {
                chosen = hit;
                svgH = Math.max(svgH, Math.ceil(hit.cy + pillH / 2 + 16));
                break;
              }
            }
          }
        }

        chosen.anchor = base;
        chosen.displaced = Math.hypot(chosen.cx - base.x, chosen.cy - base.y) > 30;
        obstacles.push(chosen.box);
        return chosen;
      }

      function emitEdge(e, d, pillCandidates) {
        const sev = e.maxSev || "low";
        const col = sevStroke[sev] || colors.low;
        const sw = Math.min(3.0, 1.5 + e.count * 0.22);
        const conceptsTxt = Array.from(e.concepts).join("、");
        const tip = `${e.src} → ${e.dst}：${e.count} 处冲突（${conceptsTxt}）`;
        const edgeId = `${uid}-e-${placedEdges.length}`;
        const label = `×${e.count}`;
        const pill = placePill(label, pillCandidates);
        const leaderSvg = pill.displaced && pill.anchor
          ? `<line x1="${pill.anchor.x.toFixed(1)}" y1="${pill.anchor.y.toFixed(1)}" x2="${pill.cx.toFixed(1)}" y2="${pill.cy.toFixed(1)}" stroke="${col}" stroke-width="1" stroke-dasharray="3 3" opacity="0.62" pointer-events="none"/>`
          : "";

        edgesSvg +=
          `<g class="topo-edge-group" data-edge-id="${edgeId}" data-edge-a="${esc(e.a)}" data-edge-b="${esc(e.b)}" data-edge-fids="${esc(e.findingIds.join(","))}" role="button" tabindex="0">` +
            `<title>${esc(tip)}</title>` +
            `<path d="${d}" fill="none" stroke="transparent" stroke-width="14"/>` +
            `<path d="${d}" fill="none" stroke="${col}" stroke-width="${sw.toFixed(2)}" marker-end="url(#${uid}-arr-${sev})"/>` +
          `</g>`;

        pillsSvg +=
          `<g class="topo-pill-group" data-edge-id="${edgeId}" data-edge-a="${esc(e.a)}" data-edge-b="${esc(e.b)}" data-edge-fids="${esc(e.findingIds.join(","))}" role="button" tabindex="0">` +
            `<title>${esc(tip)}</title>` +
            leaderSvg +
            `<rect x="${(pill.cx - pill.pillW / 2).toFixed(1)}" y="${(pill.cy - pill.pillH / 2).toFixed(1)}" width="${pill.pillW}" height="${pill.pillH}" rx="14" fill="${colors.pillBg}" stroke="${col}" stroke-width="1.3"/>` +
            `<text x="${pill.cx.toFixed(1)}" y="${pill.cy.toFixed(1)}" text-anchor="middle" dominant-baseline="central" font-size="16" font-weight="700" fill="${col}">${esc(label)}</text>` +
          `</g>`;

        placedEdges.push({ edgeId, a: e.a, b: e.b });
      }

      function cubicPoint(sx, sy, c1x, c1y, c2x, c2y, tx, ty, t) {
        const mt = 1 - t;
        return {
          x: mt * mt * mt * sx + 3 * mt * mt * t * c1x + 3 * mt * t * t * c2x + t * t * t * tx,
          y: mt * mt * mt * sy + 3 * mt * mt * t * c1y + 3 * mt * t * t * c2y + t * t * t * ty,
        };
      }

      // 1. Adjacent-column directed Bézier edges (strictly inside inter-column gutter)
      adjEdges.forEach((e) => {
        const pSrc = posMap.get(e.src);
        const pDst = posMap.get(e.dst);
        if (!pSrc || !pDst) return;
        const leftToRight = pSrc.colIdx < pDst.colIdx;
        const sx = leftToRight ? pSrc.x + nodeW : pSrc.x;
        const tx = leftToRight ? pDst.x : pDst.x + nodeW;
        const sy = allocPortY(pSrc, leftToRight ? "right" : "left");
        const ty = allocPortY(pDst, leftToRight ? "left" : "right");
        const dx = (tx - sx) * 0.46;
        const c1x = sx + dx;
        const c2x = tx - dx;
        const d = `M ${sx} ${sy} C ${c1x} ${sy}, ${c2x} ${ty}, ${tx} ${ty}`;
        const cands = [0.5, 0.36, 0.64, 0.28, 0.72, 0.43, 0.57].map((t) =>
          cubicPoint(sx, sy, c1x, sy, c2x, ty, tx, ty, t)
        );
        emitEdge(e, d, cands);
      });

      // 2. Skip-column Top & Bottom outer-corridor buses (ZERO node piercing!)
      function routeSkipBus(list, isTop) {
        list.forEach((e, idx) => {
          const pSrc = posMap.get(e.src);
          const pDst = posMap.get(e.dst);
          if (!pSrc || !pDst) return;
          const goingRight = pSrc.colIdx < pDst.colIdx;
          const srcSide = goingRight ? "right" : "left";
          const dstSide = goingRight ? "left" : "right";
          const sx = goingRight ? pSrc.x + nodeW : pSrc.x;
          const tx = goingRight ? pDst.x : pDst.x + nodeW;
          const sy = allocPortY(pSrc, srcSide);
          const ty = allocPortY(pDst, dstSide);

          // Dedicated vertical channels STRICTLY inside empty inter-column gutters!
          const srcGutter = goingRight ? pSrc.colIdx : pSrc.colIdx - 1;
          const dstGutter = goingRight ? pDst.colIdx - 1 : pDst.colIdx;
          const vxS = allocGutterX(srcGutter);
          const vxT = allocGutterX(dstGutter);
          const laneY = isTop
            ? (padTop - 26 - idx * laneStep)
            : (contentBottom + 28 + idx * laneStep);

          const dirS = vxS >= sx ? 1 : -1;
          const dirT = tx >= vxT ? 1 : -1;
          const dirV1 = laneY < sy ? -1 : 1;
          const dirH = vxT >= vxS ? 1 : -1;
          const dirV2 = ty >= laneY ? 1 : -1;
          const rS = Math.min(8, Math.abs(vxS - sx) / 2, Math.abs(laneY - sy) / 2);
          const rM1 = Math.min(8, Math.abs(laneY - sy) / 2, Math.abs(vxT - vxS) / 2);
          const rM2 = Math.min(8, Math.abs(ty - laneY) / 2, Math.abs(vxT - vxS) / 2);
          const rT = Math.min(8, Math.abs(tx - vxT) / 2, Math.abs(ty - laneY) / 2);

          const d = [
            `M ${sx} ${sy}`,
            `L ${vxS - dirS * rS} ${sy}`,
            `Q ${vxS} ${sy} ${vxS} ${sy + dirV1 * rS}`,
            `L ${vxS} ${laneY - dirV1 * rM1}`,
            `Q ${vxS} ${laneY} ${vxS + dirH * rM1} ${laneY}`,
            `L ${vxT - dirH * rM2} ${laneY}`,
            `Q ${vxT} ${laneY} ${vxT} ${laneY + dirV2 * rM2}`,
            `L ${vxT} ${ty - dirV2 * rT}`,
            `Q ${vxT} ${ty} ${vxT + dirT * rT} ${ty}`,
            `L ${tx} ${ty}`,
          ].join(" ");

          const midX = (vxS + vxT) / 2;
          const cands = [0, 36, -36, 72, -72, 108, -108, 144, -144].map((off) => ({
            x: Math.max(Math.min(vxS, vxT) + 26, Math.min(Math.max(vxS, vxT) - 26, midX + off)),
            y: laneY,
          }));
          emitEdge(e, d, cands);
        });
      }
      routeSkipBus(skipTopEdges, true);
      routeSkipBus(skipBotEdges, false);

      // 3. Same-column edges routed strictly in the column's empty left/right outer channel (ZERO card piercing!)
      sameColEdges.forEach((e, idx) => {
        const pSrc = posMap.get(e.src);
        const pDst = posMap.get(e.dst);
        if (!pSrc || !pDst) return;
        const useRight = pSrc.colIdx === nCols - 1 && nCols > 1;
        const side = useRight ? "right" : "left";
        const sx = useRight ? pSrc.x + nodeW : pSrc.x;
        const tx = useRight ? pDst.x + nodeW : pDst.x;
        const sy = allocPortY(pSrc, side);
        const ty = allocPortY(pDst, side);
        const gutterIdx = useRight ? nCols - 1 : pSrc.colIdx - 1;
        const vx = allocGutterX(gutterIdx);
        const d = `M ${sx} ${sy} C ${vx} ${sy}, ${vx} ${ty}, ${tx} ${ty}`;
        const cands = [0.5, 0.35, 0.65, 0.25, 0.75].map((t) =>
          cubicPoint(sx, sy, vx, sy, vx, ty, tx, ty, t)
        );
        emitEdge(e, d, cands);
      });

      const cleanNotice = model.edges.length === 0
        ? `<text x="${svgW / 2}" y="${svgH - 14}" text-anchor="middle" font-size="16" font-weight="600" fill="${colors.green}">全介质零漂移 — 已核验 ${model.nodeMap.size} 个文件完全一致</text>`
        : "";

      const svgHtml =
        `<svg class="topo-svg" width="${svgW}" height="${svgH}" viewBox="0 0 ${svgW} ${svgH}" role="group" aria-label="跨介质冲突拓扑图">` +
          `<defs>${defsSvg}</defs>` +
          colsSvg +
          edgesSvg +
          nodesSvg +
          pillsSvg +
          cleanNotice +
        `</svg>`;

      return { html: svgHtml, svgW, overflows: svgW > availW + 4 };
    }

    function paint() {
      const model = buildGraphModel();
      const isNarrow = window.innerWidth <= 768;

      const conceptOptions = ['<option value="all">全部概念（' + conceptMap.size + '）</option>']
        .concat(
          Array.from(conceptMap.entries()).map(
            ([k, info]) => `<option value="${esc(k)}"${state.conceptKey === k ? " selected" : ""}>${esc(info.label)}　${info.count} 对</option>`
          )
        )
        .join("");

      const zoomControls = isNarrow
        ? ""
        : `<button type="button" class="btn-soft" data-topo-act="zoom-out" aria-label="缩小拓扑图">−</button>` +
          `<span class="num" style="min-width:3.4rem;text-align:center;color:var(--ink-2);">${Math.round(state.zoom * 100)}%</span>` +
          `<button type="button" class="btn-soft" data-topo-act="zoom-in" aria-label="放大拓扑图">+</button>` +
          `<button type="button" class="btn-soft" data-topo-act="zoom-reset">重置视图</button>`;

      const colors = getThemeColors();
      const legendHtml =
        `<div class="topo-legend">` +
          `<span class="topo-legend-item"><span class="topo-dot" style="background:${colors.crit}"></span>严重</span>` +
          `<span class="topo-legend-item"><span class="topo-dot" style="background:${colors.high}"></span>高</span>` +
          `<span class="topo-legend-item"><span class="topo-dot" style="background:${colors.med}"></span>中</span>` +
          `<span class="topo-legend-item"><svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><polygon points="8,1 10.1,5.8 15.2,5.8 11.1,9.1 12.6,14.2 8,11.1 3.4,14.2 4.9,9.1 0.8,5.8 5.9,5.8" fill="${colors.green}"/></svg>权威锚点</span>` +
          `<span class="topo-legend-item">箭头方向：权威锚点 → 漂移节点</span>` +
        `</div>`;

      container.innerHTML =
        `<div class="topo-shell">` +
          `<div class="topo-toolbar">` +
            `<div class="topo-controls">` +
              (conceptMap.size > 0 ? `<select data-topo-concept aria-label="按概念筛选拓扑子图">${conceptOptions}</select>` : "") +
              zoomControls +
            `</div>` +
            legendHtml +
          `</div>` +
          `<div class="topo-stage" data-topo-stage></div>` +
          `<div class="topo-status-bar"><span data-topo-hint>悬停节点或边柔化聚焦，点击节点或边精准筛选对应冲突对</span><span data-topo-scroll-hint class="topo-scroll-hint" hidden>可左右拖动查看完整拓扑</span></div>` +
        `</div>`;

      const stage = container.querySelector("[data-topo-stage]");
      const hintEl = container.querySelector("[data-topo-hint]");
      const scrollHintEl = container.querySelector("[data-topo-scroll-hint]");

      if (isNarrow) {
        stage.innerHTML = renderMobileView(model);
      } else {
        const stageW = Math.max(stage.clientWidth - 22, 0);
        const res = renderDesktopSvg(model, stageW);
        stage.innerHTML = `<div class="topo-svg-inner" style="transform:scale(${state.zoom});">${res.html}</div>`;
        if (scrollHintEl) {
          scrollHintEl.hidden = !(res.overflows || state.zoom > 1.01);
        }
      }

      // Bind toolbar controls
      const cSel = container.querySelector("[data-topo-concept]");
      if (cSel) {
        cSel.addEventListener("change", () => {
          state.conceptKey = cSel.value;
          paint();
        });
      }
      container.querySelectorAll("[data-topo-act]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const act = btn.dataset.topoAct;
          if (act === "zoom-in") state.zoom = Math.min(1.8, +(state.zoom + 0.15).toFixed(2));
          else if (act === "zoom-out") state.zoom = Math.max(0.7, +(state.zoom - 0.15).toFixed(2));
          else if (act === "zoom-reset") {
            state.zoom = 1;
            state.conceptKey = "all";
          }
          paint();
        });
      });

      // Interactive hover focus & click filtering (desktop SVG)
      const svg = stage.querySelector(".topo-svg");
      if (svg) {
        const allNodes = Array.from(svg.querySelectorAll(".topo-node"));
        const allEdgeGs = Array.from(svg.querySelectorAll(".topo-edge-group"));
        const allPillGs = Array.from(svg.querySelectorAll(".topo-pill-group"));

        function clearFocus() {
          svg.classList.remove("has-focus");
          allNodes.forEach((n) => n.classList.remove("is-lit"));
          allEdgeGs.forEach((e) => e.classList.remove("is-lit"));
          allPillGs.forEach((p) => p.classList.remove("is-lit"));
          if (hintEl) hintEl.textContent = "悬停节点或边柔化聚焦，点击节点或边精准筛选对应冲突对";
        }

        function focusNode(path) {
          svg.classList.add("has-focus");
          const neighbors = new Set([path]);
          const litEdgeIds = new Set();
          allEdgeGs.forEach((eg) => {
            if (eg.dataset.edgeA === path || eg.dataset.edgeB === path) {
              eg.classList.add("is-lit");
              litEdgeIds.add(eg.dataset.edgeId);
              neighbors.add(eg.dataset.edgeA);
              neighbors.add(eg.dataset.edgeB);
            } else {
              eg.classList.remove("is-lit");
            }
          });
          allPillGs.forEach((pg) => pg.classList.toggle("is-lit", litEdgeIds.has(pg.dataset.edgeId)));
          allNodes.forEach((n) => n.classList.toggle("is-lit", neighbors.has(n.dataset.nodePath)));
          if (hintEl) hintEl.textContent = `聚焦文件：${path}（点击筛选该文件相关冲突）`;
        }

        function focusEdge(edgeId, a, b) {
          svg.classList.add("has-focus");
          allEdgeGs.forEach((eg) => eg.classList.toggle("is-lit", eg.dataset.edgeId === edgeId));
          allPillGs.forEach((pg) => pg.classList.toggle("is-lit", pg.dataset.edgeId === edgeId));
          allNodes.forEach((n) => n.classList.toggle("is-lit", n.dataset.nodePath === a || n.dataset.nodePath === b));
          if (hintEl) hintEl.textContent = `聚焦冲突边：${a} ↔ ${b}（点击精准筛选此双向文件对）`;
        }

        allNodes.forEach((node) => {
          const p = node.dataset.nodePath;
          node.addEventListener("mouseenter", () => focusNode(p));
          node.addEventListener("focus", () => focusNode(p));
          node.addEventListener("mouseleave", clearFocus);
          node.addEventListener("blur", clearFocus);
          const trigger = () => {
            if (typeof opts.onSelectNode === "function") opts.onSelectNode({ path: p, conceptKey: state.conceptKey });
          };
          node.addEventListener("click", trigger);
          node.addEventListener("keydown", (ev) => {
            if (ev.key === "Enter" || ev.key === " ") {
              ev.preventDefault();
              trigger();
            }
          });
        });

        [...allEdgeGs, ...allPillGs].forEach((el) => {
          const eid = el.dataset.edgeId;
          const a = el.dataset.edgeA;
          const b = el.dataset.edgeB;
          const fids = (el.dataset.edgeFids || "").split(",").filter(Boolean);
          el.addEventListener("mouseenter", () => focusEdge(eid, a, b));
          el.addEventListener("focus", () => focusEdge(eid, a, b));
          el.addEventListener("mouseleave", clearFocus);
          el.addEventListener("blur", clearFocus);
          const trigger = () => {
            if (typeof opts.onSelectEdge === "function") {
              opts.onSelectEdge({ a, b, findingIds: fids, conceptKey: state.conceptKey });
            }
          };
          el.addEventListener("click", trigger);
          el.addEventListener("keydown", (ev) => {
            if (ev.key === "Enter" || ev.key === " ") {
              ev.preventDefault();
              trigger();
            }
          });
        });
      } else {
        // Mobile heatmap card events
        stage.querySelectorAll("[data-node-path]").forEach((btn) => {
          btn.addEventListener("click", () => {
            if (typeof opts.onSelectNode === "function") {
              opts.onSelectNode({ path: btn.dataset.nodePath, conceptKey: state.conceptKey });
            }
          });
        });
        stage.querySelectorAll("[data-edge-a]").forEach((btn) => {
          btn.addEventListener("click", () => {
            if (typeof opts.onSelectEdge === "function") {
              opts.onSelectEdge({
                a: btn.dataset.edgeA,
                b: btn.dataset.edgeB,
                findingIds: (btn.dataset.edgeFids || "").split(",").filter(Boolean),
                conceptKey: state.conceptKey,
              });
            }
          });
        });
      }
    }

    paint();

    // Responsive re-layout on viewport resize / theme change without leaking duplicate listeners
    if (container._topoResizeHandler) {
      window.removeEventListener("resize", container._topoResizeHandler);
    }
    let lastBucket = window.innerWidth <= 768 ? "mobile" : (window.innerWidth < 1140 ? "tablet" : "desktop");
    let resizeTimer = null;
    container._topoResizeHandler = () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        const nextBucket = window.innerWidth <= 768 ? "mobile" : (window.innerWidth < 1140 ? "tablet" : "desktop");
        if (nextBucket !== lastBucket) {
          lastBucket = nextBucket;
          paint();
        }
      }, 120);
    };
    window.addEventListener("resize", container._topoResizeHandler);

    return { repaint: paint };
  }

  window.DriftTopology = {
    esc,
    baseName,
    formatOptical,
    formatQty,
    renderStructuredDiff,
    renderStarRuler,
    render,
    MEDIUM_CN,
    SEV_CN,
  };
})();

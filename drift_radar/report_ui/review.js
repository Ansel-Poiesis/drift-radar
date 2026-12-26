(() => {
  "use strict";
  const $ = s => document.querySelector(s);
  const all = s => [...document.querySelectorAll(s)];
  const cards = all(".finding");
  const groups = all(".group");
  const select = $("#pair"), compact = $("#small-group");
  const severity = $("#severity"), type = $("#type-filter"), search = $("#search-box");
  const toolbar = $("#filters"), pager = $("#pager");
  function normalize(text) {
    return text.toLowerCase().replace(/(\d),(?=\d)/g, "$1");
  }
  const index = new Map(cards.map(el => [el, normalize([el.dataset.key, el.dataset.id, el.textContent].join(" "))]));
  const match = (op, a, b) => ({"<":a<b, "<=":a<=b, ">":a>b, ">=":a>=b, "==":a===b, "!=":a!==b})[op];
  const format = n => n.toLocaleString("zh-CN", {maximumFractionDigits: 12});

  // One active probe. The original finding and exports always retain the solver input.
  const probe = document.createElement("section");
  probe.className = "probe";
  probe.innerHTML = '<div class="experiment"><label for="trial">试算输入</label><div class="entry"><input id="trial" type="number" step="any" required><span id="unit"></span></div><button type="button" id="restore">恢复反例</button></div><div class="outcomes" aria-live="polite"></div>';
  const input = probe.querySelector("input");
  const outcomes = probe.querySelector(".outcomes");
  let trial;
  function calculate() {
    const value = input.valueAsNumber;
    const valid = input.validity.valid && Number.isFinite(value);
    input.setAttribute("aria-invalid", String(!valid));
    [...outcomes.children].forEach((row, i) => {
      const [op, n] = trial.rules[i];
      const result = valid && match(op, value, n);
      row.dataset.pass = valid ? String(result) : "";
      row.lastChild.textContent = valid ? (result ? "符合" : "不符合") : "待输入";
    });
  }
  input.oninput = calculate;
  function setInput(value) {
    input.value = value;
    calculate();
  }
  probe.querySelector("#restore").onclick = () => setInput(trial.input);
  function showTrial(card) {
    probe.remove();
    if (!card?.dataset.probe) return;
    trial = JSON.parse(card.dataset.probe);
    probe.querySelector("#unit").textContent = trial.unit;
    outcomes.replaceChildren(...trial.rules.map(([op, val], i) => {
      const row = document.createElement("div");
      const side = document.createElement("span");
      const edge = document.createElement("button");
      side.textContent = (i ? "乙　" : "甲　") + card.querySelectorAll(".medium")[i].firstChild.textContent;
      edge.type = "button";
      edge.textContent = op.replace("<=", "≤").replace(">=", "≥") + " " + format(val);
      edge.setAttribute("aria-label", "试算" + (i ? "乙" : "甲") + "侧边界 " + val);
      edge.title = "点击试算边界";
      edge.onclick = () => setInput(val);
      row.append(side, edge, document.createElement("strong"));
      return row;
    }));
    card.querySelector(".sources").before(probe);
    setInput(trial.input);
  }

  let active, filtered = new Map(), rows = [];
  function show(card) {
    if (active) active.hidden = true;
    active = card;
    showTrial(card);
    if (!card) return;
    card.hidden = false;
    const key = card.dataset.key;
    groups.forEach(b => b.setAttribute("aria-pressed", String(b.dataset.key === key)));
    compact.value = key;
    if (rows !== filtered.get(key)) {
      rows = filtered.get(key);
      select.replaceChildren(...rows.map(el => new Option(el.dataset.pair, el.dataset.id)));
    }
    select.value = card.dataset.id;
    const i = rows.indexOf(card);
    $("#position").textContent = (i + 1) + " / " + rows.length;
    $("#prev").disabled = i === 0;
    $("#next").disabled = i === rows.length - 1;
  }
  function apply(preferred) {
    const q = normalize(search.value.trim());
    filtered = new Map();
    let count = 0;
    for (const el of cards) {
      if (type.value !== "all" && type.value !== el.dataset.type) continue;
      if (severity.value !== "all" && severity.value !== el.dataset.severity) continue;
      if (q && !index.get(el).includes(q)) continue;
      const key = el.dataset.key;
      if (!filtered.has(key)) filtered.set(key, []);
      filtered.get(key).push(el);
      count++;
    }
    const choices = [];
    for (const b of groups) {
      const key = b.dataset.key;
      const size = filtered.get(key)?.length || 0;
      b.hidden = size === 0;
      const ruleIds = new Set((filtered.get(key) || []).flatMap(row =>
        [...row.querySelectorAll(".source")].map(side => side.querySelector(".medium span").textContent || side.querySelector(".loc").textContent)));
      b.querySelector("span").textContent = ruleIds.size + " 条关联规则";
      b.querySelector("b").textContent = size + " 对";
      if (size) choices.push(new Option(b.querySelector("strong").textContent + "　" + size + " 对", key));
    }
    compact.replaceChildren(...choices);
    $("#total").textContent = "匹配 " + count + " / " + cards.length + " 对";
    $("#empty").hidden = count > 0;
    $("nav").hidden = pager.hidden = !count;
    $(".workspace").classList.toggle("empty", !count);
    const sameGroup = filtered.get(active?.dataset.key);
    show(preferred || (sameGroup?.includes(active) ? active : sameGroup?.[0]) || filtered.values().next().value?.[0]);
  }
  function reset(preferred) {
    type.value = severity.value = "all";
    search.value = "";
    apply(preferred);
  }
  function address() {
    const target = cards.find(c => "#" + c.dataset.id === location.hash);
    if (target) reset(target);
    if (location.hash === "#files") $("#files").open = true;
  }
  if (cards.length) {
    cards.forEach(c => c.hidden = true);
    apply();
    address();
    window.addEventListener("hashchange", address);
    groups.forEach(b => b.onclick = () => {
      show(filtered.get(b.dataset.key)[0]);
      if (pager.getBoundingClientRect().top < 0) pager.scrollIntoView({block:"start"});
    });
    compact.onchange = () => show(filtered.get(compact.value)[0]);
    select.onchange = () => show(rows[select.selectedIndex]);
    $("#prev").onclick = () => show(rows[select.selectedIndex - 1]);
    $("#next").onclick = () => show(rows[select.selectedIndex + 1]);
    type.onchange = severity.onchange = search.oninput = () => apply();
    all(".reset").forEach(b => b.onclick = () => { reset(cards[0]); search.focus({preventScroll:true}); });
  } else {
    $("nav").hidden = pager.hidden = toolbar.hidden = true;
    $(".workspace").classList.add("empty");
  }
  $("#inspect").onclick = () => $("#files").open = true;
  const root = document.documentElement;
  function theme(dark) {
    root.dataset.mode = dark ? "dark" : "light";
    $("#theme").textContent = dark ? "浅色" : "深色";
  }
  theme(matchMedia("(prefers-color-scheme:dark)").matches);
  $("#theme").onclick = () => theme(root.dataset.mode !== "dark");
  function download(id, name) {
    const data = JSON.parse($("#" + id).textContent);
    const text = typeof data === "string" ? data : JSON.stringify(data, null, 2) + "\n";
    const url = URL.createObjectURL(new Blob([text], {type: name.endsWith(".diff") ? "text/x-diff" : "application/json"}));
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  $("#export-invariants").onclick = () => download("invariants-manifest", "invariants.v1.json");
  $("#export-diff").onclick = () => download("combined-diff", "alignment.diff");
  root.classList.add("interactive");
})();

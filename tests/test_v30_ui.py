"""DriftRadar v3.0 UI test suite: Offline Report 2.0, Topology 2.0, and Web Workbench 2.0."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import tempfile
import threading
import time
try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:
    try:
        import tomli as tomllib  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]
import unittest
import urllib.request
from pathlib import Path

from drift_radar.engine import DriftCompiler
from drift_radar.models import (
    ArtifactSource,
    AtomicInvariant,
    ConditionPredicate,
    ConflictType,
    ContradictionFinding,
    MediumType,
    NormalizedQuantity,
    Operator,
    ScanReport,
    Severity,
)
from drift_radar.reporter import render_html_report, write_html_report
from drift_radar.web_ui import render_workbench_html

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = REPO_ROOT / "examples" / "acme_refund_case"

_BROWSER_CANDIDATES = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)


def _find_browser_executable() -> str | None:
    for cand in _BROWSER_CANDIDATES:
        if os.path.isfile(cand):
            return cand
    return None


def _build_clean_repo(dst: Path) -> None:
    dst.mkdir(parents=True, exist_ok=True)
    (dst / "policy.md").write_text(
        "- 制度版本：v3.0\n"
        "- 生效日期：2026-06-01\n"
        "客户在 14 天内可申请全额退款。\n"
        "单笔自动审批退款上限不超过 2000 元。\n"
        "私有化定制部署订单严禁退款。\n",
        encoding="utf-8",
    )
    (dst / "service.py").write_text(
        "POLICY_VERSION = 'v3.0'\n"
        "MAX_REFUND_WINDOW_DAYS = 14\n"
        "AUTO_APPROVE_REFUND_LIMIT_CNY = 2000\n"
        "ALLOW_CUSTOM_DEPLOYMENT_REFUND = False\n",
        encoding="utf-8",
    )


def _build_dense_cjk_repo(dst: Path) -> None:
    (dst / "docs_compliance_governance_2026").mkdir(parents=True, exist_ok=True)
    (dst / "services_enterprise_billing_core").mkdir(parents=True, exist_ok=True)
    (dst / "ai_copilot_orchestration_prompts").mkdir(parents=True, exist_ok=True)
    (dst / "finance_pricing_matrices").mkdir(parents=True, exist_ok=True)

    (dst / "docs_compliance_governance_2026" / "中国区企业级订单退款管理总则_2026Q4_修订版.md").write_text(
        "- 制度版本：v3.2\n"
        "- 生效日期：2026-09-01\n"
        "客户在 7 天内可申请全额退款。\n"
        "单笔自动审批退款上限不超过 2000 元。\n"
        "提前解约违约金费率为 5%（不含税）。\n",
        encoding="utf-8",
    )
    (dst / "services_enterprise_billing_core" / "subscription_refund_eligibility_engine.py").write_text(
        "POLICY_VERSION = 'v2.8'  # driftradar: ignore policy.version expires=2024-01-01 reason=\"旧网关灰度过渡期\"\n"
        "MAX_REFUND_WINDOW_DAYS = 14\n"
        "AUTO_APPROVE_REFUND_LIMIT_CNY = 5000\n",
        encoding="utf-8",
    )
    (dst / "ai_copilot_orchestration_prompts" / "pre_sales_enterprise_sla_and_contract_advisor.yaml").write_text(
        "system_prompt: |\n"
        "  客户在 30 天内可申请全额退款。\n"
        "  单笔自动审批退款上限不超过 6000 元。\n"
        "  提前解约违约金费率为 3%（不含税）。\n",
        encoding="utf-8",
    )
    (dst / "finance_pricing_matrices" / "enterprise_subscription_refund_matrix.csv").write_text(
        "scope,metric,rule_operator,value,unit,basis\n"
        "global,refund_window_days,<=,10,自然日,\n"
        "global,auto_approve_limit,<=,3000,元,\n",
        encoding="utf-8",
    )


class TestV30UIStaticContracts(unittest.TestCase):
    @unittest.skipUnless(tomllib is not None, "requires tomllib or tomli")
    def test_package_data_covers_all_report_ui_assets(self) -> None:
        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        patterns = pyproject["tool"]["setuptools"]["package-data"]["drift_radar"]
        self.assertIn("report_ui/*.css", patterns)
        self.assertIn("report_ui/*.js", patterns)
        ui_dir = REPO_ROOT / "drift_radar" / "report_ui"
        for asset in ("tokens.css", "topology.js", "review.css", "review.js", "workbench.css", "workbench.js"):
            self.assertTrue((ui_dir / asset).is_file(), f"Missing report_ui asset: {asset}")

    def test_offline_report_renders_expired_suppressions_star_ruler_topology_and_review_controls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "dense"
            _build_dense_cjk_repo(repo)
            report = DriftCompiler().scan(repo)
            self.assertGreaterEqual(len(report.expired_suppressions), 1)

            page = render_html_report(report)
            # P0-3: Expired suppression details MUST be rendered inside notice list!
            self.assertIn("过期豁免", page)
            self.assertIn("policy.version", page)
            self.assertIn("2024-01-01", page)
            self.assertIn("旧网关灰度过渡期", page)

            # Shared Topology 2.0 + Concept Star Ruler + 3-state review & exports
            self.assertIn("window.DriftTopology", page)
            self.assertIn('id="topo-graph-wrap"', page)
            self.assertIn('id="star-ruler-slot"', page)
            self.assertIn('id="export-pr-md"', page)
            self.assertIn('id="export-ignore-yaml"', page)
            self.assertIn(":where(button):hover:not(:disabled)", page)

            # Frontend 4.0 redlines: 0 middot, 0 external CDN, 0 window.confirm
            self.assertNotIn("\u00b7", page)
            self.assertNotRegex(page, r'(?:href|src)=["\']https?://')
            self.assertNotIn("window.confirm(", page)

            # Embedded report-data JSON parses cleanly and includes concept_clusters
            raw_meta = page.split('id="report-data">', 1)[1].split("</script>", 1)[0]
            parsed = json.loads(raw_meta)
            self.assertGreaterEqual(len(parsed["concept_clusters"]), 1)

    def test_offline_clean_report_renders_emerald_pass_certificate_and_baseline_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "clean"
            _build_clean_repo(repo)
            report = DriftCompiler().scan(repo)
            self.assertEqual(report.findings, [])

            page = render_html_report(report)
            self.assertIn("全介质对齐通过凭证", page)
            self.assertIn("对齐基线", page)
            self.assertIn('<details id="files" open>', page)
            self.assertNotIn("\u00b7", page)

    def test_offline_probe_supports_between_intervals_boolean_and_multidim_context(self) -> None:
        left_between = AtomicInvariant(
            id="INV-1",
            concept_key="refund.window_days",
            concept_label="退款窗口",
            conditions=[ConditionPredicate(var="customer_tier", op="==", value="vip")],
            quantity=NormalizedQuantity(
                raw_value="[7, 30]",
                value=7.0,
                upper_value=30.0,
                canonical_unit="calendar_day",
                dimension="duration",
                comparable_value=7.0,
                comparable_upper=30.0,
                lower_inclusive=True,
                upper_inclusive=False,
                operator=Operator.BETWEEN,
            ),
            source=ArtifactSource(path="policy.md", medium=MediumType.DOC, line_start=1, line_end=1, excerpt="7-30天"),
            extraction_method="test",
        )
        right_lte = AtomicInvariant(
            id="INV-2",
            concept_key="refund.window_days",
            concept_label="退款窗口",
            quantity=NormalizedQuantity(
                raw_value="<= 14",
                value=14.0,
                canonical_unit="calendar_day",
                dimension="duration",
                comparable_value=14.0,
                operator=Operator.LTE,
            ),
            source=ArtifactSource(path="svc.py", medium=MediumType.CODE, line_start=2, line_end=2, excerpt="<= 14"),
            extraction_method="test",
        )
        f_interval = ContradictionFinding(
            id="DRF-101",
            conflict_type=ConflictType.VALUE_CONFLICT,
            severity=Severity.HIGH,
            concept_key="refund.window_days",
            concept_label="退款窗口",
            title="区间冲突",
            summary="区间不一致",
            impact="边界裁决不一致",
            left=left_between,
            right=right_lte,
            witness_value=20.0,
            witness_context={"customer_tier": "vip"},
            witness_summary="见证输入 20 自然日",
        )
        left_bool = AtomicInvariant(
            id="INV-3",
            concept_key="refund.custom_deployment_eligible",
            concept_label="定制部署退款资格",
            quantity=NormalizedQuantity(
                raw_value="forbid",
                canonical_unit="boolean",
                dimension="boolean",
                operator=Operator.FORBID,
            ),
            source=ArtifactSource(path="policy.md", medium=MediumType.DOC, line_start=3, line_end=3, excerpt="严禁退款"),
            extraction_method="test",
        )
        right_bool = AtomicInvariant(
            id="INV-4",
            concept_key="refund.custom_deployment_eligible",
            concept_label="定制部署退款资格",
            quantity=NormalizedQuantity(
                raw_value="allow",
                canonical_unit="boolean",
                dimension="boolean",
                operator=Operator.ALLOW,
            ),
            source=ArtifactSource(path="prompt.yaml", medium=MediumType.PROMPT, line_start=4, line_end=4, excerpt="允许退款"),
            extraction_method="test",
        )
        f_bool = ContradictionFinding(
            id="DRF-102",
            conflict_type=ConflictType.POLARITY_CONFLICT,
            severity=Severity.CRITICAL,
            concept_key="refund.custom_deployment_eligible",
            concept_label="定制部署退款资格",
            title="布尔极性冲突",
            summary="允许与禁止冲突",
            impact="越权退款",
            left=left_bool,
            right=right_bool,
        )

        synth_token = "sk-" + "proj-SUPERSECRETKEY1234567890ABCDEF"
        rep = ScanReport(
            project_root="demo",
            generated_at="2026-12-27T00:00:00Z",
            invariants=[left_between, right_lte, left_bool, right_bool],
            findings=[f_interval, f_bool],
            expired_suppressions=[
                {
                    "id": "EXP-1",
                    "concept_key": "refund.window_days",
                    "path": "svc.py",
                    "expires": "2024-05-01",
                    "reason": f"TOKEN={synth_token}",
                }
            ],
        )
        page = render_html_report(rep)
        self.assertNotIn(synth_token, page)
        self.assertIn("[REDACTED]", page)
        self.assertIn('&quot;op&quot;: &quot;between&quot;', page)
        self.assertIn('&quot;mode&quot;: &quot;boolean&quot;', page)
        self.assertIn("customer_tier=vip", page)

    def test_web_ui_html_contracts_dual_theme_no_confirm_no_middot_no_cdn(self) -> None:
        html_doc = render_workbench_html(
            default_target=str(DEMO_DIR),
            capabilities={"z3_smt": True, "tree_sitter": True, "sqlglot": True, "excel": False, "word": False, "pdf": False},
        )
        self.assertIn("DriftRadar 工作台", html_doc)
        self.assertIn('id="theme-toggle"', html_doc)
        self.assertIn(':root[data-mode="dark"]', html_doc)
        self.assertIn(":where(button):hover:not(:disabled)", html_doc)
        self.assertIn("window.DriftTopology", html_doc)
        self.assertIn("renderTopologyGraph", html_doc)
        self.assertIn('id="sb-witness-btn"', html_doc)
        self.assertIn('id="patch-confirm-bar"', html_doc)
        self.assertIn('id="rollback-latest-btn"', html_doc)
        self.assertNotIn("confirm(", html_doc)
        self.assertNotIn("\u00b7", html_doc)
        self.assertNotRegex(html_doc, r'(?:href|src)=["\']https?://')


class TestV30UIPlaywrightE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            from playwright.sync_api import sync_playwright  # noqa: F401
        except ImportError as exc:
            raise unittest.SkipTest(f"Playwright unavailable in CI: {exc}")
        cls.browser_exec = _find_browser_executable()
        if not cls.browser_exec:
            raise unittest.SkipTest("No local Chrome/Chromium/Edge binary found for Playwright")

    def test_offline_report_e2e_review_undo_expired_and_dense_svg_zero_overflow(self) -> None:
        from playwright.sync_api import sync_playwright

        with tempfile.TemporaryDirectory() as tmp:
            dense_repo = Path(tmp) / "dense"
            _build_dense_cjk_repo(dense_repo)
            report = DriftCompiler().scan(dense_repo)
            html_path = write_html_report(report, Path(tmp) / "dense_report.html")

            with sync_playwright() as p:
                browser = p.chromium.launch(executable_path=self.browser_exec, headless=True)
                try:
                    ctx = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
                    page = ctx.new_page()
                    errors: list[str] = []
                    page.on("pageerror", lambda e: errors.append(str(e)))
                    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)

                    page.goto(html_path.as_uri(), wait_until="load")
                    self.assertEqual(errors, [])

                    # Expired suppression notice expanded
                    page.locator("details.notice summary").click()
                    lis = page.locator("details.notice ul li").all_inner_texts()
                    self.assertTrue(any("过期豁免" in t and "2024-01-01" in t for t in lis), lis)

                    # 3-state review marking + Ctrl+Z undo
                    sup_btn = page.locator(".finding:not([hidden]) .review-btn[data-choice='suppress']")
                    sup_btn.click()
                    self.assertEqual(sup_btn.get_attribute("aria-pressed"), "true")
                    page.keyboard.press("Control+z")
                    self.assertEqual(sup_btn.get_attribute("aria-pressed"), "false")

                    # Topology 2.0 SVG geometry zero overflow & zero collision
                    page.click("#view-topo-btn")
                    page.wait_for_timeout(120)
                    svg_check = page.evaluate(
                        """() => {
                          const svg = document.querySelector('svg.topo-svg');
                          if (!svg) return { missing: true };
                          let textOver = 0, lineOv = 0, pillOv = 0, coll = 0;
                          const nodeRects = [];
                          for (const g of svg.querySelectorAll('.topo-node')) {
                            const rr = g.querySelector('rect').getBoundingClientRect();
                            nodeRects.push(rr);
                            const ts = [...g.querySelectorAll('text')];
                            for (const t of ts) {
                              const tr = t.getBoundingClientRect();
                              if (tr.right > rr.right - 1 || tr.left < rr.left + 1) textOver++;
                            }
                            if (ts.length >= 2 && ts[0].getBoundingClientRect().bottom > ts[1].getBoundingClientRect().top + 0.5) lineOv++;
                          }
                          const pillRects = [];
                          for (const pg of svg.querySelectorAll('.topo-pill-group')) {
                            const rr = pg.querySelector('rect').getBoundingClientRect();
                            const tr = pg.querySelector('text').getBoundingClientRect();
                            pillRects.push(rr);
                            if (tr.top < rr.top - 0.5 || tr.bottom > rr.bottom + 0.5) pillOv++;
                          }
                          for (let i = 0; i < pillRects.length; i++) {
                            for (let j = i + 1; j < pillRects.length; j++) {
                              const a = pillRects[i], b = pillRects[j];
                              if (a.left < b.right - 0.5 && b.left < a.right - 0.5 && a.top < b.bottom - 0.5 && b.top < a.bottom - 0.5) coll++;
                            }
                          }
                          const ox = Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth);
                          return { missing: false, textOver, lineOv, pillOv, coll, ox };
                        }"""
                    )
                    self.assertFalse(svg_check["missing"])
                    self.assertEqual(svg_check["textOver"], 0)
                    self.assertEqual(svg_check["lineOv"], 0)
                    self.assertEqual(svg_check["pillOv"], 0)
                    self.assertEqual(svg_check["coll"], 0)
                    self.assertEqual(svg_check["ox"], 0)
                    ctx.close()
                finally:
                    browser.close()

    def test_web_workbench_e2e_dark_mode_chrome_budget_sandbox_patch_rollback_and_mobile(self) -> None:
        try:
            import uvicorn
            from drift_radar.web import create_app
        except ImportError as exc:
            self.skipTest(f"FastAPI workbench extras unavailable: {exc}")

        from playwright.sync_api import sync_playwright

        with tempfile.TemporaryDirectory() as tmp:
            work_root = Path(tmp)
            acme = work_root / "acme"
            clean = work_root / "clean"
            shutil.copytree(DEMO_DIR, acme)
            _build_clean_repo(clean)
            orig_frontend = (acme / "frontend_rules.ts").read_bytes()

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = int(s.getsockname()[1])

            server = uvicorn.Server(
                uvicorn.Config(
                    create_app(default_target=acme, allowed_root=work_root),
                    host="127.0.0.1",
                    port=port,
                    log_level="error",
                )
            )
            th = threading.Thread(target=server.run, daemon=True)
            th.start()
            base_url = f"http://127.0.0.1:{port}"
            for _ in range(60):
                try:
                    urllib.request.urlopen(f"{base_url}/api/health", timeout=0.5)
                    break
                except Exception:
                    time.sleep(0.05)

            try:
                with sync_playwright() as p:
                    browser = p.chromium.launch(executable_path=self.browser_exec, headless=True)
                    try:
                        # 1. Desktop 1440x900 dark mode + chrome budget + sandbox + cherry-pick commit & rollback
                        ctx = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme="dark")
                        page = ctx.new_page()
                        errs: list[str] = []
                        page.on("pageerror", lambda e: errs.append(str(e)))
                        page.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)

                        with page.expect_response(lambda r: r.url.endswith("/api/scan") and r.status == 200, timeout=15000):
                            page.goto(base_url, wait_until="domcontentloaded")
                        page.wait_for_timeout(150)

                        metrics = page.evaluate(
                            """() => ({
                              mode: document.documentElement.dataset.mode,
                              firstY: Math.round(document.querySelector('.finding').getBoundingClientRect().top),
                              ox: Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth),
                            })"""
                        )
                        self.assertEqual(metrics["mode"], "dark")
                        self.assertLessEqual(metrics["firstY"], 260)
                        self.assertEqual(metrics["ox"], 0)

                        # Dynamic Z3 sandbox dimensions & witness synthesis
                        page.click(".tab-btn[data-tab='sandbox']")
                        with page.expect_response(lambda r: r.url.endswith("/api/sandbox/evaluate") and r.status == 200, timeout=15000):
                            page.select_option("#sb-concept", "refund.window_days")
                        self.assertGreaterEqual(page.locator("#sb-dynamic-dims [data-sb-dim]").count(), 2)
                        with page.expect_response(lambda r: r.url.endswith("/api/sandbox/evaluate") and r.status == 200, timeout=15000):
                            page.click("#sb-witness-btn")
                        page.wait_for_timeout(80)
                        self.assertIn("分裂", page.locator("#sb-banner").inner_text())

                        # Cherry-pick 1 finding + inline confirm + 2PC commit + UI rollback
                        page.click(".tab-btn[data-tab='patches']")
                        page.click("#patch-select-none")
                        with page.expect_response(lambda r: r.url.endswith("/api/patch/apply") and r.status == 200, timeout=15000):
                            page.locator(".patch-check").first.check()
                        page.click("#real-apply-btn")
                        self.assertTrue(page.locator("#patch-confirm-bar").is_visible())
                        with page.expect_response(lambda r: r.url.endswith("/api/patch/apply") and r.status == 200, timeout=15000):
                            page.click("#patch-confirm-yes")
                        page.wait_for_selector("#patch-feedback .verdict-banner", timeout=10000)
                        self.assertGreaterEqual(page.locator("#tx-list-wrap .tx-item").count(), 1)
                        page.click("#rollback-latest-btn")
                        with page.expect_response(lambda r: r.url.endswith("/api/patch/rollback") and r.status == 200, timeout=15000):
                            page.click("#rollback-confirm-yes")
                        page.wait_for_selector("#toast:not([hidden])", timeout=10000)
                        self.assertEqual((acme / "frontend_rules.ts").read_bytes(), orig_frontend)

                        # Suppression modal Escape close
                        page.click(".tab-btn[data-tab='findings']")
                        page.locator("[data-action='suppress']").first.click()
                        self.assertTrue(page.locator("#sup-modal").evaluate("el => el.classList.contains('open')"))
                        page.keyboard.press("Escape")
                        self.assertFalse(page.locator("#sup-modal").evaluate("el => el.classList.contains('open')"))

                        # Clean 0-conflict Pass Certificate
                        page.fill("#target-input", str(clean))
                        with page.expect_response(lambda r: r.url.endswith("/api/scan") and r.status == 200, timeout=15000):
                            page.click("#scan-btn")
                        page.wait_for_timeout(120)
                        self.assertIn("全介质对齐通过凭证", page.locator("#findings-container").inner_text())
                        self.assertEqual(errs, [])
                        ctx.close()

                        # 2. Mobile 390x844: chrome budget <= 320px, 0 .ev-head overlaps, mobile heatmap topology
                        ctx_m = browser.new_context(viewport={"width": 390, "height": 844})
                        pg_m = ctx_m.new_page()
                        with pg_m.expect_response(lambda r: r.url.endswith("/api/scan") and r.status == 200, timeout=15000):
                            pg_m.goto(base_url, wait_until="domcontentloaded")
                        pg_m.wait_for_timeout(150)
                        mob = pg_m.evaluate(
                            """() => {
                              let evOv = 0;
                              for (const eh of document.querySelectorAll('.ev-head')) {
                                const kids = [...eh.children].map(k => k.getBoundingClientRect());
                                for (let i = 0; i < kids.length; i++) {
                                  for (let j = i + 1; j < kids.length; j++) {
                                    const a = kids[i], b = kids[j];
                                    if (Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1) evOv++;
                                  }
                                }
                              }
                              return {
                                firstY: Math.round(document.querySelector('.finding').getBoundingClientRect().top),
                                ox: Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth),
                                evOv,
                              };
                            }"""
                        )
                        self.assertLessEqual(mob["firstY"], 320)
                        self.assertEqual(mob["ox"], 0)
                        self.assertEqual(mob["evOv"], 0)
                        pg_m.click(".tab-btn[data-tab='graph']")
                        pg_m.wait_for_timeout(150)
                        self.assertGreaterEqual(pg_m.locator(".topo-mobile-grid").count(), 1)
                        ctx_m.close()
                    finally:
                        browser.close()
            finally:
                server.should_exit = True
                th.join(timeout=3)


if __name__ == "__main__":
    unittest.main()

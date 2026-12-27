"""Review contracts for CLI reports and the workbench patch preview."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import socket
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from drift_radar.engine import DriftCompiler
from drift_radar.reporter import render_html_report


DEMO = Path(__file__).resolve().parents[1] / "examples" / "acme_refund_case"


class TestReviewReport(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "acme"
        shutil.copytree(DEMO, self.root)

    def test_concepts_are_grouped_without_dropping_pairs(self):
        report = DriftCompiler().scan(self.root)
        page = render_html_report(report)
        self.assertEqual(page.count('class="group"'), len({f.concept_key for f in report.findings}))
        self.assertEqual(page.count('<article class="finding"'), len(report.findings))
        self.assertEqual(page.count('<section class="source">'), 2 * len(report.findings))
        for f in report.findings:
            self.assertIn(f'data-id="{f.id}"', page)
        self.assertIn("工作日按近似值比较", page)
        self.assertIn("按编号和来源选择冲突对", page)

    def test_empty_report_exposes_scan_warnings_and_no_patch(self):
        blank = self.root / "blank"
        blank.mkdir()
        report = DriftCompiler().scan(blank)
        report.warnings = ["<未读取>"]
        page = render_html_report(report)
        self.assertIn("&lt;未读取&gt;", page)
        self.assertIn('id="export-diff" type="button" disabled', page)
        self.assertIn("覆盖范围", page)
        self.assertNotIn('<article class="finding"', page)

    def test_excerpt_is_text_and_manifest_round_trips(self):
        report = DriftCompiler().scan(self.root)
        value = "</script><b>样例</b>"
        report.findings[0].left.source.excerpt = value
        report.project_root += value
        page = render_html_report(report)
        self.assertNotIn(value, page)
        self.assertIn("&lt;/script&gt;", page)
        payload = page.split('id="invariants-manifest">', 1)[1].split("</script>", 1)[0]
        self.assertEqual(json.loads(payload)["project_root"], report.project_root)

    def test_changed_target_or_preview_requires_another_review(self):
        try:
            import uvicorn
            from drift_radar.web import create_app
        except ImportError:
            self.skipTest("FastAPI workbench extras unavailable")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]

        server = uvicorn.Server(
            uvicorn.Config(create_app(self.root), host="127.0.0.1", port=port, log_level="error")
        )
        th = threading.Thread(target=server.run, daemon=True)
        th.start()
        base = f"http://127.0.0.1:{port}"

        def post_json(path: str, payload: dict) -> tuple[int, str]:
            req = urllib.request.Request(
                f"{base}{path}",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return resp.status, resp.read().decode("utf-8")
            except urllib.error.HTTPError as err:
                return err.code, err.read().decode("utf-8", errors="replace")

        def get_text(path: str) -> tuple[int, str]:
            with urllib.request.urlopen(f"{base}{path}", timeout=5) as resp:
                return resp.status, resp.read().decode("utf-8")

        try:
            for _ in range(60):
                try:
                    urllib.request.urlopen(f"{base}/api/health", timeout=0.5)
                    break
                except Exception:
                    time.sleep(0.05)

            req = {"target": str(self.root), "record_history": False}
            status, body = post_json("/api/scan", req)
            self.assertEqual(status, 200)
            saved = json.loads(body)
            patch = {
                "target": str(self.root),
                "reviewed_root": saved["report"]["project_root"],
                "dry_run": False,
                "reviewed_diff": saved["unified_diff"],
            }
            other = self.root.parent / "other"
            shutil.copytree(self.root, other)
            status, _ = post_json("/api/patch/apply", {**patch, "target": str(other)})
            self.assertEqual(status, 403)

            inner_other = self.root / "other_sub"
            inner_other.mkdir()
            (inner_other / "policy.md").write_text("客户在 7 天内可申请全额退款。\n", encoding="utf8")
            (inner_other / "svc.py").write_text("MAX_REFUND_WINDOW_DAYS = 14\n", encoding="utf8")
            status, _ = post_json("/api/patch/apply", {**patch, "target": str(inner_other)})
            self.assertEqual(status, 409)
            shutil.rmtree(inner_other)

            src = self.root / "frontend_rules.ts"
            current = src.read_text(encoding="utf8").replace("3000", "3333")
            src.write_text(current, encoding="utf8")
            original = {f.name: f.read_bytes() for f in self.root.iterdir() if f.is_file()}
            status, _ = post_json("/api/patch/apply", patch)
            self.assertEqual(status, 409)
            self.assertEqual(original, {f.name: f.read_bytes() for f in self.root.iterdir() if f.is_file()})

            status, index_html = get_text("/")
            self.assertEqual(status, 200)
            self.assertIn('id="group-filter"', index_html)
            status, export_html = get_text("/api/export?format=html")
            self.assertEqual(status, 200)
            self.assertIn('id="pair"', export_html)
        finally:
            server.should_exit = True
            th.join(timeout=3)

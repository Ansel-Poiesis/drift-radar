"""Tests for DriftRadar v2.3: .gitignore, WAL incremental IR cache, lazy CLI,
Markdown/Word multi-column tables, closed interval ranges (a~b), Git Blame attribution,
watch mode, workbench topology graph, and 8-scenario benchmark.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

from typer.testing import CliRunner

from drift_radar.benchmark import run_benchmark_suite
from drift_radar.cli import app as cli_app
from drift_radar.engine import DriftCompiler
from drift_radar.git_diff import enrich_report_with_git_blame
from drift_radar.models import ConflictType, Operator, Severity
from drift_radar.normalizer import extract_quantity_from_clause
from drift_radar.pr_comment import build_pr_comment_markdown
from drift_radar.reporter import render_html_report


class TestV23ScaleTablesAndBlame(unittest.TestCase):
    def test_gitignore_respect_and_negation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text(
                "ignored_dir/\n"
                "*.draft.md\n"
                "!keep.draft.md\n",
                encoding="utf-8",
            )
            (root / "ignored_dir").mkdir()
            (root / "ignored_dir" / "bad.py").write_text("MAX_REFUND_WINDOW_DAYS = 999\n", encoding="utf-8")
            (root / "old.draft.md").write_text("客户在 99 天内可全额退款。\n", encoding="utf-8")
            (root / "keep.draft.md").write_text("客户在 7 天内可全额退款。\n", encoding="utf-8")
            (root / "service.py").write_text("MAX_REFUND_WINDOW_DAYS = 7\n", encoding="utf-8")

            rep = DriftCompiler(respect_gitignore=True).scan(root)
            scanned_paths = {a.path for a in rep.artifacts}
            self.assertNotIn("ignored_dir/bad.py", scanned_paths)
            self.assertNotIn("old.draft.md", scanned_paths)
            self.assertIn("keep.draft.md", scanned_paths)
            self.assertEqual(rep.findings, [])

    def test_incremental_wal_cache_hits_and_auto_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text("客户在 7 天内可申请全额退款。\n", encoding="utf-8")
            (root / "service.py").write_text("MAX_REFUND_WINDOW_DAYS = 14\n", encoding="utf-8")

            compiler = DriftCompiler(use_cache=True)
            r1 = compiler.scan(root)
            self.assertEqual(r1.stats["cache_hits"], 0)
            self.assertEqual(r1.stats["cache_misses"], 2)
            self.assertEqual(len(r1.findings), 1)

            # Second scan hits cache for every unchanged file with identical results
            r2 = compiler.scan(root)
            self.assertEqual(r2.stats["cache_hits"], 2)
            self.assertEqual(r2.stats["cache_misses"], 0)
            self.assertEqual(len(r2.findings), 1)

            # Modifying one file invalidates only that file (or triggers symbol-table invalidation cleanly)
            (root / "service.py").write_text("MAX_REFUND_WINDOW_DAYS = 7\n", encoding="utf-8")
            r3 = compiler.scan(root)
            self.assertEqual(len(r3.findings), 0)

    def test_cli_lazy_imports_skip_z3_and_sqlglot_at_startup(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                "import sys, drift_radar.cli; print('z3' in sys.modules, 'sqlglot' in sys.modules)",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(proc.stdout.strip(), "False False")

    def test_markdown_and_docx_multicolumn_and_kv_tables(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy_table.md").write_text(
                "# 退款与费率矩阵\n\n"
                "| 客户层级 | 退款窗口期（工作日） | 自动审批上限 | 违约金费率（含税） |\n"
                "| --- | --- | --- | --- |\n"
                "| VIP 客户 | 30 | 5000 元 | 3% |\n"
                "| 普通客户 | 7 | 2000 元 | 5% |\n\n"
                "## 其他条款\n\n"
                "| 规则项 | 阈值规定 |\n"
                "| --- | --- |\n"
                "| 定制部署退款 | 严禁退款 |\n",
                encoding="utf-8",
            )
            (root / "service.py").write_text(
                "ALLOW_CUSTOM_DEPLOYMENT_REFUND = True\n"
                "def check(customer_tier: str, refund_days: int, amount_cny: float) -> bool:\n"
                "    if customer_tier == 'vip':\n"
                "        return refund_days <= 15 and amount_cny <= 5000\n"
                "    if customer_tier == 'standard':\n"
                "        return refund_days <= 7 and amount_cny <= 2000\n"
                "    return False\n",
                encoding="utf-8",
            )

            rep = DriftCompiler().scan(root)
            # Check VIP window conflict, standard business_day vs calendar_day basis conflict, and custom deploy polarity conflict
            keys = {f.concept_key for f in rep.findings}
            self.assertIn("refund.window_days", keys)
            self.assertIn("refund.custom_deployment_eligible", keys)
            # VIP amount 5000 == 5000 and standard amount 2000 == 2000 -> zero false positives on auto_approve_limit!
            self.assertNotIn("refund.auto_approve_limit", keys)

            # Verify Word (.docx) multi-column table parsing if python-docx is installed
            try:
                import docx  # type: ignore[import-not-found]
            except ImportError:
                return

            docx_dir = root / "docx_case"
            docx_dir.mkdir()
            d = docx.Document()
            d.add_heading("企业服务政策表", level=1)
            tbl = d.add_table(rows=3, cols=3)
            headers = ["客户层级", "全额退款窗口期", "自动审批上限"]
            row1 = ["VIP 客户", "30 天", "5000 元"]
            row2 = ["普通客户", "7 天", "2000 元"]
            for idx, text in enumerate(headers):
                tbl.rows[0].cells[idx].text = text
            for idx, text in enumerate(row1):
                tbl.rows[1].cells[idx].text = text
            for idx, text in enumerate(row2):
                tbl.rows[2].cells[idx].text = text
            d.save(str(docx_dir / "policy.docx"))
            (docx_dir / "app.py").write_text(
                "def ok(customer_tier: str, refund_days: int) -> bool:\n"
                "    if customer_tier == 'vip':\n"
                "        return refund_days <= 10\n"
                "    return True\n",
                encoding="utf-8",
            )
            rep_docx = DriftCompiler().scan(docx_dir)
            self.assertEqual(len(rep_docx.findings), 1)
            self.assertEqual(rep_docx.findings[0].concept_key, "refund.window_days")
            self.assertEqual(rep_docx.findings[0].witness_context.get("customer_tier"), "vip")

    def test_closed_interval_ranges_and_z3_solving(self) -> None:
        q_dur = extract_quantity_from_clause("退款审核窗口为 7~14 个工作日", "duration")
        self.assertIsNotNone(q_dur)
        assert q_dur is not None
        self.assertEqual(q_dur.operator, Operator.BETWEEN)
        self.assertEqual(q_dur.value, 7.0)
        self.assertEqual(q_dur.upper_value, 14.0)
        self.assertIn("[7 ~ 14]", q_dur.display_compact())

        q_cur = extract_quantity_from_clause("Refund amount between $500 and $2,000 USD", "currency")
        self.assertIsNotNone(q_cur)
        assert q_cur is not None
        self.assertEqual(q_cur.operator, Operator.BETWEEN)
        self.assertEqual(q_cur.canonical_unit, "usd")
        self.assertEqual(q_cur.value, 500.0)
        self.assertEqual(q_cur.upper_value, 2000.0)

        q_rate = extract_quantity_from_clause("提前解约违约金在 5%~10% 之间", "rate")
        self.assertIsNotNone(q_rate)
        assert q_rate is not None
        self.assertEqual(q_rate.operator, Operator.BETWEEN)
        self.assertEqual(q_rate.value, 5.0)
        self.assertEqual(q_rate.upper_value, 10.0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Disjoint ranges [7~14] vs [20~30] -> CRITICAL UNSAT disjoint
            d_disj = root / "disj"
            d_disj.mkdir()
            (d_disj / "policy_a.md").write_text("全额退款窗口为 7~14 天。\n", encoding="utf-8")
            (d_disj / "policy_b.md").write_text("全额退款窗口为 20~30 天。\n", encoding="utf-8")
            rep_d = DriftCompiler().scan(d_disj)
            self.assertEqual(len(rep_d.findings), 1)
            self.assertTrue(rep_d.findings[0].interval_disjoint)
            self.assertEqual(rep_d.findings[0].severity, Severity.CRITICAL)

            # 2. Identical ranges [7~14] vs [7~14] -> 0 false positive
            d_eq = root / "eq"
            d_eq.mkdir()
            (d_eq / "policy_a.md").write_text("全额退款窗口为 7~14 天。\n", encoding="utf-8")
            (d_eq / "policy_b.md").write_text("Full refund window is between 7 and 14 days.\n", encoding="utf-8")
            self.assertEqual(DriftCompiler().scan(d_eq).findings, [])

            # 3. Range [7~14] vs single bound <= 14 -> witness must be < 7 (accepted by <=14, rejected by [7~14])
            d_part = root / "part"
            d_part.mkdir()
            (d_part / "policy.md").write_text("全额退款窗口为 7~14 天。\n", encoding="utf-8")
            (d_part / "service.py").write_text("MAX_REFUND_WINDOW_DAYS = 14\n", encoding="utf-8")
            rep_p = DriftCompiler().scan(d_part)
            self.assertEqual(len(rep_p.findings), 1)
            self.assertIsNotNone(rep_p.findings[0].witness_value)
            assert rep_p.findings[0].witness_value is not None
            self.assertLess(rep_p.findings[0].witness_value, 7.0)

    def test_git_blame_attribution_watch_and_workbench_topology(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "policy.md").write_text("客户在 7 天内可申请全额退款。\n", encoding="utf-8")
            (repo / "service.py").write_text("MAX_REFUND_WINDOW_DAYS = 14\n", encoding="utf-8")
            subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "alice@example.com"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Alice Legal"], cwd=repo, check=True)
            subprocess.run(["git", "add", "policy.md"], cwd=repo, check=True)
            subprocess.run(["git", "-c", "commit.gpgsign=false", "commit", "-m", "add policy"], cwd=repo, check=True, capture_output=True)

            subprocess.run(["git", "config", "user.name", "Bob Backend"], cwd=repo, check=True)
            subprocess.run(["git", "add", "service.py"], cwd=repo, check=True)
            subprocess.run(["git", "-c", "commit.gpgsign=false", "commit", "-m", "add service"], cwd=repo, check=True, capture_output=True)

            report = DriftCompiler().scan(repo)
            annotated = enrich_report_with_git_blame(report, repo_root=repo)
            self.assertEqual(annotated, 2)
            f = report.findings[0]
            self.assertEqual(f.left.source.last_author, "Alice Legal")
            self.assertEqual(f.right.source.last_author, "Bob Backend")
            self.assertIsNotNone(f.left.source.last_modified_date)
            self.assertIsNotNone(f.left.source.stale_days)

            html_txt = render_html_report(report)
            self.assertIn("Alice Legal", html_txt)
            self.assertIn("Bob Backend", html_txt)
            pr_md = build_pr_comment_markdown(report)
            self.assertIn("@Alice Legal", pr_md)
            self.assertIn("@Bob Backend", pr_md)

            # CLI watch 1-cycle smoke test
            runner = CliRunner()
            res_w = runner.invoke(cli_app, ["watch", str(repo), "--interval", "0.1", "--max-cycles", "1", "--blame"])
            self.assertEqual(res_w.exit_code, 0, res_w.output)
            self.assertIn("初始编译完成", res_w.output)

            # Workbench live HTTP test with include_blame=True & topology graph HTML present
            import uvicorn
            from drift_radar.web import create_app

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]

            app = create_app(default_target=repo)
            server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
            th = threading.Thread(target=server.run, daemon=True)
            th.start()
            try:
                base = f"http://127.0.0.1:{port}"
                for _ in range(40):
                    try:
                        urllib.request.urlopen(f"{base}/api/health", timeout=0.5)
                        break
                    except Exception:
                        time.sleep(0.05)

                with urllib.request.urlopen(f"{base}/", timeout=5) as r:
                    ui_html = r.read().decode("utf-8")
                    self.assertIn("跨介质冲突拓扑图", ui_html)
                    self.assertIn("renderTopologyGraph", ui_html)

                req = urllib.request.Request(
                    f"{base}/api/scan",
                    data=json.dumps(
                        {"target": str(repo), "record_history": False, "include_blame": True, "use_cache": True}
                    ).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    bundle = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(bundle["report"]["findings"][0]["left"]["source"]["last_author"], "Alice Legal")
                    self.assertEqual(bundle["report"]["findings"][0]["right"]["source"]["last_author"], "Bob Backend")
            finally:
                server.should_exit = True
                th.join(timeout=3)

    def test_benchmark_v23_eight_scenarios_all_perfect(self) -> None:
        payload = run_benchmark_suite()
        sm = payload["summary"]
        self.assertGreaterEqual(sm["scenario_count"], 8)
        self.assertEqual(sm["micro_precision"], 1.0)
        self.assertEqual(sm["micro_recall"], 1.0)
        self.assertEqual(sm["micro_f1"], 1.0)
        self.assertEqual(sm["negative_false_positives"], 0)


if __name__ == "__main__":
    unittest.main()

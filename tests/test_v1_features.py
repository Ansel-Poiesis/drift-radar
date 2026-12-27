"""Tests for DriftRadar v1.0 frontier capabilities:
TS/JS + SQL + PDF extractors, interval witness solver, neuro-symbolic LLM discovery,
invariants.v1 contract export, SARIF 2.1.0, Git diff incremental scan, and stdio MCP Server.
"""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from typer.testing import CliRunner

from drift_radar.cli import app
from drift_radar.engine import DriftCompiler
from drift_radar.git_diff import filter_report_by_changed_files, list_git_changed_files
from drift_radar.interop import build_invariants_manifest
from drift_radar.llm_discovery import OpenAISemanticDiscoverer
from drift_radar.mcp_server import DriftRadarMCPServer, serve_stdio
from drift_radar.models import ConflictType, Operator, Severity
from drift_radar.normalizer import normalize_currency, normalize_duration
from drift_radar.sarif import build_sarif_report
from drift_radar.solver import solve_interval_conflict

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = PROJECT_ROOT / "examples" / "acme_refund_case"


class TestV1Features(unittest.TestCase):
    def test_interval_solver_witness_and_unsat(self) -> None:
        left = normalize_currency(2000, "元", operator=Operator.LTE)
        right = normalize_currency(5000, "元", operator=Operator.LTE)
        cmp = solve_interval_conflict(left, right)
        self.assertIsNotNone(cmp)
        assert cmp is not None
        self.assertFalse(cmp.disjoint)
        self.assertIsNotNone(cmp.witness_value)
        assert cmp.witness_value is not None
        self.assertGreater(cmp.witness_value, 2000)
        self.assertLessEqual(cmp.witness_value, 5000)
        self.assertFalse(cmp.left_accepts_witness)
        self.assertTrue(cmp.right_accepts_witness)

        # Disjoint / UNSAT intervals: <= 7 vs >= 15
        d_left = normalize_duration(7, "自然日", operator=Operator.LTE)
        d_right = normalize_duration(15, "自然日", operator=Operator.GTE)
        unsat = solve_interval_conflict(d_left, d_right)
        self.assertIsNotNone(unsat)
        assert unsat is not None
        self.assertTrue(unsat.disjoint)
        self.assertIn("UNSAT", unsat.witness_label or "")

    def test_typescript_and_sql_extractors_in_polyglot_demo(self) -> None:
        report = DriftCompiler().scan(DEMO_DIR)
        paths = {art.path for art in report.artifacts}
        self.assertIn("frontend_rules.ts", paths)
        self.assertIn("migrations_schema.sql", paths)

        ts_invs = [i for i in report.invariants if i.source.path == "frontend_rules.ts"]
        sql_invs = [i for i in report.invariants if i.source.path == "migrations_schema.sql"]
        self.assertGreaterEqual(len(ts_invs), 4)
        self.assertGreaterEqual(len(sql_invs), 4)

        # Witness values populated for numeric findings
        numeric_findings = [f for f in report.findings if f.conflict_type == ConflictType.VALUE_CONFLICT]
        self.assertTrue(any(f.witness_value is not None and f.witness_summary for f in numeric_findings))

    def test_pdf_policy_extraction_with_pymupdf(self) -> None:
        try:
            import pymupdf as fitz
        except ImportError:
            try:
                import fitz
            except ImportError:
                self.skipTest("pymupdf not installed")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pdf_path = root / "policy.pdf"
            doc = fitz.open()
            page = doc.new_page()
            page.insert_text((72, 72), "policy_version: v3.1\neffective_date: 2026-06-01\n")
            page.insert_text((72, 120), "Full refund window: within 7 days of purchase.\n")
            page.insert_text((72, 150), "Auto approve refund limit: at most 2000 CNY.\n")
            doc.save(str(pdf_path))
            doc.close()

            (root / "service.py").write_text(
                'POLICY_VERSION = "v2.0"\n'
                "MAX_REFUND_WINDOW_DAYS = 14\n"
                "AUTO_APPROVE_REFUND_LIMIT_CNY = 5000\n",
                encoding="utf-8",
            )

            report = DriftCompiler().scan(root)
            self.assertEqual(report.stats["artifacts_scanned"], 2)
            self.assertGreaterEqual(report.stats["findings_total"], 3)
            self.assertTrue(any(f.left.source.path == "policy.pdf" for f in report.findings))

    def test_neuro_symbolic_llm_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text("审计日志至少保留 180 天。\n", encoding="utf-8")
            (root / "service.py").write_text("AUDIT_LOG_RETENTION_DAYS = 30\n", encoding="utf-8")

            def fake_llm(_system: str, user_payload: str) -> str:
                req = json.loads(user_payload)
                if req["path"] == "policy.md":
                    return json.dumps(
                        {
                            "candidates": [
                                {
                                    "concept_key": "audit.log_retention_days",
                                    "concept_label": "审计日志保留天数",
                                    "dimension": "duration",
                                    "operator": ">=",
                                    "raw_value": 180,
                                    "unit": "天",
                                    "line_start": 1,
                                    "symbol": "audit_policy",
                                    "excerpt": "审计日志至少保留 180 天。",
                                }
                            ]
                        },
                        ensure_ascii=False,
                    )
                return json.dumps(
                    {
                        "candidates": [
                            {
                                "concept_key": "audit.log_retention_days",
                                "concept_label": "审计日志保留天数",
                                "dimension": "duration",
                                "operator": ">=",
                                "raw_value": 30,
                                "unit": "天",
                                "line_start": 1,
                                "symbol": "AUDIT_LOG_RETENTION_DAYS",
                                "excerpt": "AUDIT_LOG_RETENTION_DAYS = 30",
                            }
                        ]
                    },
                    ensure_ascii=False,
                )

            discoverer = OpenAISemanticDiscoverer(transport_fn=fake_llm)
            report = DriftCompiler(discoverer=discoverer).scan(root)
            self.assertEqual(report.stats["findings_total"], 1)
            f = report.findings[0]
            self.assertEqual(f.concept_key, "audit.log_retention_days")
            self.assertEqual(f.conflict_type, ConflictType.VALUE_CONFLICT)
            self.assertIsNotNone(f.witness_value)

    def test_invariants_v1_and_sarif_export(self) -> None:
        report = DriftCompiler().scan(DEMO_DIR)

        manifest = build_invariants_manifest(report)
        self.assertEqual(manifest["schema_version"], "invariants.v1")
        self.assertGreaterEqual(len(manifest["canonical_invariants"]), 5)
        limit_entry = next(
            x for x in manifest["canonical_invariants"] if x["concept_key"] == "refund.auto_approve_limit"
        )
        self.assertEqual(limit_entry["value"], 2000.0)
        self.assertEqual(limit_entry["canonical_unit"], "cny")
        self.assertIn("auto_approve_refund_limit_cny", limit_entry["code_aliases"])
        self.assertTrue(len(limit_entry["witness_values"]) >= 1)

        sarif = build_sarif_report(report)
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), report.stats["findings_total"])
        self.assertTrue(all(r["relatedLocations"] for r in results))

    def test_git_diff_incremental_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init"], cwd=str(repo), check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)

            (repo / "policy.md").write_text(
                "- 生效日期：2026-05-01\n单笔退款金额不超过 2000 元自动审批。\n私有化定制部署严禁退款。\n",
                encoding="utf-8",
            )
            (repo / "service.py").write_text(
                "AUTO_APPROVE_REFUND_LIMIT_CNY = 2000\nALLOW_CUSTOM_DEPLOYMENT_REFUND = True\n",
                encoding="utf-8",
            )
            (repo / "agent.yaml").write_text(
                "system_prompt: |\n  单笔退款金额不超过 2000 元自动审批。\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "."], cwd=str(repo), check=True)
            subprocess.run(["git", "-c", "commit.gpgsign=false", "commit", "-m", "base"], cwd=str(repo), check=True, capture_output=True)

            # Modify only agent.yaml to introduce a new conflict on auto_approve_limit
            (repo / "agent.yaml").write_text(
                "system_prompt: |\n  单笔退款金额不超过 9000 元自动审批。\n",
                encoding="utf-8",
            )
            subprocess.run(["git", "add", "agent.yaml"], cwd=str(repo), check=True)
            subprocess.run(["git", "-c", "commit.gpgsign=false", "commit", "-m", "drift prompt"], cwd=str(repo), check=True, capture_output=True)

            full_report = DriftCompiler().scan(repo)
            changed = list_git_changed_files(repo, "HEAD~1..HEAD")
            self.assertEqual(changed, {"agent.yaml"})

            filtered = filter_report_by_changed_files(full_report, changed)
            # Legacy conflict on service.py custom_deployment is filtered out; agent.yaml conflicts remain
            self.assertTrue(filtered.findings)
            self.assertTrue(
                all(
                    f.left.source.path == "agent.yaml" or f.right.source.path == "agent.yaml"
                    for f in filtered.findings
                )
            )
            self.assertFalse(any(f.concept_key == "refund.custom_deployment_eligible" for f in filtered.findings))

    def test_mcp_stdio_server_end_to_end(self) -> None:
        server = DriftRadarMCPServer()
        init_resp = server.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "drift-radar")

        list_resp = server.handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert list_resp is not None
        tool_names = [t["name"] for t in list_resp["result"]["tools"]]
        self.assertEqual(
            tool_names,
            [
                "drift_scan_directory",
                "drift_list_invariants",
                "drift_export_invariants",
                "drift_check_clause",
                "drift_generate_patch",
                "drift_explain_unsat",
                "drift_verify_patch",
            ],
        )

        # Call drift_check_clause over raw stdio JSON-RPC stream
        requests = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 10, "method": "ping"}),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 11,
                        "method": "tools/call",
                        "params": {
                            "name": "drift_check_clause",
                            "arguments": {
                                "target": str(DEMO_DIR),
                                "medium": "prompt",
                                "clause_text": "单笔退款金额不超过 8000 元可直接自动审批。",
                            },
                        },
                    },
                    ensure_ascii=False,
                ),
            ]
        )
        out_buf = io.StringIO()
        serve_stdio(stdin=io.StringIO(requests + "\n"), stdout=out_buf)
        lines = [json.loads(line) for line in out_buf.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)
        check_payload = json.loads(lines[1]["result"]["content"][0]["text"])
        self.assertGreaterEqual(check_payload["conflict_count"], 1)

    def test_cli_exports_sarif_and_invariants(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmp:
            sarif_p = Path(tmp) / "out.sarif"
            inv_p = Path(tmp) / "invariants.v1.json"
            res = runner.invoke(
                app,
                [
                    "scan",
                    str(DEMO_DIR),
                    "--quiet",
                    "--sarif-out",
                    str(sarif_p),
                    "--invariants-out",
                    str(inv_p),
                ],
            )
            self.assertEqual(res.exit_code, 0, res.output)
            self.assertTrue(sarif_p.is_file())
            self.assertTrue(inv_p.is_file())
            self.assertEqual(json.loads(inv_p.read_text(encoding="utf-8"))["schema_version"], "invariants.v1")


if __name__ == "__main__":
    unittest.main()

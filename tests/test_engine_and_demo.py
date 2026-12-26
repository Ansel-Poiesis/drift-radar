"""End-to-end tests for DriftCompiler, conflict types, zero-conflict baseline, HTML/JSON reports, and CLI."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from typer.testing import CliRunner

from drift_radar.cli import app
from drift_radar.engine import DriftCompiler
from drift_radar.models import ConflictType, Severity
from drift_radar.reporter import render_html_report, write_html_report, write_json_report

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = PROJECT_ROOT / "examples" / "acme_refund_case"


class TestEngineAndDemo(unittest.TestCase):
    def test_acme_demo_detects_all_four_conflict_types(self) -> None:
        compiler = DriftCompiler()
        report = compiler.scan(DEMO_DIR)

        self.assertEqual(report.stats["artifacts_scanned"], 6)
        self.assertGreaterEqual(report.stats["invariants_extracted"], 30)
        self.assertGreaterEqual(report.stats["findings_total"], 15)

        found_types = {f.conflict_type for f in report.findings}
        self.assertEqual(
            found_types,
            {
                ConflictType.VALUE_CONFLICT,
                ConflictType.POLARITY_CONFLICT,
                ConflictType.UNIT_BASIS_CONFLICT,
                ConflictType.VERSION_DRIFT,
            },
        )

        # Verify specific high-value enterprise contradictions
        by_concept = {f.concept_key: [x for x in report.findings if x.concept_key == f.concept_key] for f in report.findings}

        # 1. Refund window: business_day vs calendar AND 14d code vs 30d prompt
        self.assertTrue(any(f.conflict_type == ConflictType.UNIT_BASIS_CONFLICT for f in by_concept["refund.window_days"]))
        self.assertTrue(
            any(
                f.conflict_type == ConflictType.VALUE_CONFLICT and f.severity == Severity.CRITICAL
                for f in by_concept["refund.window_days"]
            )
        )

        # 2. Auto-approve limit: 0.2万元 (2000) vs 5000
        self.assertTrue(any(f.conflict_type == ConflictType.VALUE_CONFLICT for f in by_concept["refund.auto_approve_limit"]))

        # 3. Cancellation fee: 5% tax_inclusive vs 5% tax_exclusive + 8% CSV clash
        self.assertTrue(any(f.conflict_type == ConflictType.UNIT_BASIS_CONFLICT for f in by_concept["refund.cancellation_fee_rate"]))
        self.assertTrue(any(f.conflict_type == ConflictType.VALUE_CONFLICT for f in by_concept["refund.cancellation_fee_rate"]))

        # 4. Custom deployment eligibility: FORBID vs ALLOW
        self.assertTrue(any(f.conflict_type == ConflictType.POLARITY_CONFLICT for f in by_concept["refund.custom_deployment_eligible"]))

        # 5. Renewal notice: before 15d vs after 7d (POLARITY) + before 3d (VALUE)
        self.assertTrue(any(f.conflict_type == ConflictType.POLARITY_CONFLICT for f in by_concept["subscription.renewal_notice_days"]))
        self.assertTrue(any(f.conflict_type == ConflictType.VALUE_CONFLICT for f in by_concept["subscription.renewal_notice_days"]))

        # 6. Policy version drift
        self.assertTrue(any(f.conflict_type == ConflictType.VERSION_DRIFT for f in by_concept["policy.version"]))

        # Every finding must carry at least one concrete patch suggestion
        for f in report.findings:
            self.assertTrue(f.patch_suggestions, f"Finding {f.id} missing patch suggestions")

    def test_aligned_project_produces_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "service.py").write_text(
                'POLICY_VERSION = "3.0"\n'
                "MAX_REFUND_WINDOW_DAYS = 14\n"
                "AUTO_APPROVE_REFUND_LIMIT_CNY = 2000\n"
                "CANCELLATION_FEE_RATE = 0.05\n"
                "CANCELLATION_FEE_TAX_INCLUSIVE = True\n"
                "ALLOW_CUSTOM_DEPLOYMENT_REFUND = False\n",
                encoding="utf-8",
            )
            (root / "policy.md").write_text(
                "# 制度\n- 版本：v3.0\n- 生效日期：2026-05-01\n"
                "客户购买后 14 天内可申请全额退款。\n"
                "单笔退款金额不超过 0.2 万元由系统自动审批。\n"
                "提前解约收取 5%（含税）违约金。\n"
                "私有化定制部署严禁退款。\n",
                encoding="utf-8",
            )
            (root / "agent.yaml").write_text(
                'policy_version: "3.0"\n'
                'effective_date: "2026-05-01"\n'
                "system_prompt: |\n"
                "  1. 购买后 14 天内可全额退款。\n"
                "  2. 单笔退款金额 <= 2000 元自动审批。\n"
                "  3. 私有化定制部署不支持退款。\n",
                encoding="utf-8",
            )
            (root / "rules.csv").write_text(
                "scope,metric,rule_operator,value,unit,basis,effective_date,notes\n"
                "global,policy_version,==,3.0,version,,2026-05-01,一致版本\n"
                "global,refund_window,<=,14,天,calendar,2026-05-01,一致窗口\n"
                "global,auto_approve_limit,<=,2000,元,,2026-05-01,一致额度\n"
                "global,cancellation_fee_rate,==,5%,百分比,tax_inclusive,2026-05-01,一致税基\n"
                "global,custom_deployment_refundable,forbid,false,boolean,,2026-05-01,一致禁退\n",
                encoding="utf-8",
            )

            report = DriftCompiler().scan(root)
            self.assertEqual(report.stats["artifacts_scanned"], 4)
            self.assertEqual(report.stats["findings_total"], 0, f"Unexpected findings: {report.findings}")

    def test_intra_file_self_contradiction_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "buggy.py").write_text(
                "MAX_REFUND_WINDOW_DAYS = 14\n"
                "def check(days_since_purchase: int) -> bool:\n"
                "    if days_since_purchase > 30:\n"
                "        return False\n"
                "    return True\n",
                encoding="utf-8",
            )
            report = DriftCompiler().scan(root)
            self.assertEqual(report.stats["findings_total"], 1)
            self.assertEqual(report.findings[0].conflict_type, ConflictType.VALUE_CONFLICT)

    def test_html_and_json_report_outputs(self) -> None:
        report = DriftCompiler().scan(DEMO_DIR)
        with tempfile.TemporaryDirectory() as tmp:
            j_path = write_json_report(report, Path(tmp) / "out.json")
            h_path = write_html_report(report, Path(tmp) / "out.html")

            parsed = json.loads(j_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed["stats"]["findings_total"], report.stats["findings_total"])

            html_text = h_path.read_text(encoding="utf-8")
            self.assertIn("DriftRadar 跨介质矛盾证据报告", html_text)
            self.assertIn("DRF-001", html_text)
            self.assertIn("billing_service.py", html_text)
            self.assertIn("refund_policy.md", html_text)
            self.assertIn("support_agent_prompt.yaml", html_text)
            self.assertIn("pricing_table.csv", html_text)
            self.assertIn("tabular-nums", html_text)
            self.assertIn('href="#evidence"', html_text)
            self.assertEqual(html_text.count('id="evidence"'), 1)
            for label in ("不变量数", "声明版本", "生效日期"):
                self.assertEqual(html_text.count(f'data-label="{label}"'), len(report.artifacts))
            self.assertEqual(html_text, render_html_report(report))

    def test_cli_scan_and_fail_on_gate(self) -> None:
        runner = CliRunner()
        res_ok = runner.invoke(app, ["scan", str(DEMO_DIR), "--quiet"])
        self.assertEqual(res_ok.exit_code, 0, res_ok.output)

        res_fail = runner.invoke(app, ["scan", str(DEMO_DIR), "--quiet", "--fail-on", "critical"])
        self.assertEqual(res_fail.exit_code, 1)


if __name__ == "__main__":
    unittest.main()

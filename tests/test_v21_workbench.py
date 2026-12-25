"""Tests for DriftRadar v2.1: cross-file symbols, env fallbacks, expiring suppressions, SQLite trend, and Web workbench."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from drift_radar.cli import app
from drift_radar.engine import DriftCompiler
from drift_radar.history import default_history_db, get_drift_trend, record_scan_run
from drift_radar.suppressions import (
    add_ledger_suppression,
    load_ledger_suppressions,
    remove_ledger_suppression,
)
from drift_radar.web import create_app


class TestV21WorkbenchAndEnterprise(unittest.TestCase):
    def test_cross_file_symbol_propagation_and_env_fallbacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Shared Python constants file
            (root / "constants.py").write_text(
                "VIP_REFUND_DAYS = 12\n"
                "STANDARD_REFUND_DAYS = 7\n",
                encoding="utf-8",
            )
            # Service imports constants & uses os.getenv fallback
            (root / "service.py").write_text(
                "import os\n"
                "from constants import VIP_REFUND_DAYS, STANDARD_REFUND_DAYS\n\n"
                "AUTO_APPROVE_REFUND_LIMIT = int(os.getenv('AUTO_APPROVE_REFUND_LIMIT', '4500'))\n\n"
                "def can_refund(customer_tier: str, refund_days: int) -> bool:\n"
                "    if customer_tier == 'vip':\n"
                "        return refund_days <= VIP_REFUND_DAYS\n"
                "    if customer_tier == 'standard':\n"
                "        return refund_days <= STANDARD_REFUND_DAYS\n"
                "    return False\n",
                encoding="utf-8",
            )
            # TS constants + imported Zod + process.env fallback
            (root / "limits.ts").write_text(
                "export const SHARED_WINDOW_DAYS = 20;\n",
                encoding="utf-8",
            )
            (root / "validator.ts").write_text(
                "import { SHARED_WINDOW_DAYS } from './limits';\n"
                "export const AUTO_APPROVE_REFUND_LIMIT_CNY = Number(process.env.AUTO_APPROVE_LIMIT ?? 3500);\n"
                "export const formSchema = z.object({\n"
                "  refundWindowDays: z.number().max(SHARED_WINDOW_DAYS),\n"
                "});\n",
                encoding="utf-8",
            )
            # Authoritative policy
            (root / "policy.md").write_text(
                "- 制度版本：v2.0\n"
                "- 生效日期：2026-06-01\n"
                "VIP 客户在 30 天内可申请全额退款。\n"
                "普通用户在 7 天内可申请全额退款。\n"
                "单笔自动审批退款上限不超过 2000 元。\n",
                encoding="utf-8",
            )

            report = DriftCompiler().scan(root)
            invs_by_file = {(i.source.path, i.concept_key, i.quantity.value) for i in report.invariants}

            # Python os.getenv fallback & cross-file imported VIP_REFUND_DAYS=12 resolved
            self.assertIn(("service.py", "refund.auto_approve_limit", 4500.0), invs_by_file)
            self.assertIn(("service.py", "refund.window_days", 12.0), invs_by_file)
            # TS process.env fallback & cross-file imported Zod bound SHARED_WINDOW_DAYS=20 resolved
            self.assertIn(("validator.ts", "refund.auto_approve_limit", 3500.0), invs_by_file)
            self.assertIn(("validator.ts", "refund.window_days", 20.0), invs_by_file)

            # Z3 must catch VIP 30 vs 12 conflict and NOT flag Standard 7 vs 7
            vip_conflicts = [
                f for f in report.findings
                if f.concept_key == "refund.window_days" and f.witness_context.get("customer_tier") == "vip"
            ]
            self.assertGreaterEqual(len(vip_conflicts), 1)
            std_conflicts = [
                f for f in report.findings
                if f.concept_key == "refund.window_days"
                and f.right.source.path == "service.py"
                and f.witness_context.get("customer_tier") == "standard"
            ]
            self.assertEqual(len(std_conflicts), 0)

    def test_expiring_suppressions_inline_and_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text(
                "- 制度版本：v2.0\n"
                "客户在 7 天内可申请全额退款。\n"
                "单笔自动审批退款上限不超过 2000 元。\n"
                "定制部署订单严禁退款。\n",
                encoding="utf-8",
            )
            (root / "service.py").write_text(
                "POLICY_VERSION = 'v2.0'\n"
                "MAX_REFUND_WINDOW_DAYS = 14  # driftradar: ignore refund.window_days expires=2099-01-01 reason=\"active waiver\"\n"
                "AUTO_APPROVE_REFUND_LIMIT = 5000  # driftradar: ignore refund.auto_approve_limit expires=2020-01-01 reason=\"expired waiver\"\n"
                "ALLOW_CUSTOM_DEPLOYMENT_REFUND = True\n",
                encoding="utf-8",
            )

            report = DriftCompiler().scan(root)
            active_keys = {f.concept_key for f in report.findings}
            # Active inline waiver suppresses refund.window_days
            self.assertNotIn("refund.window_days", active_keys)
            # Expired inline waiver MUST NOT suppress refund.auto_approve_limit and MUST surface in expired_suppressions
            self.assertIn("refund.auto_approve_limit", active_keys)
            self.assertEqual(len(report.expired_suppressions), 1)
            self.assertEqual(report.expired_suppressions[0]["concept_key"], "refund.auto_approve_limit")

            # Ledger suppression add + remove cycle
            rule = add_ledger_suppression(
                root,
                concept_key="refund.custom_deployment_eligible",
                path="service.py",
                reason="法务特批测试",
                expires="2099-12-31",
            )
            self.assertEqual(len(load_ledger_suppressions(root)), 1)
            report2 = DriftCompiler().scan(root)
            self.assertNotIn("refund.custom_deployment_eligible", {f.concept_key for f in report2.findings})

            self.assertTrue(remove_ledger_suppression(root, rule.id))
            report3 = DriftCompiler().scan(root)
            self.assertIn("refund.custom_deployment_eligible", {f.concept_key for f in report3.findings})

    def test_sqlite_drift_history_and_trend_delta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text(
                "客户在 7 天内可申请全额退款。\n单笔自动审批退款上限不超过 2000 元。\n",
                encoding="utf-8",
            )
            (root / "service.py").write_text(
                "MAX_REFUND_WINDOW_DAYS = 14\nAUTO_APPROVE_REFUND_LIMIT = 5000\n",
                encoding="utf-8",
            )

            r1 = DriftCompiler().scan(root)
            run1 = record_scan_run(r1)
            self.assertEqual(run1, 1)

            # Fix auto_approve_limit, leave window_days drifting
            (root / "service.py").write_text(
                "MAX_REFUND_WINDOW_DAYS = 14\nAUTO_APPROVE_REFUND_LIMIT = 2000\n",
                encoding="utf-8",
            )
            r2 = DriftCompiler().scan(root)
            run2 = record_scan_run(r2)
            self.assertEqual(run2, 2)

            trend = get_drift_trend(default_history_db(root))
            self.assertTrue(trend["exists"])
            self.assertEqual(trend["run_count"], 2)
            self.assertIsNotNone(trend["delta"])
            self.assertEqual(len(trend["delta"]["resolved"]), 1)
            self.assertEqual(trend["delta"]["resolved"][0]["concept_key"], "refund.auto_approve_limit")
            self.assertEqual(trend["delta"]["persisting_count"], 1)

            # CLI `trend` command works cleanly
            runner = CliRunner()
            res = runner.invoke(app, ["trend", str(root)])
            self.assertEqual(res.exit_code, 0, res.output)
            self.assertIn("已修复 1 处", res.output)

    def test_fastapi_workbench_endpoints_and_z3_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "acme"
            demo_src = Path(__file__).resolve().parent.parent / "examples" / "acme_refund_case"
            shutil.copytree(demo_src, work)

            client = TestClient(create_app(default_target=work))

            # Health & HTML page
            h = client.get("/api/health")
            self.assertEqual(h.status_code, 200)
            self.assertTrue(h.json()["capabilities"]["z3_smt"])
            page = client.get("/")
            self.assertEqual(page.status_code, 200)
            self.assertIn("DriftRadar 工作台", page.text)

            # Scan directory
            sc = client.post("/api/scan", json={"target": str(work), "open_discovery": False, "record_history": True})
            self.assertEqual(sc.status_code, 200)
            bundle = sc.json()
            self.assertGreater(bundle["report"]["stats"]["findings_total"], 10)
            self.assertIn("--- a/", bundle["unified_diff"])

            # Z3 Counterexample Sandbox: 3500 CNY splits media (policy <=2000 REJECT vs backend <=5000 ALLOW)
            sb_split = client.post(
                "/api/sandbox/evaluate",
                json={"concept_key": "refund.auto_approve_limit", "input_value": 3500, "context": {}},
            )
            self.assertEqual(sb_split.status_code, 200)
            self.assertTrue(sb_split.json()["divergence"])
            self.assertGreater(sb_split.json()["allow_count"], 0)
            self.assertGreater(sb_split.json()["reject_count"], 0)

            # 1500 CNY should be unanimously allowed
            sb_ok = client.post(
                "/api/sandbox/evaluate",
                json={"concept_key": "refund.auto_approve_limit", "input_value": 1500, "context": {}},
            )
            self.assertEqual(sb_ok.status_code, 200)
            self.assertFalse(sb_ok.json()["divergence"])
            self.assertEqual(sb_ok.json()["reject_count"], 0)

            # Drag-and-drop multi-file upload scan
            up = client.post(
                "/api/upload-scan",
                files=[
                    ("files", ("policy.md", "客户在 7 天内可申请全额退款。".encode("utf-8"), "text/markdown")),
                    ("files", ("svc.py", "MAX_REFUND_WINDOW_DAYS = 21\n".encode("utf-8"), "text/x-python")),
                ],
                data={"open_discovery": "false"},
            )
            self.assertEqual(up.status_code, 200)
            self.assertEqual(up.json()["report"]["stats"]["findings_total"], 1)

            # Add & delete ledger suppression via API
            add_r = client.post(
                "/api/suppressions/add",
                json={
                    "target": str(work),
                    "concept_key": "policy.version",
                    "reason": "UI sign-off test",
                    "expires": "2099-01-01",
                },
            )
            self.assertEqual(add_r.status_code, 200)
            sup_id = add_r.json()["added_rule"]["id"]
            self.assertGreater(add_r.json()["report"]["stats"]["suppressed_total"], 0)

            del_r = client.delete(f"/api/suppressions/{sup_id}", params={"target": str(work)})
            self.assertEqual(del_r.status_code, 200)
            self.assertEqual(del_r.json()["report"]["stats"]["suppressed_total"], 0)

            # Patch dry-run via API
            dry = client.post("/api/patch/apply", json={"target": str(work), "dry_run": True})
            self.assertEqual(dry.status_code, 200)
            self.assertTrue(dry.json()["apply_result"]["dry_run"])
            self.assertGreater(dry.json()["apply_result"]["edits_applied"], 0)

    def test_real_world_sla_tiered_penalties_and_exclude_globs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".driftradar.yaml").write_text(
                "exclude:\n"
                "  - 'reports/**'\n",
                encoding="utf-8",
            )
            (root / "sla_spec.md").write_text(
                "# 云枢 API SLA 规范\n"
                "- **标准 SaaS 版**：月度服务可用性不低于 **99.5%**\n"
                "- **企业专享版**：月度服务可用性不低于 **99.9%**\n"
                "### 赔付标准\n"
                "- 可用性低于 99.9% 但不低于 99.0%：赔付当月服务费的 **10%**；\n"
                "- 可用性低于 99.0% 但不低于 95.0%：赔付当月服务费的 **25%**；\n",
                encoding="utf-8",
            )
            (root / "reports").mkdir()
            (root / "reports" / "noisy_eval.md").write_text(
                "服务可用性 SLA 90.0%\n",
                encoding="utf-8",
            )

            report = DriftCompiler().scan(root)
            self.assertEqual(len(report.findings), 0, f"Unexpected false positives: {report.findings}")
            self.assertNotIn("reports/noisy_eval.md", {a.path for a in report.artifacts})

    def test_corrupt_files_isolated_without_crashing_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Valid contradicting pair
            (root / "policy.md").write_text("客户在 7 天内可申请全额退款。\n", encoding="utf-8")
            (root / "service.py").write_text("MAX_REFUND_WINDOW_DAYS = 14\n", encoding="utf-8")
            # Deliberately corrupt binary & malformed files
            (root / "broken.pdf").write_bytes(b"%PDF-1.4\x00corrupt-garbage")
            (root / "broken.docx").write_bytes(b"not-a-valid-zip-docx")
            (root / "broken.xlsx").write_bytes(b"not-a-valid-zip-xlsx")
            (root / "broken.yaml").write_text(":::invalid: [yaml\n", encoding="utf-8")
            (root / "garbage.py").write_bytes(b"\xff\xfe\x00\x00def broken(:\n")

            report = DriftCompiler().scan(root)
            self.assertGreaterEqual(len(report.findings), 1)
            self.assertTrue(any(f.concept_key == "refund.window_days" for f in report.findings))
            self.assertGreaterEqual(len(report.warnings), 2)

    def test_z3_deadlock_detected_inside_one_cohort_despite_disjoint_sibling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text(
                "VIP 客户在 30 天内可申请全额退款。\n"
                "普通用户在 7 天内可申请全额退款。\n",
                encoding="utf-8",
            )
            (root / "gateway.py").write_text(
                "def check(customer_tier: str, refund_days: int) -> bool:\n"
                "    if customer_tier == 'standard':\n"
                "        return refund_days >= 15\n"
                "    return True\n",
                encoding="utf-8",
            )
            report = DriftCompiler().scan(root)
            self.assertGreaterEqual(len(report.deadlocks), 1, "Standard-cohort deadlock was masked by VIP cohort")
            self.assertTrue(
                any(dl.get("cohort_context", {}).get("customer_tier") == "standard" for dl in report.deadlocks)
            )

    def test_acme_full_patch_apply_eliminates_all_five_convergent_concepts(self) -> None:
        from drift_radar.patcher import apply_report_patches

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "acme"
            demo_src = Path(__file__).resolve().parent.parent / "examples" / "acme_refund_case"
            shutil.copytree(demo_src, work)

            r1 = DriftCompiler().scan(work)
            res = apply_report_patches(r1, root_dir=work, dry_run=False)
            self.assertGreater(res.edits_applied, 20)
            self.assertEqual(res.edits_skipped, 0)

            r2 = DriftCompiler().scan(work)
            remaining_concepts = {f.concept_key for f in r2.findings}
            # All 5 non-calendar concepts must converge to 0 conflicts across all 6 files
            for concept in (
                "refund.auto_approve_limit",
                "refund.cancellation_fee_rate",
                "refund.custom_deployment_eligible",
                "subscription.renewal_notice_days",
                "policy.version",
            ):
                self.assertNotIn(concept, remaining_concepts, f"{concept} still has conflicts: {r2.findings}")
            # And billing_service.py must have zero intra-file self-contradictions
            self.assertFalse(
                any(f.left.source.path == f.right.source.path == "billing_service.py" for f in r2.findings)
            )


if __name__ == "__main__":
    unittest.main()

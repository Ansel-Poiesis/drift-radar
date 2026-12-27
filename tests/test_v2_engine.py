"""Comprehensive v2.0 unit tests: Tree-sitter AST, Office/OpenAPI/.env media, Z3 SMT, open discovery, git apply patcher."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from typer.testing import CliRunner

from drift_radar.cli import app
from drift_radar.engine import DriftCompiler
from drift_radar.mcp_server import DriftRadarMCPServer
from drift_radar.models import ConditionPredicate, ConflictType
from drift_radar.open_discovery import generate_driftradar_config
from drift_radar.patcher import apply_report_patches, write_patch_file
from drift_radar.pr_comment import build_pr_comment_markdown
from drift_radar.smt_solver import Z3_AVAILABLE, check_conditions_overlap

try:
    import tree_sitter  # type: ignore[import-not-found]
    import tree_sitter_go  # type: ignore[import-not-found]
    import tree_sitter_java  # type: ignore[import-not-found]
    import tree_sitter_typescript  # type: ignore[import-not-found]

    _HAS_TREE_SITTER = True
except ImportError:
    _HAS_TREE_SITTER = False


class TestV2Engine(unittest.TestCase):
    @unittest.skipUnless(_HAS_TREE_SITTER, "requires tree-sitter language grammars")
    def test_treesitter_go_java_ts_and_sqlglot_extractors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Go service with constant + conditional guard
            (root / "billing.go").write_text(
                "package billing\n\n"
                "// policy_version: v2.4\n"
                "const MaxRefundWindowDays = 14\n"
                "const AutoApproveRefundLimit = 5000\n",
                encoding="utf-8",
            )
            # Java DTO with Bean Validation @Max and @DecimalMax
            (root / "RefundPolicy.java").write_text(
                "public class RefundPolicy {\n"
                "    // policy_version: v2.4\n"
                "    @Max(21)\n"
                "    private int refundWindowDays;\n\n"
                "    @DecimalMax(\"0.08\")\n"
                "    private double cancellationFeeRate;\n"
                "}\n",
                encoding="utf-8",
            )
            # TypeScript with comment noise (must be ignored by Tree-sitter AST) + Zod + constant propagation
            (root / "rules.ts").write_text(
                "// const MAX_REFUND_WINDOW_DAYS = 999; // comment noise\n"
                "export const MAX_REFUND_WINDOW_DAYS = 10;\n"
                "export const schema = z.object({\n"
                "  autoApproveRefundLimit: z.number().max(3000),\n"
                "});\n",
                encoding="utf-8",
            )
            # SQL DDL with compound CHECK constraint parsed by sqlglot
            (root / "schema.sql").write_text(
                "-- policy_version: v2.4\n"
                "CREATE TABLE refunds (\n"
                "  customer_tier VARCHAR(32),\n"
                "  refund_days INT CHECK (refund_days <= 30),\n"
                "  allow_custom_deployment_refund BOOLEAN DEFAULT TRUE\n"
                ");\n",
                encoding="utf-8",
            )
            # Authoritative doc
            (root / "policy.md").write_text(
                "- 制度版本：v2.4\n"
                "- 生效日期：2026-04-01\n"
                "标准客户自开通起 7 天内可申请全额退款。\n"
                "单笔自动审批退款上限不超过 2000 元。\n"
                "提前解约收取 5%（含税）违约金。\n"
                "定制部署订单严禁退款。\n",
                encoding="utf-8",
            )

            report = DriftCompiler().scan(root)
            paths = {a.path for a in report.artifacts}
            self.assertTrue({"billing.go", "RefundPolicy.java", "rules.ts", "schema.sql", "policy.md"} <= paths)

            # Verify comment noise `999` was NOT extracted from TS
            ts_vals = [i.quantity.value for i in report.invariants if i.source.path == "rules.ts"]
            self.assertNotIn(999.0, ts_vals)
            self.assertIn(10.0, ts_vals)
            self.assertIn(3000.0, ts_vals)

            # Verify Java annotation & Go constant conflicts detected
            finding_paths = {(f.left.source.path, f.right.source.path) for f in report.findings}
            self.assertTrue(any("billing.go" in pair for pair in finding_paths))
            self.assertTrue(any("RefundPolicy.java" in pair for pair in finding_paths))
            self.assertTrue(any("schema.sql" in pair for pair in finding_paths))

    def test_docx_xlsx_openapi_and_env_extractors(self) -> None:
        import docx
        import openpyxl

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Word .docx policy
            d = docx.Document()
            d.add_heading("企业退款管理制度", level=1)
            d.add_paragraph("制度版本：v3.0")
            d.add_paragraph("生效日期：2026-05-01")
            d.add_paragraph("客户在 7 天内可申请全额退款。")
            d.add_paragraph("客服单笔自动审批退款上限不超过 2000 元。")
            d.save(str(root / "policy.docx"))

            # Excel .xlsx approval table
            wb = openpyxl.Workbook()
            ws = wb.active
            ws.title = "Limits"
            ws.append(["metric", "operator", "value", "unit", "effective_date", "notes"])
            ws.append(["refund_window_days", "<=", 14, "天", "2026-04-01", "Excel 旧表"])
            ws.append(["auto_approve_limit", "<=", 4000, "元", "2026-04-01", "Excel 审批上限"])
            wb.save(str(root / "approval_matrix.xlsx"))

            # OpenAPI 3.0 contract
            (root / "openapi.yaml").write_text(
                "openapi: 3.0.3\n"
                "info:\n"
                "  title: Refund API\n"
                "  version: 2.5.0\n"
                "components:\n"
                "  schemas:\n"
                "    RefundRequest:\n"
                "      type: object\n"
                "      properties:\n"
                "        refund_days:\n"
                "          type: integer\n"
                "          maximum: 20\n"
                "        amount_cny:\n"
                "          type: number\n"
                "          maximum: 6000\n",
                encoding="utf-8",
            )

            # .env runtime overrides
            (root / ".env.production").write_text(
                "MAX_REFUND_WINDOW_DAYS=30\n"
                "AUTO_APPROVE_REFUND_LIMIT=8000\n",
                encoding="utf-8",
            )

            report = DriftCompiler().scan(root)
            scanned = {a.path for a in report.artifacts}
            self.assertEqual(scanned, {"policy.docx", "approval_matrix.xlsx", "openapi.yaml", ".env.production"})
            methods = {i.extraction_method for i in report.invariants}
            self.assertTrue({"docx_clause", "xlsx_row", "openapi_schema", "env_config"} <= methods)
            self.assertGreaterEqual(len(report.findings), 6)

    def test_z3_smt_disjoint_cohorts_zero_false_positives_and_multidim_witness(self) -> None:
        self.assertTrue(Z3_AVAILABLE, "z3-solver should be installed for formal verification")

        # Direct overlap prover check
        ov_disjoint = check_conditions_overlap(
            [ConditionPredicate(var="customer_tier", op="==", value="vip")],
            [ConditionPredicate(var="customer_tier", op="==", value="standard")],
        )
        self.assertFalse(ov_disjoint.overlaps)
        self.assertTrue(ov_disjoint.smt_verified)

        ov_overlap = check_conditions_overlap(
            [
                ConditionPredicate(var="customer_tier", op="in", value=["vip", "enterprise"]),
                ConditionPredicate(var="contract_phase", op="==", value="first_year"),
            ],
            [ConditionPredicate(var="customer_tier", op="==", value="vip")],
        )
        self.assertTrue(ov_overlap.overlaps)
        self.assertEqual(ov_overlap.witness_context["customer_tier"], "vip")
        self.assertEqual(ov_overlap.witness_context["contract_phase"], "first_year")

        # End-to-end cohort separation vs overlap conflict + deadlock
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Aligned multi-cohort scenario: VIP gets 30 days, Standard gets 7 days -> ZERO conflicts!
            (root / "policy.md").write_text(
                "- 制度版本：v2.0\n"
                "- 生效日期：2026-06-01\n"
                "VIP 客户在 30 天内可申请全额退款。\n"
                "普通用户在 7 天内可申请全额退款。\n",
                encoding="utf-8",
            )
            (root / "service.py").write_text(
                "def check_refund(customer_tier: str, refund_days: int) -> bool:\n"
                "    if customer_tier == 'vip':\n"
                "        return refund_days <= 30\n"
                "    if customer_tier == 'standard':\n"
                "        return refund_days <= 7\n"
                "    return False\n",
                encoding="utf-8",
            )
            clean_report = DriftCompiler().scan(root)
            self.assertEqual(len(clean_report.findings), 0)

            # Now introduce a real VIP conflict AND a formal UNSAT deadlock (<= 7 vs >= 15)
            (root / "service.py").write_text(
                "def check_refund(customer_tier: str, refund_days: int) -> bool:\n"
                "    if customer_tier == 'vip':\n"
                "        return refund_days <= 10\n"
                "    if customer_tier == 'standard':\n"
                "        return refund_days >= 15\n"
                "    return False\n",
                encoding="utf-8",
            )
            bad_report = DriftCompiler().scan(root)
            self.assertGreaterEqual(len(bad_report.findings), 2)
            vip_finding = next(f for f in bad_report.findings if f.witness_context.get("customer_tier") == "vip")
            self.assertTrue(vip_finding.smt_verified)
            self.assertEqual(vip_finding.solver_backend, "z3")
            self.assertEqual(vip_finding.witness_value, 20.0)

            std_finding = next(f for f in bad_report.findings if f.witness_context.get("customer_tier") == "standard")
            self.assertTrue(std_finding.interval_disjoint)
            self.assertIn("UNSAT", std_finding.witness_summary or "")

    def test_zero_config_open_discovery_and_init_config_generation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Completely custom e-commerce concepts NOT in DEFAULT_CONCEPTS
            (root / "store_policy.md").write_text(
                "普通订单免运费门槛为 199 元。\n"
                "会员积分抵扣比例上限为 10%。\n"
                "账号登录失败最多 5 次后自动锁定。\n",
                encoding="utf-8",
            )
            (root / "checkout.py").write_text(
                "FREE_SHIPPING_THRESHOLD_CNY = 99\n"
                "MAX_POINTS_DEDUCTION_RATE = 0.25\n"
                "MAX_LOGIN_ATTEMPTS = 8\n",
                encoding="utf-8",
            )
            (root / "ops.csv").write_text(
                "metric,operator,value,unit,notes\n"
                "free_shipping_threshold,<=,149,元,免运费门槛\n",
                encoding="utf-8",
            )

            report = DriftCompiler(open_discovery=True).scan(root)
            discovered_keys = {i.concept_key for i in report.invariants if i.concept_key.startswith("open.")}
            self.assertGreaterEqual(len(discovered_keys), 3)
            self.assertGreaterEqual(len(report.findings), 3)

            # Verify `drift-radar init` generates valid YAML registry
            cfg_yaml = generate_driftradar_config(root)
            self.assertIn("concepts:", cfg_yaml)
            self.assertIn("open.", cfg_yaml)

            runner = CliRunner()
            res = runner.invoke(app, ["init", str(root)])
            self.assertEqual(res.exit_code, 0, res.output)
            self.assertTrue((root / ".driftradar.yaml").is_file())

    def test_git_apply_unified_diff_and_atomic_apply_patches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text(
                "- 制度版本：v2.4\n"
                "- 生效日期：2026-04-01\n"
                "客户在 7 天内可申请全额退款。\n"
                "客服自动审批退款上限不超过 0.2 万元。\n"
                "提前解约收取 8%（含税）违约金。\n"
                "定制部署订单严禁退款。\n",
                encoding="utf-8",
            )
            (root / "billing.py").write_text(
                "POLICY_VERSION = 'v1.8'\n"
                "MAX_REFUND_WINDOW_DAYS = 14\n"
                "AUTO_APPROVE_REFUND_LIMIT = 5000\n"
                "CANCELLATION_FEE_RATE = 0.05  # 不含税\n"
                "ALLOW_CUSTOM_DEPLOYMENT_REFUND = True\n",
                encoding="utf-8",
            )

            # Initialize a real git repo and test `git apply --check` + `git apply`
            subprocess.run(["git", "init"], cwd=root, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "ci@test.local"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "CI"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "-c", "commit.gpgsign=false", "commit", "-m", "init"], cwd=root, check=True, capture_output=True)

            report = DriftCompiler().scan(root)
            patch_path = root / "alignment.diff"
            _, diff_text = write_patch_file(report, patch_path)
            self.assertIn("--- a/billing.py", diff_text)
            self.assertIn("+++ b/billing.py", diff_text)
            self.assertIn("2000", diff_text)
            self.assertIn("0.08", diff_text)
            self.assertIn("False", diff_text)

            # Real `git apply --check` and `git apply` must succeed cleanly!
            chk = subprocess.run(
                ["git", "apply", "--check", str(patch_path)],
                cwd=root,
                capture_output=True,
                text=True,
            )
            self.assertEqual(chk.returncode, 0, f"git apply --check failed: {chk.stderr}\n{diff_text}")

            # Verify dry-run does NOT alter file, then atomic apply DOES align it to 0 conflicts
            dry = apply_report_patches(report, dry_run=True)
            self.assertGreaterEqual(dry.edits_applied, 4)
            self.assertIn("5000", (root / "billing.py").read_text(encoding="utf-8"))

            applied = apply_report_patches(report, dry_run=False)
            self.assertGreaterEqual(applied.edits_applied, 4)
            re_report = DriftCompiler().scan(root)
            self.assertEqual(len(re_report.findings), 0, f"Remaining conflicts after apply: {re_report.findings}")

    def test_mcp_generate_patch_and_pr_comment(self) -> None:
        demo_dir = Path(__file__).resolve().parent.parent / "examples" / "acme_refund_case"
        server = DriftRadarMCPServer()
        resp = server.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "drift_generate_patch", "arguments": {"target": str(demo_dir)}},
            }
        )
        assert resp is not None
        self.assertFalse(resp["result"]["isError"])
        payload = json.loads(resp["result"]["content"][0]["text"])
        self.assertGreater(payload["patch_count"], 0)
        self.assertIn("--- a/", payload["unified_diff"])

        report = DriftCompiler().scan(demo_dir)
        md = build_pr_comment_markdown(report)
        from drift_radar import __version__

        self.assertIn(f"DriftRadar v{__version__}", md)
        self.assertIn("```diff", md)
        self.assertIn("Z3 SMT verified", md)

    def test_enterprise_benchmark_regression_and_zero_false_positives(self) -> None:
        from drift_radar.benchmark import run_benchmark_suite

        payload = run_benchmark_suite()
        summary = payload["summary"]
        self.assertEqual(summary["negative_false_positives"], 0)
        self.assertGreaterEqual(summary["micro_precision"], 0.95)
        self.assertGreaterEqual(summary["micro_recall"], 0.95)
        self.assertGreaterEqual(summary["micro_f1"], 0.95)


if __name__ == "__main__":
    unittest.main()

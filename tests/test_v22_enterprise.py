"""End-to-end unittest suite for DriftRadar v2.2 enterprise upgrades.

Covers:
  - Multi-currency normalization (USD/EUR/GBP/HKD/JPY/CNY) & currency-basis CRITICAL conflicts
  - Fine-grained duration normalization (minutes/seconds/ms/years) & sub-day equivalence/witnesses
  - TOML (`tomllib`) & Java Spring `.properties` extractors with section/prefix cohort conditions
  - Smart YAML/JSON classification (K8s ConfigMap / Spring application.yml -> CODE vs Agent -> PROMPT)
  - Polyglot ProjectSymbolTable indexing (Go, Java, TOML, Properties)
  - Declarative `.driftradar.yaml` SSOT `authority.paths` override (engine + patch direction)
  - Z3 Cross-Concept Relational Assertions (`assertions:`) & Customer-Tier Monotonicity inversion
  - CLI `drift-radar doctor`, `--staged` pre-commit mode, Workbench `/api/export`, & 7-scenario benchmark
"""

from __future__ import annotations

import json
import socket
import subprocess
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
from drift_radar.models import ConflictType, MediumType, Severity
from drift_radar.normalizer import extract_quantity_from_clause, normalize_currency, normalize_duration
from drift_radar.patcher import build_combined_unified_diff
from drift_radar.sarif import build_sarif_report
from drift_radar.symbol_table import ProjectSymbolTable


class TestV22EnterpriseUpgrades(unittest.TestCase):
    def test_multicurrency_and_fine_duration_normalization(self) -> None:
        q_usd = extract_quantity_from_clause("Auto approve refund limit up to $2,000 USD", "currency")
        self.assertIsNotNone(q_usd)
        assert q_usd is not None
        self.assertEqual(q_usd.canonical_unit, "usd")
        self.assertEqual(q_usd.value, 2000.0)

        q_eur = extract_quantity_from_clause("Maximum refund cap €500", "currency")
        self.assertIsNotNone(q_eur)
        assert q_eur is not None
        self.assertEqual(q_eur.canonical_unit, "eur")
        self.assertEqual(q_eur.value, 500.0)

        q_cny = normalize_currency(2000, "元")
        self.assertEqual(q_cny.canonical_unit, "cny")

        q_min = normalize_duration(30, "minutes")
        q_sec = normalize_duration(1800, "seconds")
        q_ms = normalize_duration(1_800_000, "ms")
        self.assertEqual(q_min.canonical_unit, "minute")
        self.assertEqual(q_sec.canonical_unit, "second")
        self.assertAlmostEqual(q_min.comparable_value or 0.0, q_sec.comparable_value or 0.0, places=5)
        self.assertAlmostEqual(q_min.comparable_value or 0.0, q_ms.comparable_value or 0.0, places=5)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Same-currency aligned ($2,000 == 2000 USD) -> 0 conflict
            aligned = root / "aligned"
            aligned.mkdir()
            (aligned / "policy.md").write_text("Auto approve refund limit up to $2,000 USD.\n", encoding="utf-8")
            (aligned / "service.py").write_text("AUTO_APPROVE_REFUND_LIMIT_USD = 2000\n", encoding="utf-8")
            self.assertEqual(DriftCompiler().scan(aligned).findings, [])

            # Cross-currency mismatch (USD vs CNY) -> CRITICAL UNIT_BASIS_CONFLICT
            mismatch = root / "mismatch"
            mismatch.mkdir()
            (mismatch / "policy.md").write_text("Auto approve refund limit up to $2,000 USD.\n", encoding="utf-8")
            (mismatch / "service.py").write_text("AUTO_APPROVE_REFUND_LIMIT_CNY = 2000\n", encoding="utf-8")
            rep = DriftCompiler().scan(mismatch)
            self.assertEqual(len(rep.findings), 1)
            f = rep.findings[0]
            self.assertEqual(f.conflict_type, ConflictType.UNIT_BASIS_CONFLICT)
            self.assertEqual(f.severity, Severity.CRITICAL)
            self.assertIn("USD", f.title)
            self.assertIn("CNY", f.title)
            self.assertIn("USD", f.witness_summary or "")

            # Sub-day duration conflict (15 min vs 1800 sec = 30 min) produces clean minute witness
            dur_dir = root / "dur"
            dur_dir.mkdir()
            (dur_dir / ".driftradar.yaml").write_text(
                "concepts:\n"
                "  - key: session.timeout\n"
                "    label: 会话超时时间\n"
                "    dimension: duration\n"
                "    default_operator: '<='\n"
                "    code_aliases: [session_timeout_minutes, session_timeout_seconds]\n"
                "    text_keywords: ['会话超时']\n",
                encoding="utf-8",
            )
            (dur_dir / "policy.md").write_text("会话超时时间不超过 15 分钟。\n", encoding="utf-8")
            (dur_dir / "app.properties").write_text("auth.session-timeout-seconds=1800\n", encoding="utf-8")
            dur_rep = DriftCompiler().scan(dur_dir)
            self.assertEqual(len(dur_rep.findings), 1)
            self.assertEqual(dur_rep.findings[0].conflict_type, ConflictType.VALUE_CONFLICT)
            self.assertIn("分钟", dur_rep.findings[0].witness_summary or "")

    def test_toml_properties_and_smart_yaml_medium_classification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "billing.toml").write_text(
                'policy_version = "v3.0"\n'
                "[tiers.vip]\n"
                "max_refund_window_days = 30\n"
                "[tiers.standard]\n"
                "max_refund_window_days = 7\n",
                encoding="utf-8",
            )
            (root / "application.properties").write_text(
                "policy.version=v3.0\n"
                "billing.vip.max-refund-window-days=15\n"
                "billing.standard.max-refund-window-days=7\n",
                encoding="utf-8",
            )
            (root / "k8s-configmap.yaml").write_text(
                "apiVersion: v1\n"
                "kind: ConfigMap\n"
                "data:\n"
                '  ALLOW_CUSTOM_DEPLOYMENT_REFUND: "false"\n',
                encoding="utf-8",
            )
            (root / "support_agent_prompt.yaml").write_text(
                "system_prompt: |\n"
                "  私有化定制部署允许退款。\n",
                encoding="utf-8",
            )

            rep = DriftCompiler().scan(root)
            media_by_path = {a.path: a.medium for a in rep.artifacts}
            self.assertEqual(media_by_path["billing.toml"], MediumType.CODE)
            self.assertEqual(media_by_path["application.properties"], MediumType.CODE)
            self.assertEqual(media_by_path["k8s-configmap.yaml"], MediumType.CODE)
            self.assertEqual(media_by_path["support_agent_prompt.yaml"], MediumType.PROMPT)

            # VIP conflict (30 vs 15) detected while Standard (7 == 7) produces 0 false positives
            win_findings = [f for f in rep.findings if f.concept_key == "refund.window_days"]
            self.assertEqual(len(win_findings), 1)
            self.assertEqual(win_findings[0].witness_context.get("customer_tier"), "vip")

            # K8s ConfigMap vs Prompt polarity conflict detected
            pol_findings = [f for f in rep.findings if f.concept_key == "refund.custom_deployment_eligible"]
            self.assertEqual(len(pol_findings), 1)
            self.assertEqual(pol_findings[0].conflict_type, ConflictType.POLARITY_CONFLICT)

    def test_polyglot_symbol_table_indexes_go_java_toml_properties(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "consts.go").write_text("package p\nconst MaxRefundDays = 14\n", encoding="utf-8")
            (root / "Rules.java").write_text(
                "class Rules { public static final int AUTO_LIMIT = 5000; }\n", encoding="utf-8"
            )
            (root / "cfg.toml").write_text("cancel_fee_rate = 0.05\n", encoding="utf-8")
            (root / "app.properties").write_text("billing.grace-days=10\n", encoding="utf-8")

            files = list(root.iterdir())
            tbl = ProjectSymbolTable.build(files, root)
            e_go = tbl.lookup("MaxRefundDays")
            e_java = tbl.lookup("AUTO_LIMIT")
            e_toml = tbl.lookup("cancel_fee_rate")
            e_prop = tbl.lookup("grace_days")
            self.assertIsNotNone(e_go)
            self.assertIsNotNone(e_java)
            self.assertIsNotNone(e_toml)
            self.assertIsNotNone(e_prop)
            assert e_go and e_java and e_toml and e_prop
            self.assertEqual(e_go.value, 14)
            self.assertEqual(e_java.value, 5000)
            self.assertEqual(e_toml.value, 0.05)
            self.assertEqual(e_prop.value, 10)

    def test_declarative_authority_paths_override_anchor_and_patch_direction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".driftradar.yaml").write_text(
                "authority:\n"
                "  paths:\n"
                "    - 'openapi.yaml'\n",
                encoding="utf-8",
            )
            (root / "openapi.yaml").write_text(
                "openapi: 3.0.3\n"
                "info:\n"
                "  title: Billing\n"
                "  version: 2.0\n"
                "components:\n"
                "  schemas:\n"
                "    Refund:\n"
                "      type: object\n"
                "      properties:\n"
                "        amount_cny:\n"
                "          type: number\n"
                "          maximum: 3500\n",
                encoding="utf-8",
            )
            (root / "policy.md").write_text(
                "- 制度版本：v2.0\n"
                "客服自动审批退款上限不超过 2000 元。\n",
                encoding="utf-8",
            )

            rep = DriftCompiler().scan(root)
            self.assertEqual(len(rep.findings), 1)
            f = rep.findings[0]
            self.assertEqual(f.left.source.path, "openapi.yaml")
            self.assertEqual(f.right.source.path, "policy.md")
            diff = build_combined_unified_diff(rep, root_dir=root)
            self.assertIn("--- a/policy.md", diff)
            self.assertIn("3500", diff)

    def test_z3_cross_concept_assertions_and_tier_inversion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".driftradar.yaml").write_text(
                "concepts:\n"
                "  - key: refund.max_single_amount\n"
                "    label: 单笔退款最高限额\n"
                "    dimension: currency\n"
                "    default_operator: '<='\n"
                "    code_aliases: [max_single_refund_amount]\n"
                "    text_keywords: ['单笔退款最高限额']\n"
                "assertions:\n"
                "  - id: auto-le-max\n"
                "    expr: 'refund.auto_approve_limit <= refund.max_single_amount'\n"
                "    severity: critical\n"
                "    message: '自动审批上限不能超过单笔退款最高限额'\n"
                "  - id: sla-floor\n"
                "    expr: 'sla.uptime_target >= 99.9'\n"
                "    severity: high\n",
                encoding="utf-8",
            )
            (root / "policy.md").write_text(
                "VIP 客户 7 天内可申请全额退款。\n"
                "普通客户 30 天内可申请全额退款。\n"
                "单笔退款最高限额不超过 3000 元。\n"
                "服务可用性 SLA 不低于 99.5%。\n",
                encoding="utf-8",
            )
            (root / "limits.toml").write_text(
                "auto_approve_refund_limit = 5000\n",
                encoding="utf-8",
            )

            rep = DriftCompiler().scan(root)
            invs_viol = [f for f in rep.findings if f.conflict_type == ConflictType.INVARIANT_VIOLATION]
            self.assertEqual(len(invs_viol), 3)
            titles = " ".join(f.title for f in invs_viol)
            self.assertIn("层级倒挂", titles)
            self.assertIn("自动审批上限不能超过单笔退款最高限额", titles)
            self.assertIn("sla-floor", titles)

            sarif = build_sarif_report(rep)
            rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            self.assertIn("DRIFT005", rule_ids)

    def test_tier_monotonicity_can_be_disabled_via_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".driftradar.yaml").write_text("check_tier_monotonicity: false\n", encoding="utf-8")
            (root / "policy.md").write_text(
                "VIP 客户 7 天内可申请全额退款。\n"
                "普通客户 30 天内可申请全额退款。\n",
                encoding="utf-8",
            )
            rep = DriftCompiler().scan(root)
            self.assertEqual(rep.findings, [])

    def test_cli_doctor_and_staged_precommit_mode(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Healthy doctor JSON check
            res_ok = runner.invoke(cli_app, ["doctor", str(root), "--json"])
            self.assertEqual(res_ok.exit_code, 0, res_ok.output)
            data = json.loads(res_ok.output)
            self.assertTrue(data["healthy"])
            self.assertTrue(data["capabilities"]["tomllib"])

            # 2. Invalid assertion syntax in .driftradar.yaml causes doctor to flag issue & exit 1
            bad_dir = root / "bad_cfg"
            bad_dir.mkdir()
            (bad_dir / ".driftradar.yaml").write_text(
                "assertions:\n"
                "  - id: broken\n"
                "    expr: 'refund.window_days <=<= 10'\n",
                encoding="utf-8",
            )
            res_bad = runner.invoke(cli_app, ["doctor", str(bad_dir), "--json"])
            self.assertEqual(res_bad.exit_code, 1)
            self.assertFalse(json.loads(res_bad.output)["healthy"])

            # 3. Git pre-commit --staged mode
            repo = root / "git_repo"
            repo.mkdir()
            (repo / "policy.md").write_text(
                "客户在 7 天内可申请全额退款。\n自动审批上限 2000 元。\n", encoding="utf-8"
            )
            (repo / "legacy.py").write_text(
                "MAX_REFUND_WINDOW_DAYS = 14\nAUTO_APPROVE_REFUND_LIMIT = 2000\n", encoding="utf-8"
            )
            subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "test@local"], cwd=repo, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True)
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "-c", "commit.gpgsign=false", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

            # Nothing staged -> --staged passes with exit 0 even with pre-existing legacy drift!
            res_empty = runner.invoke(cli_app, ["scan", str(repo), "--staged", "--fail-on", "high", "--quiet"])
            self.assertEqual(res_empty.exit_code, 0)

            # Stage a new conflicting file -> --staged blocks with exit 1!
            (repo / "agent.yaml").write_text("system_prompt: |\n  自动审批上限 8000 元。\n", encoding="utf-8")
            subprocess.run(["git", "add", "agent.yaml"], cwd=repo, check=True)
            res_block = runner.invoke(cli_app, ["scan", str(repo), "--staged", "--fail-on", "high", "--quiet"])
            self.assertEqual(res_block.exit_code, 1)

    def test_workbench_export_endpoints(self) -> None:
        import uvicorn
        from drift_radar.web import create_app

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text("客户在 7 天内可申请全额退款。\n", encoding="utf-8")
            (root / "service.py").write_text("MAX_REFUND_WINDOW_DAYS = 14\n", encoding="utf-8")

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]

            app = create_app(default_target=root)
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

                req = urllib.request.Request(
                    f"{base}/api/scan",
                    data=json.dumps({"target": str(root), "record_history": False}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as r:
                    self.assertEqual(r.status, 200)

                with urllib.request.urlopen(f"{base}/api/export?format=html", timeout=5) as r:
                    html_body = r.read().decode("utf-8")
                    self.assertEqual(r.status, 200)
                    self.assertIn("DriftRadar", html_body)
                with urllib.request.urlopen(f"{base}/api/export?format=sarif", timeout=5) as r:
                    sarif = json.loads(r.read().decode("utf-8"))
                    self.assertEqual(sarif["version"], "2.1.0")
                with urllib.request.urlopen(f"{base}/api/export?format=json", timeout=5) as r:
                    rep_json = json.loads(r.read().decode("utf-8"))
                    from drift_radar import __version__

                    self.assertEqual(str(rep_json["engine_version"]), __version__)
            finally:
                server.should_exit = True
                th.join(timeout=3)

    def test_benchmark_v22_seven_scenarios_all_perfect(self) -> None:
        payload = run_benchmark_suite()
        sm = payload["summary"]
        self.assertGreaterEqual(sm["scenario_count"], 7)
        self.assertEqual(sm["micro_precision"], 1.0)
        self.assertEqual(sm["micro_recall"], 1.0)
        self.assertEqual(sm["micro_f1"], 1.0)
        self.assertEqual(sm["negative_false_positives"], 0)


if __name__ == "__main__":
    unittest.main()

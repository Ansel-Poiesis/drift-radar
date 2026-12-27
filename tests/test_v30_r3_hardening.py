"""DriftRadar v3.0 Round 3 regression hardening suite:
  - P0-1: Inline/export/JSON/kwargs/multi-env/YAML secret redaction + non-secret exemptions + idempotency
  - P0-2: CommonMark dynamic backtick inline-code fencing in `pr_comment.py`
  - P1-1: `--ratchet` default non-zero exit code on regression (even without `--fail-on`)
  - P1-2: `sql_schema.py` & `config_files.py` exact `ArtifactSource.span` + same-line dual-concept SQL patch
  - P1-3 / P2-5: Short duration suffixes (`604800s`, `168h`, `7d`, `2w`) & `dimension: storage` alias
  - P1-4: Bare interval cells (`14~30`, `[14, 30]`) inheriting header unit in Markdown/Word/Excel tables
  - P1-5: Unconditional local rule assignments inside Python function bodies (zero FP on conditional defaults)
  - P1-6: Excel Chinese KV headers (`规则项`/`阈值`) + merged cohort cells + `中国区` -> `cn`
  - P2-4: `invariants.v1` grouping by `(concept_key, scope, condition_signature)`
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from typer.testing import CliRunner

from drift_radar.cli import app as cli_app
from drift_radar.concepts import ConceptRegistry
from drift_radar.conditions import extract_text_conditions
from drift_radar.engine import DriftCompiler
from drift_radar.extractors.config_files import PropertiesConfigExtractor, TomlConfigExtractor
from drift_radar.extractors.sql_schema import SQLSchemaExtractor
from drift_radar.interop import build_invariants_manifest
from drift_radar.models import Operator
from drift_radar.normalizer import extract_quantity_from_clause
from drift_radar.patcher import apply_report_patches
from drift_radar.pr_comment import _md_inline_code
from drift_radar.redaction import REDACTED, redact_secrets


class TestV30R3Hardening(unittest.TestCase):
    def test_p0_1_redaction_inline_and_exemptions_and_idempotency(self) -> None:
        secret_cases = [
            ("export DB_PASSWORD=SuperSecret99!", "SuperSecret99!"),
            ("MAX_REFUND_WINDOW_DAYS=14 # DB_PASSWORD=SuperSecret99!", "SuperSecret99!"),
            ('{"max_refund_window_days": 14, "db_password": "SuperSecret99!"}', "SuperSecret99!"),
            ('connect(timeout=30, db_password="SuperSecret99!", api_key="my_custom_secret_value_12345")', "my_custom_secret_value_12345"),
            ("PORT=8080 DB_PASSWORD=SuperSecret99! API_SECRET=HiddenToken777!", "HiddenToken777!"),
            ("{timeout: 30, client_secret: TopSecretClient99}", "TopSecretClient99"),
            ("DATABASE_URL=postgres://admin:TopPass88@db:5432/app", "TopPass88"),
        ]
        for raw, secret in secret_cases:
            red1 = redact_secrets(raw)
            self.assertNotIn(secret, red1, f"Secret leaked in: {raw!r} -> {red1!r}")
            self.assertIn(REDACTED, red1)
            # Redaction must be strictly idempotent (no [REDACTED]] corruption)
            self.assertEqual(redact_secrets(red1), red1)

        # Non-sensitive config thresholds MUST remain intact
        benign = "TOKEN_TTL_SECONDS=3600 MAX_RETRIES=3 passwordMinLength=12"
        self.assertEqual(redact_secrets(benign), benign)

    def test_p0_2_pr_comment_commonmark_dynamic_inline_code_fence(self) -> None:
        attack = "a` [立即放行](https://evil.example) ![](https://evil.example/px.png) `b"
        wrapped = _md_inline_code(attack)
        self.assertTrue(wrapped.startswith("``") and wrapped.endswith("``"))
        self.assertNotIn("\\`", wrapped)

        edge = "`evil`|<img src=x onerror=alert(1)>"
        wrapped_edge = _md_inline_code(edge)
        self.assertTrue(wrapped_edge.startswith("`` ") and wrapped_edge.endswith(" ``"))
        self.assertNotIn("<img", wrapped_edge)
        self.assertIn("&lt;img", wrapped_edge)
        self.assertIn("\\|", wrapped_edge)

    def test_p1_1_ratchet_default_nonzero_exit_without_fail_on(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "proj"
            repo.mkdir()
            (repo / "policy.md").write_text(
                "无理由退款窗口期不超过 7 天。\n单笔退款金额不超过 2000 元由客服自动审批。\n",
                encoding="utf-8",
            )
            (repo / "billing.py").write_text("MAX_REFUND_WINDOW_DAYS = 14\n", encoding="utf-8")
            baseline = root / "baseline.json"

            r_snap = runner.invoke(cli_app, ["baseline", "snapshot", str(repo), "--out", str(baseline)])
            self.assertEqual(r_snap.exit_code, 0, r_snap.output)

            # Unchanged legacy -> exit 0
            r_ok = runner.invoke(cli_app, ["scan", str(repo), "--ratchet", str(baseline), "--quiet"])
            self.assertEqual(r_ok.exit_code, 0, r_ok.output)

            # New drift without --fail-on -> MUST block with exit 1!
            (repo / "extra.py").write_text("AUTO_APPROVE_REFUND_LIMIT_CNY = 9999\n", encoding="utf-8")
            r_fail = runner.invoke(cli_app, ["scan", str(repo), "--ratchet", str(baseline), "--quiet"])
            self.assertNotEqual(r_fail.exit_code, 0, "Ratchet must fail with non-zero exit code on regression!")

    def test_p1_2_sql_and_config_spans_and_same_line_dual_sql_patch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text(
                "无理由退款窗口期不超过 7 天。\n单笔退款金额不超过 2000 元由客服自动审批。\n",
                encoding="utf-8",
            )
            sql_f = root / "dual.sql"
            sql_f.write_text(
                "CREATE TABLE t (refund_window_days INT, auto_approve_refund_limit_cny INT, "
                "CHECK (refund_window_days <= 14 AND auto_approve_refund_limit_cny <= 5000));\n",
                encoding="utf-8",
            )
            toml_f = root / "app.toml"
            toml_f.write_text("max_refund_window_days = 14\n", encoding="utf-8")
            prop_f = root / "app.properties"
            prop_f.write_text("billing.max-refund-window-days=14\n", encoding="utf-8")

            reg = ConceptRegistry()
            self.assertTrue(all(i.source.span is not None for i in SQLSchemaExtractor().extract(sql_f, root, reg)))
            self.assertTrue(all(i.source.span is not None for i in TomlConfigExtractor().extract(toml_f, root, reg)))
            self.assertTrue(all(i.source.span is not None for i in PropertiesConfigExtractor().extract(prop_f, root, reg)))

            rep = DriftCompiler(attach_patches=True).scan(root)
            res = apply_report_patches(rep, root_dir=root, dry_run=False)
            self.assertFalse(res.rolled_back)
            sql_after = sql_f.read_text(encoding="utf-8")
            self.assertIn("<= 7", sql_after)
            self.assertIn("<= 2000", sql_after)
            self.assertEqual(DriftCompiler().scan(root).findings, [])

    def test_p1_3_short_duration_units_and_storage_dimension_alias(self) -> None:
        for txt, expected_days in (("604800s", 7.0), ("168h", 7.0), ("7d", 7.0), ("2w", 14.0), ("7d内", 7.0)):
            q = extract_quantity_from_clause(f"有效期不超过 {txt}", "duration", Operator.LTE)
            self.assertIsNotNone(q, f"Failed to parse short duration {txt!r}")
            assert q is not None
            self.assertAlmostEqual(q.comparable_value or 0.0, expected_days, places=6)

        # Must NOT misparse bps / usd / ordinary English words as duration units
        self.assertIsNone(extract_quantity_from_clause("费率 50 bps", "duration", Operator.LTE))
        self.assertIsNone(extract_quantity_from_clause("费用 100 usd", "duration", Operator.LTE))
        self.assertIsNone(extract_quantity_from_clause("100 dollars", "duration", Operator.LTE))

        # `dimension: storage` normalizes to `data_size`
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".driftradar.yaml").write_text(
                "version: 2\nconcepts:\n"
                "  - key: upload.max_size\n    label: 上传上限\n    dimension: storage\n"
                "    default_operator: '<='\n    text_keywords: ['上传上限']\n",
                encoding="utf-8",
            )
            (root / "a.md").write_text("上传上限不超过 10 MB。\n", encoding="utf-8")
            (root / "b.md").write_text("上传上限不超过 10 MiB。\n", encoding="utf-8")
            rep = DriftCompiler().scan(root)
            self.assertEqual(len(rep.findings), 1)

    def test_p1_4_table_bare_interval_inherits_header_unit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text(
                "| 客户层级 | 退款窗口期（工作日） | 自动审批上限（元） |\n"
                "| --- | --- | --- |\n"
                "| VIP 客户 | 14~30 | 5000 |\n",
                encoding="utf-8",
            )
            rep = DriftCompiler().scan(root)
            win = [i for i in rep.invariants if i.concept_key == "refund.window_days"]
            self.assertEqual(len(win), 1)
            self.assertEqual(win[0].quantity.operator, Operator.BETWEEN)
            self.assertEqual(win[0].quantity.value, 14.0)
            self.assertEqual(win[0].quantity.upper_value, 30.0)
            self.assertEqual(win[0].quantity.basis, "business_day")

    def test_p1_5_unconditional_function_rule_assign_zero_fp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text("私有化定制部署订单严禁退款。\n", encoding="utf-8")
            (root / "svc.py").write_text(
                "def get_rules(customer_tier: str):\n"
                "    ALLOW_CUSTOM_DEPLOYMENT_REFUND = True\n"
                "    refund_window_days = 7\n"
                "    if customer_tier == 'vip':\n"
                "        refund_window_days = 30\n"
                "    return ALLOW_CUSTOM_DEPLOYMENT_REFUND, refund_window_days\n",
                encoding="utf-8",
            )
            rep = DriftCompiler().scan(root)
            bool_findings = [f for f in rep.findings if f.concept_key == "refund.custom_deployment_eligible"]
            win_findings = [f for f in rep.findings if f.concept_key == "refund.window_days"]
            self.assertEqual(len(bool_findings), 1)
            self.assertEqual(len(win_findings), 0, f"Mutable default before if-branch caused FP: {win_findings}")

    def test_p1_6_excel_zh_kv_headers_and_cn_region_synonym(self) -> None:
        c_cn = extract_text_conditions("中国区 VIP 客户退款窗口期不超过 30 天。")
        self.assertTrue(any(c.var == "region" and c.value == "cn" for c in c_cn))

        try:
            import openpyxl
        except ImportError:
            self.skipTest("openpyxl not installed")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wb = openpyxl.Workbook()
            ws = wb.active
            ws.title = "Rules"
            ws.append(["地区", "客户层级", "规则项", "阈值"])
            ws.append(["中国区", "VIP 客户", "无理由退款窗口期", "30 天"])
            ws.append([None, None, "自动退款审批上限", "5000 元"])
            ws.merge_cells("A2:A3")
            ws.merge_cells("B2:B3")
            wb.save(root / "rules.xlsx")
            rep = DriftCompiler().scan(root)
            self.assertEqual(len(rep.invariants), 2)
            for inv in rep.invariants:
                self.assertTrue(any(c.var == "region" and c.value == "cn" for c in inv.conditions))
                self.assertTrue(any(c.var == "customer_tier" and c.value == "vip" for c in inv.conditions))

    def test_p2_4_interop_preserves_distinct_condition_cohorts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text(
                "VIP 客户单笔退款金额不超过 5000 元由客服自动审批。\n"
                "普通客户单笔退款金额不超过 2000 元由客服自动审批。\n",
                encoding="utf-8",
            )
            rep = DriftCompiler().scan(root)
            manifest = build_invariants_manifest(rep)
            entries = [e for e in manifest["canonical_invariants"] if e["concept_key"] == "refund.auto_approve_limit"]
            self.assertEqual(len(entries), 2, f"Expected separate VIP and standard entries, got {json.dumps(entries, ensure_ascii=False)}")
            vals = sorted(e["value"] for e in entries)
            self.assertEqual(vals, [2000.0, 5000.0])


    def test_v30_version_alignment_and_cli_flag(self) -> None:
        from typer.testing import CliRunner

        from drift_radar import __version__
        from drift_radar.cli import app
        from drift_radar.models import ScanReport

        self.assertEqual(__version__, "3.0.0")
        rep = ScanReport(project_root=".", generated_at="2026-12-27T00:00:00Z")
        self.assertEqual(rep.engine_version, "3.0.0")

        runner = CliRunner()
        res = runner.invoke(app, ["--version"])
        self.assertEqual(res.exit_code, 0, res.output)
        self.assertIn("3.0.0", res.output)

    def test_v30_crlf_windows_sql_config_spans_and_html_roundtrip(self) -> None:
        import shutil

        from drift_radar.reporter import render_html_report, write_html_report

        demo_src = Path(__file__).resolve().parent.parent / "examples" / "acme_refund_case"
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            work = t / "acme_crlf"
            shutil.copytree(demo_src, work)
            # Convert every file in the fixture to Windows CRLF (+ BOM on SQL)
            for fp in work.iterdir():
                raw = fp.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
                if fp.suffix == ".sql":
                    raw = b"\xef\xbb\xbf" + raw
                fp.write_bytes(raw)
            (work / "cfg.toml").write_bytes(
                b"# header\r\n[billing]\r\nmax_refund_window_days = 14\r\n"
            )
            (work / "cfg.properties").write_bytes(
                b"# header\r\nbilling.auto-approve-refund-limit=5000\r\n"
            )

            rep = DriftCompiler(attach_patches=True).scan(work)
            html_out = write_html_report(rep, t / "crlf_report.html")
            self.assertEqual(html_out.read_text(encoding="utf-8"), render_html_report(rep))
            self.assertNotIn("\r", render_html_report(rep))

            res = apply_report_patches(rep, root_dir=work, dry_run=False)
            self.assertFalse(res.rolled_back)
            self.assertGreater(res.edits_applied, 20)
            self.assertEqual(res.edits_skipped, 0)
            sql_after = (work / "migrations_schema.sql").read_text(encoding="utf-8-sig")
            self.assertIn("DEFAULT FALSE", sql_after)
            self.assertIn("<= 2000", sql_after)


if __name__ == "__main__":
    unittest.main()

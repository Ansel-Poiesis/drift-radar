"""End-to-end safety checks for automatic alignment against project policies."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from drift_radar.engine import DriftCompiler
from drift_radar.models import ScanReport
from drift_radar.patcher import apply_report_patches, build_combined_unified_diff


class TestPatchReview(unittest.TestCase):
    meta = "- 制度版本：v2.4\n- 生效日期：2026-04-01\n"
    amount = "客服自动审批退款上限不超过 2000 元。\n"
    target = "AUTO_APPROVE_REFUND_LIMIT_CNY = 5000\n"

    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.policy = self.root / "policy.md"
        self.code = self.root / "billing.py"

    def scan(self, source=None, policy=None):
        self.policy.write_text(self.meta + (policy or self.amount), encoding="utf-8", newline="\n")
        self.code.write_text(source or self.target, encoding="utf-8", newline="\n")
        report = DriftCompiler().scan(self.root)
        self.assertTrue(report.findings)
        return ScanReport.model_validate_json(report.model_dump_json())

    def assert_manual(self, report):
        before = {p.name: p.read_bytes() for p in self.root.iterdir() if p.is_file()}
        self.assertEqual(build_combined_unified_diff(report), "")
        for dry in (True, False):
            result = apply_report_patches(report, dry_run=dry)
            self.assertEqual(result.unified_diff, "")
            self.assertEqual(result.files_modified, [])
            self.assertEqual(result.edits_applied, 0)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.root.iterdir() if p.is_file()})
        return result

    def test_changed_amount_after_common_prefix_and_whitespace(self):
        long_line = self.target.rstrip() + "  # " + ("a" * 256)
        for source, updated in (
            (self.target, self.target.replace("5000", "9800")),
            (self.target, "    " + self.target),
            (long_line, long_line + " changed"),
        ):
            with self.subTest(updated=updated):
                report = self.scan(source)
                self.code.write_text(updated, encoding="utf-8", newline="\n")
                self.assertEqual(self.assert_manual(report).edits_skipped, 1)

    def test_changed_or_missing_anchor(self):
        for missing in (True, False):
            with self.subTest(missing=missing):
                report = self.scan()
                if missing:
                    self.policy.unlink()
                else:
                    self.policy.write_text(self.meta + self.amount.replace("2000", "4200"), encoding="utf-8")
                self.assertIn("基线", self.assert_manual(report).skipped_reasons[0])

    def test_conflicting_suggestions_never_use_first_wins(self):
        report = self.scan()
        suggestions = report.findings[0].patch_suggestions
        suggestions.append(suggestions[0].model_copy(update={"replacement_line": "LIMIT = 9000"}))
        self.assertIn("不同改法", self.assert_manual(report).skipped_reasons[0])
        suggestions.reverse()
        self.assertEqual(self.assert_manual(report).edits_skipped, 1)

    def test_two_concepts_on_one_line_are_manual_in_both_previews(self):
        # With Gen-3 AST non-overlapping spans, same-line multi-concept code patches cleanly in reverse offset order
        report = self.scan(
            "def check(refund_days, amount_cny):\n"
            "    return refund_days <= 14 and amount_cny <= 5000\n",
            "客户在 7 天内可申请全额退款。\n" + self.amount,
        )
        self.assertEqual(len(report.findings), 2)
        res = apply_report_patches(report, dry_run=False)
        self.assertEqual(res.edits_applied, 2)
        self.assertIn("refund_days <= 7 and amount_cny <= 2000", self.code.read_text(encoding="utf-8"))
        self.assertEqual(DriftCompiler().scan(self.root).findings, [])

        # Without span info (line-based fallback), two distinct line rewrites on the same line MUST stay manual
        self.code.write_text(
            "def check(refund_days, amount_cny):\n"
            "    return refund_days <= 14 and amount_cny <= 5000\n",
            encoding="utf-8",
            newline="\n",
        )
        raw_report = DriftCompiler(attach_patches=False).scan(self.root)
        for inv in raw_report.invariants:
            inv.source.span = None
        for f in raw_report.findings:
            f.left.source.span = None
            f.right.source.span = None
            for ps in f.patch_suggestions:
                ps.span = None
        from drift_radar.patcher import enrich_findings_with_patches

        enrich_findings_with_patches(raw_report.findings, self.root, raw_report.invariants)
        for finding in raw_report.findings:
            ps = finding.patch_suggestions[0]
            self.assertFalse(ps.auto_applicable)
            self.assertIn("同一行", ps.proposed_action)
            self.assertIsNone(ps.unified_diff)
            self.assertIsNone(finding.unified_diff)
        self.assert_manual(raw_report)

    def test_identical_suggestions_are_applied_once(self):
        report = self.scan()
        suggestions = report.findings[0].patch_suggestions
        suggestions.append(suggestions[0].model_copy())
        result = apply_report_patches(report, dry_run=False)
        self.assertEqual(result.edits_applied, 1)
        self.assertEqual(self.code.read_text(encoding="utf-8"), self.target.replace("5000", "2000"))
        self.assertEqual(DriftCompiler().scan(self.root).findings, [])

    def test_legacy_report_needs_rescan_before_write(self):
        report = self.scan()
        ps = report.findings[0].patch_suggestions[0]
        ps.anchor_path = ps.anchor_digest = None
        self.assertIn("重新扫描", self.assert_manual(report).skipped_reasons[0])

    def test_manual_review_for_partial_cohort_or_mixed_day_basis(self):
        for policy in ("VIP 客户在 30 天内可申请全额退款。\n", "客户在 7 个工作日内可申请全额退款。\n"):
            with self.subTest(policy=policy):
                self.assert_manual(self.scan("MAX_REFUND_WINDOW_DAYS = 14\n", policy))

    def test_equal_rank_disagreement_requires_authority(self):
        (self.root / "policy_2.md").write_text(self.meta + self.amount.replace("2000", "2200"), encoding="utf-8")
        self.assert_manual(self.scan())

    def test_ambiguous_literal_and_currency_mismatch(self):
        # Currency mismatch must always stay manual
        self.assert_manual(self.scan(self.target.replace("CNY", "USD")))
        # AST span cleanly distinguishes code literal from trailing comment duplicate number
        report_comment = self.scan(self.target.rstrip() + " # 测试金额 5000")
        res = apply_report_patches(report_comment, dry_run=False)
        self.assertEqual(res.edits_applied, 1)
        self.assertEqual(self.code.read_text(encoding="utf-8"), "AUTO_APPROVE_REFUND_LIMIT_CNY = 2000 # 测试金额 5000")
        # Non-span ambiguous duplicate literal on same line must still stay manual
        (self.root / "billing.py").unlink()
        (self.root / "agent.yaml").write_text(
            "system_prompt: |\n  单笔自动审批退款上限不超过 5000 元（旧上限 5000）。\n",
            encoding="utf-8",
            newline="\n",
        )
        self.policy.write_text(self.meta + self.amount, encoding="utf-8", newline="\n")
        rep_ambig = DriftCompiler().scan(self.root)
        self.assertTrue(rep_ambig.findings)
        self.assert_manual(rep_ambig)

    def test_target_currency_scale_matches_original(self):
        path = self.root / "pricing.csv"
        for original, unit, expected in (("500000", "分", "200025"), ("0.5", "万元", "0.200025")):
            with self.subTest(unit=unit):
                self.policy.write_text(self.meta + self.amount.replace("2000", "2000.25"), encoding="utf-8")
                template = ("scope,metric,rule_operator,value,unit,basis,effective_date,notes\n"
                            "global,auto_approve_limit,<=,{},{},,2026-04-01,单笔免审批\n")
                path.write_text(template.format(original, unit), encoding="utf-8")
                result = apply_report_patches(DriftCompiler().scan(self.root), dry_run=False)
                self.assertEqual(result.edits_applied, 1)
                self.assertEqual(path.read_text(encoding="utf-8"), template.format(expected, unit))
                self.assertEqual(DriftCompiler().scan(self.root).findings, [])

    def test_update_only_corresponding_tax_flag(self):
        code = ("SHIPPING_TAX_INCLUSIVE = False\nCANCELLATION_FEE_RATE = 0.05 # 不含税\n"
                "CANCELLATION_FEE_TAX_INCLUSIVE = False\n")
        report = self.scan(code, "提前解约收取 8%（含税）违约金。\n")
        result = apply_report_patches(report, dry_run=False)
        self.assertEqual(result.edits_applied, 2)
        updated = self.code.read_text(encoding="utf-8")
        self.assertIn("SHIPPING_TAX_INCLUSIVE = False", updated)
        self.assertIn("CANCELLATION_FEE_TAX_INCLUSIVE = True", updated)
        self.assertEqual(DriftCompiler().scan(self.root).findings, [])

    @unittest.skipUnless(shutil.which("git"), "git required")
    def test_git_and_apply_preserve_missing_final_newline_and_line_endings(self):
        source = "# source\r\n# metadata\n" + self.target.rstrip()
        report = self.scan(source)
        diff = build_combined_unified_diff(report)
        self.assertIn("\\ No newline at end of file", diff)
        patch = self.root / "check.diff"
        patch.write_text(diff, encoding="utf-8", newline="\n")
        check = subprocess.run(["git", "apply", "--check", str(patch)], cwd=self.root, capture_output=True)
        self.assertEqual(check.returncode, 0, check.stderr)
        self.assertEqual(apply_report_patches(report, dry_run=False).unified_diff, diff)
        self.assertEqual(self.code.read_bytes(), source.replace("5000", "2000").encode("utf-8"))


if __name__ == "__main__":
    unittest.main()

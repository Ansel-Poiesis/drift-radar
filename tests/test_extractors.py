"""Unit tests for all four cross-medium extractors (Code AST, Doc Policy, Prompt YAML/JSON, Table CSV)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from drift_radar.concepts import ConceptRegistry
from drift_radar.extractors import (
    CodeASTExtractor,
    DocPolicyExtractor,
    PromptRulesExtractor,
    TableCSVExtractor,
)
from drift_radar.models import MediumType, Operator

DEMO_DIR = Path(__file__).resolve().parent.parent / "examples" / "acme_refund_case"


class TestExtractors(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = ConceptRegistry()

    def test_code_ast_extractor_constants_pydantic_and_guards(self) -> None:
        extractor = CodeASTExtractor()
        invs = extractor.extract(DEMO_DIR / "billing_service.py", DEMO_DIR, self.registry)

        by_key = {inv.concept_key: [i for i in invs if i.concept_key == inv.concept_key] for inv in invs}
        self.assertIn("refund.window_days", by_key)
        self.assertIn("refund.auto_approve_limit", by_key)
        self.assertIn("refund.cancellation_fee_rate", by_key)
        self.assertIn("refund.custom_deployment_eligible", by_key)
        self.assertIn("subscription.renewal_notice_days", by_key)
        self.assertIn("policy.version", by_key)

        # Verify Pydantic Field extraction and guard inversion
        methods = {i.extraction_method for i in invs}
        self.assertIn("ast_constant", methods)
        self.assertIn("ast_pydantic_field", methods)
        self.assertIn("ast_compare", methods)

        # Verify companion tax_inclusive=False flag propagated to cancellation_fee_rate
        fee_inv = by_key["refund.cancellation_fee_rate"][0]
        self.assertEqual(fee_inv.quantity.value, 5.0)
        self.assertEqual(fee_inv.quantity.basis, "tax_exclusive")

        # Verify guard `if notice_days < 3: return False` inverted to >= 3
        compare_notice = [
            i for i in by_key["subscription.renewal_notice_days"] if i.extraction_method == "ast_compare"
        ]
        self.assertTrue(compare_notice)
        self.assertEqual(compare_notice[0].quantity.operator, Operator.GTE)
        self.assertEqual(compare_notice[0].quantity.value, 3.0)

    def test_doc_policy_extractor_and_code_fence_skip(self) -> None:
        extractor = DocPolicyExtractor()
        invs = extractor.extract(DEMO_DIR / "refund_policy.md", DEMO_DIR, self.registry)
        keys = {inv.concept_key for inv in invs}
        self.assertEqual(
            keys,
            {
                "policy.version",
                "refund.window_days",
                "refund.auto_approve_limit",
                "refund.cancellation_fee_rate",
                "refund.custom_deployment_eligible",
                "subscription.renewal_notice_days",
            },
        )

        # Verify fenced code blocks do not leak bogus invariants
        with tempfile.TemporaryDirectory() as tmp:
            md_path = Path(tmp) / "sample.md"
            md_path.write_text(
                "# Policy\n- 版本：v3.0\n```python\nMAX_REFUND_WINDOW_DAYS = 999\n```\n"
                "客户购买后 10 天内可全额退款。\n",
                encoding="utf-8",
            )
            tmp_invs = extractor.extract(md_path, Path(tmp), self.registry)
            win = [i for i in tmp_invs if i.concept_key == "refund.window_days"]
            self.assertEqual(len(win), 1)
            self.assertEqual(win[0].quantity.value, 10.0)
            self.assertEqual(win[0].source.line_start, 6)

    def test_prompt_rules_extractor_yaml_and_json(self) -> None:
        extractor = PromptRulesExtractor()
        invs = extractor.extract(DEMO_DIR / "support_agent_prompt.yaml", DEMO_DIR, self.registry)

        methods = {i.extraction_method for i in invs}
        self.assertIn("yaml_scalar", methods)
        self.assertIn("yaml_prompt_text", methods)
        self.assertIn("yaml_tool_schema", methods)

        # Check exact YAML line numbers are > 1 and capture tool schema maximum: 30
        schema_win = [
            i for i in invs if i.concept_key == "refund.window_days" and i.extraction_method == "yaml_tool_schema"
        ]
        self.assertEqual(len(schema_win), 1)
        self.assertEqual(schema_win[0].quantity.value, 30.0)
        self.assertGreater(schema_win[0].source.line_start, 10)

        # Check JSON prompt support
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "agent.json"
            json_path.write_text(
                '{\n  "policy_version": "2.4",\n  "system_prompt": "单笔退款金额 <= 2000 元自动审批"\n}\n',
                encoding="utf-8",
            )
            j_invs = extractor.extract(json_path, Path(tmp), self.registry)
            self.assertTrue(any(i.concept_key == "refund.auto_approve_limit" and i.quantity.value == 2000.0 for i in j_invs))

    def test_table_csv_extractor_rows_and_bom(self) -> None:
        extractor = TableCSVExtractor()
        invs = extractor.extract(DEMO_DIR / "pricing_table.csv", DEMO_DIR, self.registry)
        self.assertEqual(len(invs), 6)
        self.assertTrue(all(i.source.medium == MediumType.TABLE for i in invs))

        fee = next(i for i in invs if i.concept_key == "refund.cancellation_fee_rate")
        self.assertEqual(fee.quantity.value, 8.0)
        self.assertEqual(fee.quantity.basis, "tax_inclusive")
        self.assertEqual(fee.source.line_start, 5)


if __name__ == "__main__":
    unittest.main()

"""Unit tests for deterministic unit, scale, basis, polarity, and version normalization."""

from __future__ import annotations

import unittest

from drift_radar.models import Operator
from drift_radar.normalizer import (
    compare_version_tuples,
    extract_quantity_from_clause,
    normalize_boolean,
    normalize_currency,
    normalize_duration,
    normalize_operator,
    normalize_rate,
    normalize_version,
)


class TestNormalizer(unittest.TestCase):
    def test_duration_calendar_and_business_days(self) -> None:
        cal = normalize_duration(14, "天", operator=Operator.LTE)
        self.assertEqual(cal.canonical_unit, "calendar_day")
        self.assertEqual(cal.basis, "calendar")
        self.assertEqual(cal.value, 14.0)
        self.assertEqual(cal.comparable_value, 14.0)

        biz = normalize_duration(7, "个工作日", operator=Operator.LTE)
        self.assertEqual(biz.canonical_unit, "business_day")
        self.assertEqual(biz.basis, "business_day")
        self.assertEqual(biz.value, 7.0)
        self.assertAlmostEqual(biz.comparable_value or 0.0, 9.8, places=2)

        month = normalize_duration(1, "个月", operator=Operator.LTE)
        self.assertEqual(month.canonical_unit, "calendar_day")
        self.assertEqual(month.value, 30.0)

    def test_temporal_polarity_before_vs_after(self) -> None:
        before_q = normalize_duration(
            15,
            "天",
            operator=Operator.GTE,
            context_text="须在到期日前至少提前 15 天提交取消续费申请",
        )
        after_q = normalize_duration(
            7,
            "天",
            operator=Operator.LTE,
            context_text="年度续费可在扣款后延后 7 天内申请取消",
        )
        neutral_q = normalize_duration(
            30,
            "天",
            operator=Operator.LTE,
            context_text="用户购买后 30 天内可全额退款",
        )
        self.assertEqual(before_q.polarity, "before")
        self.assertEqual(after_q.polarity, "after")
        self.assertIsNone(neutral_q.polarity)

    def test_currency_wan_and_yuan_equivalence(self) -> None:
        wan = normalize_currency("0.2", "万元", operator=Operator.LTE)
        yuan = normalize_currency("2,000", "元", operator=Operator.LTE)
        self.assertEqual(wan.canonical_unit, "cny")
        self.assertEqual(wan.value, 2000.0)
        self.assertEqual(yuan.value, 2000.0)

        k_amt = normalize_currency("5", "千元", operator=Operator.LTE)
        self.assertEqual(k_amt.value, 5000.0)

    def test_rate_decimal_vs_percent_and_tax_basis_precedence(self) -> None:
        dec_excl = normalize_rate(0.05, "", context_text="CANCELLATION_FEE_RATE = 0.05 # 不含税净额")
        pct_incl = normalize_rate("5%", "%", context_text="收取 5%（含税）违约金")
        self.assertEqual(dec_excl.canonical_unit, "percent")
        self.assertEqual(dec_excl.value, 5.0)
        self.assertEqual(dec_excl.basis, "tax_exclusive")
        self.assertEqual(pct_incl.value, 5.0)
        self.assertEqual(pct_incl.basis, "tax_inclusive")

    def test_boolean_negation_precedence(self) -> None:
        forbid = normalize_boolean("严禁任何形式退款，不支持申请")
        allow = normalize_boolean("支持按比例退款")
        self.assertEqual(forbid.operator, Operator.FORBID)
        self.assertEqual(forbid.polarity, "forbid")
        self.assertEqual(allow.operator, Operator.ALLOW)
        self.assertEqual(allow.polarity, "allow")

    def test_operator_and_version_normalization(self) -> None:
        self.assertEqual(normalize_operator("不超过 2000 元"), Operator.LTE)
        self.assertEqual(normalize_operator("至少提前 15 天"), Operator.GTE)
        self.assertEqual(normalize_operator("maximum"), Operator.LTE)

        v_high = normalize_version("v2.4")
        v_low = normalize_version("2.1.0")
        assert v_high is not None and v_low is not None
        self.assertEqual(v_high.version_tuple, (2, 4))
        self.assertEqual(compare_version_tuples(v_high.version_tuple or (), v_low.version_tuple or ()), 1)

    def test_clause_extraction_ignores_section_numbers_and_parenthetical_gloss(self) -> None:
        q = extract_quantity_from_clause(
            "第 3.2 条：单笔退款金额不超过 0.2 万元（即 2000 元）由客服系统自动审批。",
            dimension="currency",
            default_operator=Operator.LTE,
        )
        self.assertIsNotNone(q)
        assert q is not None
        self.assertEqual(q.value, 2000.0)
        self.assertEqual(q.operator, Operator.LTE)

    def test_prerequisite_clause_does_not_leak_operator_into_rate(self) -> None:
        q = extract_quantity_from_clause(
            "第 4.1 条：超过无理由退款期后提前解约，按剩余合同金额收取 5%（含税）违约金。",
            dimension="rate",
            default_operator=Operator.EQ,
        )
        self.assertIsNotNone(q)
        assert q is not None
        self.assertEqual(q.value, 5.0)
        self.assertEqual(q.operator, Operator.EQ)
        self.assertEqual(q.basis, "tax_inclusive")


if __name__ == "__main__":
    unittest.main()

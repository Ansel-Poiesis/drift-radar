"""Regression coverage for extracting and comparing rules outside the bundled concepts."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from drift_radar import smt_solver
from drift_radar.cache import IncrementalIRCache, compute_context_fingerprint, default_cache_db
from drift_radar.conditions import extract_text_conditions
from drift_radar.engine import DriftCompiler
from drift_radar.models import ConditionPredicate, ConflictType, Operator
from drift_radar.normalizer import extract_quantity_from_clause, normalize_operator
from drift_radar.smt_solver import check_conditions_overlap
from drift_radar.symbol_table import ProjectSymbolTable


class TestDomainValidation(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / ".driftradar.yaml").write_text(
            "version: 2\n"
            "concepts:\n"
            "  - key: delivery.timeout\n"
            "    label: 配送等待时间\n"
            "    dimension: duration\n"
            "    default_operator: '<='\n"
            "    csv_keys: [timeout]\n"
            "    text_keywords: [配送等待时间]\n",
            encoding="utf-8",
        )
        self.compiler = DriftCompiler(attach_patches=False)

    def compare(self, clause, row):
        (self.root / "policy.md").write_text(clause + "\n", encoding="utf-8")
        (self.root / "rules.csv").write_text(
            "metric,operator,value,unit,scope\ntimeout," + row + "\n", encoding="utf-8"
        )
        report = self.compiler.scan(self.root)
        self.assertEqual(report.warnings, [])
        self.assertEqual(len(report.invariants), 2)
        return report.findings

    def test_relational_symbols_and_longest_phrase(self):
        for text, op in [
            ("时长 < 12 秒", Operator.LT),
            ("门槛 > ¥500", Operator.GT),
            ("金额小于等于 5 元", Operator.LTE),
            ("金额不高于 5 元", Operator.LTE),
            ("时长大于等于 10 分钟", Operator.GTE),
            ("时长不小于 10 分钟", Operator.GTE),
            ("时长 <说明> 12 秒", Operator.EQ),
            ("报价 -> 500 元", Operator.EQ),
        ]:
            with self.subTest(text=text):
                self.assertEqual(normalize_operator(text), op)

    def test_strict_boundary_and_opposite_directions(self):
        self.assertEqual(self.compare("> 3 小时内为配送等待时间", "<=,180,分钟,global"), [])
        self.assertEqual(self.compare("配送等待时间 < 3 小时", "<,180,分钟,global"), [])
        boundary, = self.compare("配送等待时间 < 3 小时", "<=,180,分钟,global")
        self.assertEqual(boundary.conflict_type, ConflictType.VALUE_CONFLICT)
        self.assertIn("3 小时", boundary.witness_summary)
        opposite, = self.compare("配送等待时间 > 3 小时", "<=,180,分钟,global")
        self.assertEqual(opposite.conflict_type, ConflictType.POLARITY_CONFLICT)
        self.assertTrue(opposite.interval_disjoint)

    def test_whole_hours_convert_to_minutes_without_drift(self):
        self.assertEqual(self.compare("配送等待时间不超过 1 小时", "<=,60,分钟,global"), [])
        self.assertEqual(self.compare("配送等待时间不超过 8 小时", "<=,28800,秒,global"), [])

    def test_millisecond_difference_and_fallback_witness(self):
        for fallback in (False, True):
            with self.subTest(fallback=fallback):
                with patch.object(smt_solver, "Z3_AVAILABLE", smt_solver.Z3_AVAILABLE and not fallback):
                    self.assertEqual(self.compare("配送等待时间不超过 500 毫秒", "<=,0.5,秒,global"), [])
                    result, = self.compare("配送等待时间不超过 500 毫秒", "<=,501,ms,global")
                    self.assertIn("0.501 秒", result.title)
                    self.assertIn("0.5005 秒", result.witness_summary)
                    self.assertGreater(result.witness_value * 86400, 0.5)
                    self.assertLess(result.witness_value * 86400, 0.501)

    def test_range_upper_bound_one_millisecond_apart(self):
        for name, upper in (("a.md", 200), ("b.md", 201)):
            (self.root / name).write_text(f"配送等待时间 100 至 {upper} 毫秒。", encoding="utf-8")
        result, = self.compiler.scan(self.root).findings
        self.assertEqual(result.conflict_type, ConflictType.VALUE_CONFLICT)
        self.assertIn("0.201", result.title)

    def test_nested_tier_name_does_not_create_a_second_cohort(self):
        self.assertEqual(
            self.compare("私有化旗舰版配送等待时间不超过 2 小时", "<=,4,小时,tier=enterprise"), []
        )
        found, = self.compare("私有化旗舰版及旗舰版配送等待时间不超过 2 小时", "<=,4,小时,tier=enterprise")
        self.assertEqual(found.witness_context["customer_tier"], "enterprise")

    def test_custom_enum_labels_are_order_independent(self):
        a = ConditionPredicate(var="region", op="==", value="east_port")
        b = ConditionPredicate(var="region", op="==", value="west_port")
        for first, second in ((a, b), (b, a)):
            self.assertFalse(check_conditions_overlap([first], [second]).overlaps)
            self.assertTrue(check_conditions_overlap([first], [first]).overlaps)

    def test_monetary_scope_and_ceiling_are_separate(self):
        text = "合同金额满 1 万元时，单件赔偿不得超过 300 元。"
        guard, = extract_text_conditions(text)
        self.assertEqual((guard.var, guard.op, guard.value), ("order_amount", ">=", 10_000))
        quantity = extract_quantity_from_clause(text, "currency")
        self.assertEqual(quantity.value, 300)
        self.assertEqual(quantity.operator, Operator.LTE)
        bare = extract_quantity_from_clause("合同金额不超过 1 万元，分 3 次支付。", "currency")
        self.assertEqual(bare.value, 10_000)
        minutes = extract_quantity_from_clause("订单金额不超过 300 元时，拣货时限 15 分钟。", "currency")
        self.assertEqual(minutes.value, 300)
        self.assertIsNone(extract_quantity_from_clause("拣货时限 15 分钟。", "currency"))
        self.assertEqual(extract_quantity_from_clause("每件 15 分。", "currency").value, 0.15)

    def test_pre_revision_cache_cannot_hide_a_strict_operator(self):
        source = self.root / "policy.md"
        source.write_text("配送等待时间 < 3 小时。", encoding="utf-8")
        compiler = DriftCompiler(use_cache=True)
        symbols = ProjectSymbolTable.build([source], self.root)
        old = compute_context_fingerprint(self.root, symbols.fingerprint(), "2.3.0")
        cache = IncrementalIRCache(default_cache_db(self.root), old)
        try:
            _, meta = cache.get(source, source.name)
            cache.put(source.name, meta, [])
        finally:
            cache.close()
        first = compiler.scan(self.root)
        self.assertEqual(first.stats["cache_misses"], 1)
        self.assertEqual(first.invariants[0].quantity.operator, Operator.LT)
        second = compiler.scan(self.root)
        self.assertEqual(second.stats["cache_hits"], 1)
        self.assertEqual(first.invariants, second.invariants)

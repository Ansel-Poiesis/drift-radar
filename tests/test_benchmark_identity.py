"""Exercise benchmark scoring with altered copies of the built-in reports."""

import unittest
from unittest.mock import patch

from drift_radar import benchmark
from drift_radar.models import ConflictType


def rescore(scenario, alter):
    scan = benchmark.DriftCompiler.scan

    def altered_scan(compiler, root):
        report = scan(compiler, root)
        # A source can belong to several findings. Change only the intended pair.
        report.findings = [finding.model_copy(deep=True) for finding in report.findings]
        alter(report.findings)
        return report

    with patch.object(benchmark.DriftCompiler, "scan", altered_scan):
        result = scenario()
    return result.true_positives, result.false_positives, result.false_negatives


class TestBenchmarkIdentity(unittest.TestCase):
    def test_repeating_one_shop_rule_does_not_cover_the_other_two(self):
        def duplicate(rows):
            rows[:] = [rows[0]] * 3

        self.assertEqual(rescore(benchmark._run_scenario_open_discovery, duplicate), (1, 2, 2))

    def test_wrong_concept_counts_as_both_extra_and_missing(self):
        def rename(rows):
            rows[0].concept_key = "unrelated"

        self.assertEqual(rescore(benchmark._run_scenario_open_discovery, rename), (2, 1, 1))

    def test_wrong_conflict_type_cannot_match_by_file_pair(self):
        def misclassify(rows):
            rows[0].conflict_type = ConflictType.VERSION_DRIFT

        self.assertEqual(rescore(benchmark._run_scenario_open_discovery, misclassify), (2, 1, 1))

    def test_duplicate_vip_does_not_match_the_standard_row(self):
        def duplicate(rows):
            vip = next(row for row in rows if row.left.conditions[0].value == "vip")
            rows[:] = [vip, vip]

        self.assertEqual(rescore(benchmark._run_scenario_markdown_table_and_ranges, duplicate), (1, 1, 1))

    def test_missing_tier_cannot_match_by_line_number(self):
        def lose_tier(rows):
            rows[0].left.conditions = []

        self.assertEqual(rescore(benchmark._run_scenario_fintech_smt, lose_tier), (2, 1, 1))

    def test_wrong_location_cannot_match_by_concept_and_tier(self):
        def move(rows):
            rows[0].right.source.line_start += 1

        self.assertEqual(rescore(benchmark._run_scenario_markdown_table_and_ranges, move), (1, 1, 1))

    def test_order_and_side_reversal_preserve_same_file_tier_pair(self):
        def reverse(rows):
            rows.reverse()
            for row in rows:
                row.left, row.right = row.right, row.left

        self.assertEqual(rescore(benchmark._run_scenario_cross_concept_assertions, reverse), (2, 0, 0))

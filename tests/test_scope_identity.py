"""Named CSV rule scopes stay isolated in comparison, assertion checks and export."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from drift_radar.engine import DriftCompiler
from drift_radar.interop import build_invariants_manifest


class TestScopeIdentity(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def table(self, filename, *rows):
        (self.root / filename).write_text(
            "scope,metric,operator,value,unit,basis,condition\n" + "\n".join(rows) + "\n",
            encoding="utf-8",
        )

    def test_same_file_pair_can_disagree_in_two_scopes(self):
        self.table("a.csv", "north,refund_window,<=,7,天,calendar,", "south,refund_window,<=,20,天,calendar,")
        self.table("b.csv", "north,refund_window,<=,14,天,calendar,", "south,refund_window,<=,25,天,calendar,")
        report = DriftCompiler().scan(self.root)
        self.assertCountEqual(
            [(f.left.scope, f.right.scope) for f in report.findings],
            [("north", "north"), ("south", "south")],
        )
        manifest = build_invariants_manifest(report)
        self.assertEqual(manifest["schema_version"], "invariants.v1")
        for item in manifest["canonical_invariants"]:
            finding = next(f for f in report.findings if f.left.scope == item["scope"])
            self.assertEqual([c["finding_id"] for c in item["conflicts"]], [finding.id])
            self.assertEqual(item["witness_values"], [finding.witness_value])

    def test_aligned_scope_does_not_borrow_neighbors_conflict_or_witness(self):
        self.table("a.csv", "north,refund_window,<=,7,天,calendar,", "south,refund_window,<=,20,天,calendar,")
        self.table("b.csv", "north,refund_window,<=,14,天,calendar,", "south,refund_window,<=,20,天,calendar,")
        manifest = build_invariants_manifest(DriftCompiler().scan(self.root))
        entries = {e["scope"]: e for e in manifest["canonical_invariants"]}
        self.assertEqual(len(entries["north"]["conflicts"]), 1)
        self.assertEqual(entries["south"]["conflicts"], [])
        self.assertEqual(entries["south"]["witness_values"], [])

    def test_tier_inversion_requires_same_scope(self):
        for other, count in (("north", 1), ("south", 0)):
            with self.subTest(other=other):
                self.table(
                    "tiers.csv",
                    "north,refund_window,<=,7,天,calendar,tier=vip",
                    f"{other},refund_window,<=,30,天,calendar,tier=standard",
                )
                report = DriftCompiler().scan(self.root)
                self.assertEqual(len(report.invariants), 2)
                self.assertEqual([f.conflict_type.value for f in report.findings], ["invariant_violation"] * count)

    def test_cross_concept_assertion_requires_same_scope(self):
        (self.root / ".driftradar.yaml").write_text(
            "assertions:\n  - id: window\n    expr: 'refund.window_days <= subscription.renewal_notice_days'\n",
            encoding="utf-8",
        )
        for other, count in (("north", 1), ("south", 0)):
            with self.subTest(other=other):
                self.table(
                    "window.csv",
                    "north,refund_window,<=,20,天,calendar,",
                    f"{other},renewal_notice_days,>=,10,天,before,",
                )
                report = DriftCompiler().scan(self.root)
                self.assertEqual(len(report.invariants), 2)
                self.assertEqual([f.conflict_type.value for f in report.findings], ["invariant_violation"] * count)

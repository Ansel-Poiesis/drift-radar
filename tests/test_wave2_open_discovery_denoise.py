"""Wave 2 regression tests: open-discovery noise suppression, unit inference hardening & gpgsign safety."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from drift_radar.engine import DriftCompiler
from drift_radar.normalizer import extract_quantity_from_clause, infer_unit_from_identifier
from drift_radar.open_discovery import _infer_dimension_and_quantity


class TestWave2OpenDiscoveryDenoise(unittest.TestCase):
    def test_time_identifiers_never_infer_calendar_day(self) -> None:
        cases = [
            ("timeout", 60.0, "second"),
            ("request_timeout", 55.0, "second"),
            ("_TTL", 120, "second"),
            ("ttl_seconds", 300, "second"),
            ("cache_ttl_sec", 90, "second"),
            ("poll_interval", 15, "second"),
            ("retry_delay", 5, "second"),
            ("timeout_ms", 500, "second"),
            ("_MIN_VOICED_SEG_SECONDS", 0.6, "second"),
            ("session_timeout_minutes", 30, "minute"),
            ("cleanup_older_than_hours", 0.15, "calendar_day"),
        ]
        for ident, val, expected_unit in cases:
            with self.subTest(ident=ident):
                dim, qty = _infer_dimension_and_quantity(ident, val, "")
                self.assertEqual(dim, "duration")
                self.assertIsNotNone(qty)
                assert qty is not None
                self.assertEqual(qty.canonical_unit, expected_unit)
                if ident != "cleanup_older_than_hours":
                    self.assertNotIn("自然日", qty.display_compact())

        self.assertEqual(infer_unit_from_identifier("timeout", "", "duration"), "秒")
        self.assertEqual(infer_unit_from_identifier("ttl_seconds", "", "duration"), "秒")
        self.assertEqual(infer_unit_from_identifier("retry_delay", "", "duration"), "秒")
        self.assertEqual(infer_unit_from_identifier("poll_interval", "", "duration"), "秒")
        self.assertEqual(infer_unit_from_identifier("timeout_ms", "", "duration"), "ms")

    def test_dimensionless_thresholds_never_infer_cny(self) -> None:
        for ident, val in (
            ("abstain_threshold", 0.55),
            ("fallback_threshold", 0.35),
            ("rerank_abstain_threshold", 0.55),
            ("confidence_score", 0.8),
            ("bm25_alpha", 0.4),
            ("fusion_weight", 0.7),
        ):
            with self.subTest(ident=ident):
                dim, qty = _infer_dimension_and_quantity(ident, val, "")
                self.assertIsNotNone(qty)
                assert qty is not None
                self.assertNotEqual(dim, "currency")
                self.assertNotEqual(qty.canonical_unit, "cny")
                self.assertNotIn("元", qty.display_compact())

        # Genuine currency thresholds with money/shipping cue MUST remain currency
        dim, qty = _infer_dimension_and_quantity("FREE_SHIPPING_THRESHOLD_CNY", 99, "")
        self.assertEqual(dim, "currency")
        assert qty is not None
        self.assertEqual(qty.canonical_unit, "cny")

    def test_doc_open_discovery_filters_html_semver_delta_and_counts(self) -> None:
        # Semver 0.7 must not be parsed as 70%
        self.assertIsNone(extract_quantity_from_clause("0.7 的 supplement_mode=ratio 表示按等值比例补查", "rate"))
        self.assertIsNone(extract_quantity_from_clause("v0.7 增加等值比例补查", "rate"))
        # URL-encoded %2010% must not be parsed as 2010%
        self.assertIsNone(extract_quantity_from_clause("badge/Download-Windows%2010%2F11-245539", "rate"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text(
                '<img src="hero.svg" alt="Demo" width="100%">\n'
                '<a href="https://example.com"><img src="https://img.shields.io/badge/Windows%2010%2F11-blue"></a>\n'
                "0.7 的 supplement_mode=ratio 表示按等值比例补查。\n"
                "运行环境压至 2.48 GB（释放 8.20 GB，-76.8%）。\n"
                "本轮 183 项自动测试通过，队列 502 条历史任务。\n",
                encoding="utf-8",
            )
            (root / "CHANGELOG.md").write_text(
                '<img src="dark.png" alt="Demo" width="100%">\n'
                "0.7 增加等值比例补查，保持 100% 契约一致。\n"
                "同步 53 个变更文件，核对 SHA256，53 个正式 VF 组可加载。\n"
                "WebView2 复用配置 20 次的 P95 为 717 ms。\n",
                encoding="utf-8",
            )
            (root / "mod_a.py").write_text(
                "timeout = 55.0\nretries: int = 2\n",
                encoding="utf-8",
            )
            (root / "mod_b.py").write_text(
                "ttl_seconds: int = 300\nattempts: int = 3\n",
                encoding="utf-8",
            )

            report = DriftCompiler(open_discovery=True).scan(root)
            self.assertEqual(report.invariants, [], f"Unexpected noise claims: {[i.concept_key for i in report.invariants]}")
            self.assertEqual(report.findings, [], f"Unexpected false-positive findings: {[f.title for f in report.findings]}")


if __name__ == "__main__":
    unittest.main()

"""Comprehensive DriftRadar v3.0 unit & integration tests for Track A1:
  - Compound dimensional algebra (throughput, data_size SI/IEC, bps/‰, periodic currency, open/half-open intervals)
  - Full boolean `condition_expr` JSON AST (OR, De Morgan else, `not is_enterprise`, Chinese negation)
  - Semantic extractors 2.0 (word boundaries, bounded constant folding, language constructors, Pydantic/Annotated/Zod/SQL/OpenAPI/Excel/Markdown/YAML)
  - Credential redaction iron rule (P0-2)
  - Open Discovery 2.0 (AST filtering, path/telemetry exclusion, complete-linkage anti-snowball, cache helper)
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from drift_radar.concepts import ConceptRegistry, ConceptSpec
from drift_radar.conditions import (
    extract_text_conditions,
    flatten_condition_expr,
    make_and_expr,
    make_atom_expr,
    make_not_expr,
    make_or_expr,
)
from drift_radar.engine import DriftCompiler
from drift_radar.extractors.code_ast import CodeASTExtractor
from drift_radar.extractors.doc_policy import DocPolicyExtractor
from drift_radar.extractors.openapi_env import EnvConfigExtractor, OpenAPIExtractor
from drift_radar.extractors.polyglot_ast import GoCodeExtractor, JavaCodeExtractor
from drift_radar.extractors.prompt_rules import PromptRulesExtractor
from drift_radar.extractors.sql_schema import SQLSchemaExtractor, fold_sql_migrations
from drift_radar.extractors.table_excel import TableExcelExtractor
from drift_radar.extractors.ts_js import TypeScriptCodeExtractor

try:
    import tree_sitter  # type: ignore[import-not-found]
    import tree_sitter_go  # type: ignore[import-not-found]
    import tree_sitter_java  # type: ignore[import-not-found]
    import tree_sitter_typescript  # type: ignore[import-not-found]

    _HAS_TREE_SITTER = True
except ImportError:
    _HAS_TREE_SITTER = False
from drift_radar.models import ConditionPredicate, MediumType, Operator
from drift_radar.normalizer import (
    extract_quantity_from_clause,
    normalize_currency,
    normalize_data_size,
    normalize_duration,
    normalize_rate,
    normalize_throughput,
)
from drift_radar.open_discovery import (
    OpenCandidate,
    cluster_open_candidates,
    extract_open_candidates_for_file,
    is_excluded_open_discovery_path,
)
from drift_radar.symbol_table import ProjectSymbolTable, eval_text_const_expr


class TestV30DimensionsAndIntervals(unittest.TestCase):
    def test_throughput_qps_rpm_rph_rpd_and_zh_units(self) -> None:
        q_qps = normalize_throughput(100, "qps", operator=Operator.LTE)
        q_rpm = normalize_throughput(6000, "rpm", operator=Operator.LTE)
        q_rph = normalize_throughput(3600, "rph", operator=Operator.LTE)
        q_rpd = normalize_throughput(86400, "rpd", operator=Operator.LTE)
        self.assertEqual(q_qps.dimension, "throughput")
        self.assertEqual(q_qps.canonical_unit, "req_per_sec")
        self.assertEqual(q_qps.comparable_value, 100.0)
        self.assertEqual(q_rpm.comparable_value, 100.0)
        self.assertEqual(q_rph.comparable_value, 1.0)
        self.assertEqual(q_rpd.comparable_value, 1.0)

        # 100 次/秒 (100.0) vs 100 次/分钟 (1.666667): 60x difference exposed even via count dimension
        q_zh_s = extract_quantity_from_clause("接口限流不超过 100 次/秒", "count", Operator.LTE)
        q_zh_m = extract_quantity_from_clause("接口限流不超过 100 次/分钟", "count", Operator.LTE)
        self.assertIsNotNone(q_zh_s)
        self.assertIsNotNone(q_zh_m)
        assert q_zh_s is not None and q_zh_m is not None
        self.assertEqual(q_zh_s.dimension, "throughput")
        self.assertEqual(q_zh_m.dimension, "throughput")
        self.assertAlmostEqual(q_zh_s.comparable_value or 0.0, 100.0, places=4)
        self.assertAlmostEqual(q_zh_m.comparable_value or 0.0, 100.0 / 60.0, places=4)

        # Byte bandwidth MB/s vs KB/s
        q_mbs = extract_quantity_from_clause("带宽上限 100 MB/s", "throughput", Operator.LTE)
        q_kbs = extract_quantity_from_clause("带宽上限 100 KB/s", "throughput", Operator.LTE)
        self.assertIsNotNone(q_mbs)
        self.assertIsNotNone(q_kbs)
        assert q_mbs is not None and q_kbs is not None
        self.assertEqual(q_mbs.comparable_value, 100_000_000.0)
        self.assertEqual(q_kbs.comparable_value, 100_000.0)

        # End-to-end: 100 qps == 6000 rpm -> 0 FP; 100 次/秒 vs 100 次/分钟 -> 1 conflict
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".driftradar.yaml").write_text(
                "concepts:\n"
                "  - key: api.rate_limit\n"
                "    label: 接口限流\n"
                "    dimension: throughput\n"
                "    default_operator: '<='\n"
                "    code_aliases: [api_rate_limit, max_api_rate]\n"
                "    text_keywords: [接口限流, rate limit]\n",
                encoding="utf-8",
            )
            (root / "policy.md").write_text("接口限流不超过 6000 rpm。\n", encoding="utf-8")
            (root / "gateway.py").write_text("API_RATE_LIMIT_QPS = 100\n", encoding="utf-8")
            rep_eq = DriftCompiler().scan(root)
            self.assertEqual(rep_eq.findings, [])

            (root / "policy.md").write_text("接口限流不超过 100 次/分钟。\n", encoding="utf-8")
            rep_diff = DriftCompiler().scan(root)
            self.assertEqual(len(rep_diff.findings), 1)

    def test_data_size_si_vs_iec_bytes(self) -> None:
        q_10mb = normalize_data_size(10, "MB", operator=Operator.LTE)
        q_10000kb = normalize_data_size(10000, "KB", operator=Operator.LTE)
        q_10mib = normalize_data_size(10, "MiB", operator=Operator.LTE)
        q_1gib = normalize_data_size(1, "GiB", operator=Operator.LTE)
        q_1024mib = normalize_data_size(1024, "MiB", operator=Operator.LTE)

        self.assertEqual(q_10mb.dimension, "data_size")
        self.assertEqual(q_10mb.canonical_unit, "byte")
        self.assertEqual(q_10mb.comparable_value, 10_000_000.0)
        self.assertEqual(q_10000kb.comparable_value, 10_000_000.0)
        self.assertEqual(q_10mib.comparable_value, 10_485_760.0)
        self.assertEqual(q_1gib.comparable_value, q_1024mib.comparable_value)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".driftradar.yaml").write_text(
                "concepts:\n"
                "  - key: upload.max_size\n"
                "    label: 上传文件大小上限\n"
                "    dimension: data_size\n"
                "    default_operator: '<='\n"
                "    code_aliases: [max_upload_size]\n"
                "    text_keywords: [上传文件大小, max upload]\n",
                encoding="utf-8",
            )
            (root / "policy.md").write_text("上传文件大小不超过 10 MB。\n", encoding="utf-8")
            (root / "upload.py").write_text("MAX_UPLOAD_SIZE_KB = 10000\n", encoding="utf-8")
            self.assertEqual(DriftCompiler().scan(root).findings, [])

            (root / "upload.py").write_text("MAX_UPLOAD_SIZE_MIB = 10\n", encoding="utf-8")
            rep_iec = DriftCompiler().scan(root)
            self.assertEqual(len(rep_iec.findings), 1)

    def test_rate_bps_permille_percent_and_decimal_equivalence(self) -> None:
        q_bps = extract_quantity_from_clause("手续费率为 50 bps", "rate", Operator.EQ)
        q_pm = extract_quantity_from_clause("手续费率为 5‰", "rate", Operator.EQ)
        q_pct = extract_quantity_from_clause("手续费率为 0.5%", "rate", Operator.EQ)
        q_dec = normalize_rate(0.005, "", operator=Operator.EQ)
        q_zh_pm = extract_quantity_from_clause("手续费为千分之 5", "rate", Operator.EQ)
        q_zh_bps = extract_quantity_from_clause("手续费为万分之 50", "rate", Operator.EQ)

        for q in (q_bps, q_pm, q_pct, q_dec, q_zh_pm, q_zh_bps):
            self.assertIsNotNone(q)
            assert q is not None
            self.assertEqual(q.canonical_unit, "percent")
            self.assertAlmostEqual(q.comparable_value or 0.0, 0.5, places=6)

    def test_periodic_currency_and_duration_equivalences(self) -> None:
        q_50m = extract_quantity_from_clause("月费上限 $50/month", "currency", Operator.LTE)
        q_600y = extract_quantity_from_clause("年费上限 $600/year", "currency", Operator.LTE)
        self.assertIsNotNone(q_50m)
        self.assertIsNotNone(q_600y)
        assert q_50m is not None and q_600y is not None
        self.assertEqual(q_50m.canonical_unit, "usd")
        self.assertEqual(q_600y.canonical_unit, "usd")
        self.assertEqual(q_50m.comparable_value, q_600y.comparable_value)

        q_12m = extract_quantity_from_clause("12 months", "duration", Operator.LTE)
        q_1y = extract_quantity_from_clause("1 year", "duration", Operator.LTE)
        self.assertIsNotNone(q_12m)
        self.assertIsNotNone(q_1y)
        assert q_12m is not None and q_1y is not None
        self.assertEqual(q_12m.comparable_value, q_1y.comparable_value)
        # 1 month remains 30 days
        self.assertEqual(normalize_duration(1, "个月").value, 30.0)

        q_14d = extract_quantity_from_clause("14 days", "duration", Operator.LTE)
        q_2w = extract_quantity_from_clause("2 weeks", "duration", Operator.LTE)
        assert q_14d is not None and q_2w is not None
        self.assertEqual(q_14d.comparable_value, q_2w.comparable_value)

        q_12w = extract_quantity_from_clause("上限 ¥12万", "currency", Operator.LTE)
        q_120k = extract_quantity_from_clause("limit 120000 CNY", "currency", Operator.LTE)
        assert q_12w is not None and q_120k is not None
        self.assertEqual(q_12w.canonical_unit, "cny")
        self.assertEqual(q_120k.canonical_unit, "cny")
        self.assertEqual(q_12w.comparable_value, 120000.0)
        self.assertEqual(q_120k.comparable_value, 120000.0)

    def test_half_open_and_open_interval_parsing(self) -> None:
        q1 = extract_quantity_from_clause("金额区间 [0, 100) 元", "currency")
        self.assertIsNotNone(q1)
        assert q1 is not None
        self.assertEqual(q1.operator, Operator.BETWEEN)
        self.assertEqual(q1.value, 0.0)
        self.assertEqual(q1.upper_value, 100.0)
        self.assertTrue(q1.lower_inclusive)
        self.assertFalse(q1.upper_inclusive)
        self.assertIn("[0 ~ 100)", q1.display_compact())

        q2 = extract_quantity_from_clause("窗口期 (7, 30] 天", "duration")
        self.assertIsNotNone(q2)
        assert q2 is not None
        self.assertEqual(q2.operator, Operator.BETWEEN)
        self.assertEqual(q2.value, 7.0)
        self.assertEqual(q2.upper_value, 30.0)
        self.assertFalse(q2.lower_inclusive)
        self.assertTrue(q2.upper_inclusive)
        self.assertIn("(7 ~ 30]", q2.display_compact())

        q3 = extract_quantity_from_clause("分值区间 [0, 100)", "score")
        self.assertIsNotNone(q3)
        assert q3 is not None
        self.assertTrue(q3.lower_inclusive)
        self.assertFalse(q3.upper_inclusive)


class TestV30BooleanConditionsAndNegation(unittest.TestCase):
    def test_condition_expr_or_branch_python_and_ts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            py_f = root / "billing.py"
            py_f.write_text(
                "def check(tier, days_since_purchase):\n"
                "    if tier == 'vip' or tier == 'enterprise':\n"
                "        return days_since_purchase <= 30\n"
                "    if tier == 'standard':\n"
                "        return days_since_purchase <= 7\n",
                encoding="utf-8",
            )
            invs = CodeASTExtractor().extract(py_f, root, ConceptRegistry())
            or_inv = next(i for i in invs if i.quantity.value == 30.0)
            self.assertIsNotNone(or_inv.condition_expr)
            assert or_inv.condition_expr is not None
            self.assertEqual(or_inv.condition_expr["op"], "or")
            self.assertEqual(len(or_inv.condition_expr["args"]), 2)
            self.assertTrue(any(c.op == "in" and set(c.value) == {"vip", "enterprise"} for c in or_inv.conditions))
            self.assertEqual(DriftCompiler().scan(py_f).findings, [])

            if _HAS_TREE_SITTER:
                ts_f = root / "billing.ts"
                ts_f.write_text(
                    "export function check(tier: string, daysSincePurchase: number) {\n"
                    "  if (tier === 'vip' || tier === 'enterprise') {\n"
                    "    return daysSincePurchase <= 30;\n"
                    "  }\n"
                    "  if (tier === 'standard') {\n"
                    "    return daysSincePurchase <= 7;\n"
                    "  }\n"
                    "  return false;\n"
                    "}\n",
                    encoding="utf-8",
                )
                ts_invs = TypeScriptCodeExtractor().extract(ts_f, root, ConceptRegistry())
                ts_or = next(i for i in ts_invs if i.quantity.value == 30.0)
                self.assertIsNotNone(ts_or.condition_expr)
                assert ts_or.condition_expr is not None
                self.assertEqual(ts_or.condition_expr["op"], "or")
                self.assertEqual(DriftCompiler().scan(ts_f).findings, [])

    def test_condition_expr_demorgan_else_complement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            py_f = root / "billing.py"
            py_f.write_text(
                "def check(region, tier, days_since_purchase):\n"
                "    if region == 'eu' and tier == 'vip':\n"
                "        return days_since_purchase <= 30\n"
                "    else:\n"
                "        return days_since_purchase <= 14\n",
                encoding="utf-8",
            )
            invs = CodeASTExtractor().extract(py_f, root, ConceptRegistry())
            else_inv = next(i for i in invs if i.quantity.value == 14.0)
            self.assertIsNotNone(else_inv.condition_expr)
            assert else_inv.condition_expr is not None
            self.assertEqual(else_inv.condition_expr["op"], "not")
            self.assertEqual(else_inv.condition_expr["arg"]["op"], "and")
            self.assertEqual(len(else_inv.condition_expr["arg"]["args"]), 2)
            # Disjoint from `region=='eu' and tier=='vip'` -> 0 FP!
            self.assertEqual(DriftCompiler().scan(py_f).findings, [])

    def test_negation_is_enterprise_and_chinese_non_vip(self) -> None:
        # 1. Chinese "非 VIP 客户" & "除 VIP 外" & English "non-VIP"
        c1 = extract_text_conditions("非 VIP 客户全额退款申请窗口期不超过 7 天。")
        self.assertEqual(len(c1), 1)
        self.assertEqual((c1[0].var, c1[0].op, c1[0].value), ("customer_tier", "!=", "vip"))

        c2 = extract_text_conditions("除 VIP 外，所有客户全额退款申请窗口期不超过 7 天。")
        self.assertEqual(len(c2), 1)
        self.assertEqual((c2[0].var, c2[0].op, c2[0].value), ("customer_tier", "!=", "vip"))

        c3 = extract_text_conditions("Non-VIP customers get up to 7 days full refund window.")
        self.assertEqual(len(c3), 1)
        self.assertEqual((c3[0].var, c3[0].op, c3[0].value), ("customer_tier", "!=", "vip"))

        # 2. Python `not is_enterprise` + prose `非 VIP 客户` end-to-end 0 FP
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ent.py").write_text(
                "def g(tier, is_enterprise, days_since_purchase):\n"
                "    if tier == 'enterprise':\n"
                "        return days_since_purchase <= 30\n"
                "    if not is_enterprise:\n"
                "        return days_since_purchase <= 7\n",
                encoding="utf-8",
            )
            self.assertEqual(DriftCompiler().scan(root / "ent.py").findings, [])

            (root / "policy.md").write_text(
                "- VIP 客户全额退款申请窗口期不超过 30 天。\n"
                "- 非 VIP 客户全额退款申请窗口期不超过 7 天。\n",
                encoding="utf-8",
            )
            self.assertEqual(DriftCompiler().scan(root / "policy.md").findings, [])

    def test_condition_expr_algebra_helpers(self) -> None:
        a = make_atom_expr(ConditionPredicate(var="region", op="==", value="eu"))
        b = make_atom_expr(ConditionPredicate(var="customer_tier", op="==", value="vip"))
        conj = make_and_expr([a, b])
        neg_conj = make_not_expr(conj)
        self.assertEqual(neg_conj, {"op": "not", "arg": {"op": "and", "args": [a, b]}})
        # Double negation collapses cleanly
        self.assertEqual(make_not_expr(neg_conj), conj)
        # Negated same-var OR collapses to not_in
        or_expr = make_or_expr([
            make_atom_expr(ConditionPredicate(var="customer_tier", op="==", value="vip")),
            make_atom_expr(ConditionPredicate(var="customer_tier", op="==", value="enterprise")),
        ])
        flat_not_or = flatten_condition_expr(make_not_expr(or_expr))
        self.assertEqual(len(flat_not_or), 1)
        self.assertEqual(flat_not_or[0].op, "not_in")
        self.assertEqual(flat_not_or[0].value, ["enterprise", "vip"])


class TestV30ConceptsAndSymbolFolding(unittest.TestCase):
    def test_concepts_ascii_word_boundary_blocks_sla_substrings(self) -> None:
        reg = ConceptRegistry()
        # Substrings "slanting", "translated", "display", "slash" must NOT hit SLA
        self.assertIsNone(reg.match_text_clause("Custom broad, heavy, slightly forward-slanting brush stroke 85%"))
        self.assertIsNone(reg.match_text_clause("Chinese seal translated into Latin letterforms occupying 80%"))
        self.assertIsNone(reg.match_text_clause("Display brightness 90% with slash separator"))
        # Real SLA clauses (including mixed CJK+ASCII) MUST still match
        self.assertEqual(reg.match_text_clause("独立部署提供 99.9% SLA 保障").key, "sla.uptime_target")
        self.assertEqual(reg.match_text_clause("SLA目标不低于 99.95%").key, "sla.uptime_target")

        # Short custom ASCII keywords (`ttl`, `qps`, `fee`, `cap`) obey boundaries too
        custom = ConceptRegistry([
            ConceptSpec(key="cache.ttl", label="TTL", dimension="duration", text_keywords=("ttl",)),
            ConceptSpec(key="order.fee", label="Fee", dimension="currency", text_keywords=("fee",)),
            ConceptSpec(key="loan.cap", label="Cap", dimension="currency", text_keywords=("cap",)),
        ])
        self.assertIsNone(custom.match_text_clause("a little coffee capital 100"))
        self.assertEqual(custom.match_text_clause("TTL上限 60 秒").key, "cache.ttl")

    def test_symbol_table_arithmetic_folding_cycle_and_depth_guard(self) -> None:
        self.assertEqual(eval_text_const_expr("7 * 24 * 3600")[0], 604800)
        self.assertEqual(eval_text_const_expr("2_000 * 100")[0], 200000)
        self.assertEqual(eval_text_const_expr("10_000 / 2")[0], 5000.0)
        self.assertEqual(eval_text_const_expr("14 * 24 * time.Hour", lang="go"), (14.0, "天"))
        self.assertEqual(eval_text_const_expr("Duration.ofDays(14)", lang="java"), (14.0, "天"))
        self.assertEqual(eval_text_const_expr("BigDecimal.valueOf(0.05)", lang="java"), (0.05, None))

        # Cycle safety (`A = B + 1`, `B = A + 1`) and depth > 8 guard
        cyclic = {"A": "B + 1", "B": "A + 1"}
        self.assertEqual(eval_text_const_expr("A", lambda k: cyclic.get(k))[0], None)

        deep = {"C0": "1"}
        for i in range(1, 15):
            deep[f"C{i}"] = f"C{i - 1} + 1"
        self.assertEqual(eval_text_const_expr("C12", lambda k: deep.get(k), max_depth=8)[0], None)
        self.assertEqual(eval_text_const_expr("C3", lambda k: deep.get(k), max_depth=8)[0], 4)

    def test_python_constructors_timedelta_decimal_intenum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            py_f = root / "billing.py"
            py_f.write_text(
                "from decimal import Decimal\n"
                "from datetime import timedelta\n"
                "from enum import IntEnum\n"
                "BASE_DAYS = 7\n"
                "MAX_REFUND_WINDOW_DAYS = BASE_DAYS * 2\n"
                "AUTO_APPROVE_REFUND_LIMIT = 2_000 * 2\n"
                "CANCELLATION_FEE_RATE = Decimal('0.05')\n"
                "REFUND_PERIOD_DAYS = timedelta(days=30)\n"
                "class RenewalConfig(IntEnum):\n"
                "    RENEWAL_NOTICE_DAYS = 15\n",
                encoding="utf-8",
            )
            invs = CodeASTExtractor().extract(py_f, root, ConceptRegistry())
            by_sym = {i.source.symbol: i for i in invs}
            self.assertEqual(by_sym["MAX_REFUND_WINDOW_DAYS"].quantity.value, 14.0)
            self.assertEqual(by_sym["AUTO_APPROVE_REFUND_LIMIT"].quantity.value, 4000.0)
            self.assertEqual(by_sym["CANCELLATION_FEE_RATE"].quantity.value, 5.0)
            self.assertEqual(by_sym["REFUND_PERIOD_DAYS"].quantity.value, 30.0)
            self.assertEqual(by_sym["RenewalConfig.RENEWAL_NOTICE_DAYS"].quantity.value, 15.0)


class TestV30ExtractorsCoverage(unittest.TestCase):
    def test_python_annotated_conint_condecimal_dataclass_and_spans(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = (
                "from typing import Annotated\n"
                "from dataclasses import dataclass, field\n"
                "from pydantic import BaseModel, Field, conint, condecimal\n\n"
                "class RefundRequest(BaseModel):\n"
                "    refund_window_days: Annotated[int, Field(ge=1, le=30)]\n"
                "    amount_cny: conint(ge=100, le=5000)\n"
                "    cancellation_fee_rate: condecimal(ge=0.01, le=0.2)\n\n"
                "@dataclass\n"
                "class NoticePolicy:\n"
                "    renewal_notice_days: int = field(default=14)\n"
            )
            py_f = root / "models_req.py"
            py_f.write_text(src, encoding="utf-8")

            invs = CodeASTExtractor().extract(py_f, root, ConceptRegistry())
            by_key = {i.concept_key: i for i in invs}
            self.assertEqual(by_key["refund.window_days"].quantity.operator, Operator.BETWEEN)
            self.assertEqual(by_key["refund.window_days"].quantity.value, 1.0)
            self.assertEqual(by_key["refund.window_days"].quantity.upper_value, 30.0)
            self.assertEqual(by_key["refund.auto_approve_limit"].quantity.operator, Operator.BETWEEN)
            self.assertEqual(by_key["refund.auto_approve_limit"].quantity.value, 100.0)
            self.assertEqual(by_key["refund.auto_approve_limit"].quantity.upper_value, 5000.0)
            self.assertEqual(by_key["refund.cancellation_fee_rate"].quantity.operator, Operator.BETWEEN)
            self.assertEqual(by_key["subscription.renewal_notice_days"].quantity.value, 14.0)

            # Every extracted invariant records a valid exact character span
            for inv in invs:
                self.assertIsNotNone(inv.source.span)
                assert inv.source.span is not None
                s, e = inv.source.span
                self.assertGreater(e, s)
                self.assertIn(inv.source.symbol.split(" ")[0].split(".")[-1], src[s:e])

            # Single valid Pydantic model produces ZERO intra-file POLARITY_CONFLICT FP
            self.assertEqual(DriftCompiler().scan(py_f).findings, [])

    def test_python_chained_comparison_range(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            py_f = root / "guard.py"
            py_f.write_text(
                "def ok(refund_window_days: int) -> bool:\n"
                "    return 1 <= refund_window_days < 30\n",
                encoding="utf-8",
            )
            invs = CodeASTExtractor().extract(py_f, root, ConceptRegistry())
            self.assertEqual(len(invs), 1)
            q = invs[0].quantity
            self.assertEqual(q.operator, Operator.BETWEEN)
            self.assertEqual(q.value, 1.0)
            self.assertEqual(q.upper_value, 30.0)
            self.assertTrue(q.lower_inclusive)
            self.assertFalse(q.upper_inclusive)
            self.assertIsNotNone(invs[0].source.span)

    @unittest.skipUnless(_HAS_TREE_SITTER, "requires tree-sitter-typescript")
    def test_ts_as_const_satisfies_enum_and_folding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "constants.ts").write_text(
                "export const MAX_REFUND_WINDOW_DAYS = 14 as const;\n"
                "export const BASE = 7;\n"
                "export const REFUND_WINDOW_DAYS = BASE * 2;\n"
                "export const AUTO_APPROVE_REFUND_LIMIT = 3000 satisfies number;\n"
                "export enum NoticeEnum {\n"
                "  RENEWAL_NOTICE_DAYS = 15,\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "consumer.ts").write_text(
                "import { MAX_REFUND_WINDOW_DAYS } from './constants';\n"
                "export function ok(daysSincePurchase: number) {\n"
                "  return daysSincePurchase <= MAX_REFUND_WINDOW_DAYS;\n"
                "}\n",
                encoding="utf-8",
            )
            rep = DriftCompiler().scan(root)
            c_invs = {i.source.symbol: i for i in rep.invariants if i.source.path == "constants.ts"}
            self.assertEqual(c_invs["MAX_REFUND_WINDOW_DAYS"].quantity.value, 14.0)
            self.assertEqual(c_invs["REFUND_WINDOW_DAYS"].quantity.value, 14.0)
            self.assertEqual(c_invs["AUTO_APPROVE_REFUND_LIMIT"].quantity.value, 3000.0)
            self.assertEqual(c_invs["NoticeEnum.RENEWAL_NOTICE_DAYS"].quantity.value, 15.0)
            cons_invs = [i for i in rep.invariants if i.source.path == "consumer.ts"]
            self.assertEqual(len(cons_invs), 1)
            self.assertEqual(cons_invs[0].quantity.value, 14.0)
            self.assertIsNotNone(cons_invs[0].source.span)

    @unittest.skipUnless(_HAS_TREE_SITTER, "requires tree-sitter-typescript")
    def test_ts_zod_top_level_and_nested_dual_bounds_and_coerce(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ts_f = root / "schemas.ts"
            ts_f.write_text(
                "import { z } from 'zod';\n"
                "export const refundWindowDaysSchema = z.number().min(1).max(30);\n"
                "export const nested = z.object({\n"
                "  autoApproveRefundLimit: z.coerce.number().min(100).max(5000),\n"
                "  renewalNoticeDays: z.number()\n"
                "    .min(3)\n"
                "    .max(30),\n"
                "});\n",
                encoding="utf-8",
            )
            invs = TypeScriptCodeExtractor().extract(ts_f, root, ConceptRegistry())
            by_key = {i.concept_key: i for i in invs}
            self.assertEqual(by_key["refund.window_days"].quantity.operator, Operator.BETWEEN)
            self.assertEqual(by_key["refund.window_days"].quantity.value, 1.0)
            self.assertEqual(by_key["refund.window_days"].quantity.upper_value, 30.0)
            self.assertEqual(by_key["refund.auto_approve_limit"].quantity.operator, Operator.BETWEEN)
            self.assertEqual(by_key["refund.auto_approve_limit"].quantity.value, 100.0)
            self.assertEqual(by_key["refund.auto_approve_limit"].quantity.upper_value, 5000.0)
            self.assertEqual(by_key["subscription.renewal_notice_days"].quantity.operator, Operator.BETWEEN)
            self.assertTrue(all(i.source.span is not None for i in invs))
            self.assertEqual(DriftCompiler().scan(ts_f).findings, [])

    @unittest.skipUnless(_HAS_TREE_SITTER, "requires tree-sitter-go")
    def test_go_time_hour_and_cross_file_symbol_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f1 = root / "constants.go"
            f2 = root / "service.go"
            f1.write_text(
                "package billing\n"
                "import \"time\"\n"
                "const MaxRefundWindowDays = 14 * 24 * time.Hour\n",
                encoding="utf-8",
            )
            f2.write_text(
                "package billing\n"
                "func CanRefund(daysSincePurchase int) bool {\n"
                "    return daysSincePurchase <= MaxRefundWindowDays\n"
                "}\n",
                encoding="utf-8",
            )
            sym = ProjectSymbolTable.build([f1, f2], root)
            reg = ConceptRegistry()
            invs_c = GoCodeExtractor().extract(f1, root, reg, symbol_table=sym)
            invs_s = GoCodeExtractor().extract(f2, root, reg, symbol_table=sym)
            self.assertEqual(len(invs_c), 1)
            self.assertEqual(invs_c[0].quantity.comparable_value, 14.0)
            self.assertEqual(len(invs_s), 1)
            self.assertEqual(invs_s[0].quantity.comparable_value, 14.0)
            self.assertIn("constants.go", invs_s[0].notes or "")

    @unittest.skipUnless(_HAS_TREE_SITTER, "requires tree-sitter-java")
    def test_java_duration_bigdecimal_and_cross_file_symbol_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f1 = root / "Constants.java"
            f2 = root / "Service.java"
            f1.write_text(
                "import java.time.Duration;\n"
                "import java.math.BigDecimal;\n"
                "public class Constants {\n"
                "    public static final Duration MAX_REFUND_WINDOW_DAYS = Duration.ofDays(14);\n"
                "    public static final BigDecimal CANCELLATION_FEE_RATE = BigDecimal.valueOf(0.05);\n"
                "}\n",
                encoding="utf-8",
            )
            f2.write_text(
                "public class Service {\n"
                "    @Min(1)\n"
                "    @Max(30)\n"
                "    private int renewalNoticeDays;\n"
                "    boolean ok(int daysSincePurchase) {\n"
                "        return daysSincePurchase <= Constants.MAX_REFUND_WINDOW_DAYS;\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            sym = ProjectSymbolTable.build([f1, f2], root)
            reg = ConceptRegistry()
            invs_c = JavaCodeExtractor().extract(f1, root, reg, symbol_table=sym)
            invs_s = JavaCodeExtractor().extract(f2, root, reg, symbol_table=sym)
            by_k_c = {i.concept_key: i for i in invs_c}
            self.assertEqual(by_k_c["refund.window_days"].quantity.comparable_value, 14.0)
            self.assertEqual(by_k_c["refund.cancellation_fee_rate"].quantity.value, 5.0)
            by_k_s = {i.concept_key: i for i in invs_s}
            self.assertEqual(by_k_s["refund.window_days"].quantity.comparable_value, 14.0)
            self.assertEqual(by_k_s["subscription.renewal_notice_days"].quantity.operator, Operator.BETWEEN)
            self.assertEqual(by_k_s["subscription.renewal_notice_days"].quantity.value, 1.0)
            self.assertEqual(by_k_s["subscription.renewal_notice_days"].quantity.upper_value, 30.0)

    def test_sql_check_dual_bound_between_implication_and_case_when(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sql_f = root / "schema.sql"
            sql_f.write_text(
                "CREATE TABLE refunds (\n"
                "  id INT PRIMARY KEY,\n"
                "  customer_tier TEXT,\n"
                "  amount_cny NUMERIC CHECK (amount_cny >= 100 AND amount_cny <= 5000),\n"
                "  renewal_notice_days INT CHECK (renewal_notice_days BETWEEN 3 AND 30),\n"
                "  refund_window_days INT,\n"
                "  CONSTRAINT vip_rule CHECK (customer_tier != 'vip' OR refund_window_days <= 30)\n"
                ");\n"
                "CREATE TABLE tiers (\n"
                "  customer_tier TEXT,\n"
                "  cancellation_fee_rate NUMERIC,\n"
                "  CHECK (CASE WHEN customer_tier = 'vip' THEN cancellation_fee_rate <= 0.03 ELSE cancellation_fee_rate <= 0.08 END)\n"
                ");\n",
                encoding="utf-8",
            )
            invs = SQLSchemaExtractor().extract(sql_f, root, ConceptRegistry())
            amt = next(i for i in invs if i.concept_key == "refund.auto_approve_limit")
            self.assertEqual(amt.quantity.operator, Operator.BETWEEN)
            self.assertEqual(amt.quantity.value, 100.0)
            self.assertEqual(amt.quantity.upper_value, 5000.0)

            notice = next(i for i in invs if i.concept_key == "subscription.renewal_notice_days")
            self.assertEqual(notice.quantity.operator, Operator.BETWEEN)
            self.assertEqual(notice.quantity.value, 3.0)
            self.assertEqual(notice.quantity.upper_value, 30.0)

            vip_win = next(i for i in invs if i.concept_key == "refund.window_days")
            self.assertEqual(vip_win.quantity.value, 30.0)
            self.assertTrue(any(c.var == "customer_tier" and c.op == "==" and c.value == "vip" for c in vip_win.conditions))

            fees = [i for i in invs if i.concept_key == "refund.cancellation_fee_rate"]
            self.assertEqual(len(fees), 2)
            # All constraints internally consistent -> ZERO FP!
            self.assertEqual(DriftCompiler().scan(sql_f).findings, [])

    def test_sql_alter_table_and_migration_sequence_folding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mig = root / "migrations"
            mig.mkdir()
            m1 = mig / "0001_init.sql"
            m2 = mig / "0002_tighten.sql"
            m1.write_text(
                "CREATE TABLE refunds (\n"
                "  refund_window_days INT,\n"
                "  amount_cny NUMERIC,\n"
                "  CONSTRAINT chk_window CHECK (refund_window_days <= 30),\n"
                "  CONSTRAINT chk_amount CHECK (amount_cny <= 5000)\n"
                ");\n",
                encoding="utf-8",
            )
            m2.write_text(
                "ALTER TABLE refunds DROP CONSTRAINT chk_window;\n"
                "ALTER TABLE refunds ADD CONSTRAINT chk_window CHECK (refund_window_days <= 14);\n",
                encoding="utf-8",
            )
            (root / "policy.md").write_text(
                "全额退款申请窗口期不超过 14 天。\n"
                "客服自动退款审批上限不超过 5000 元。\n",
                encoding="utf-8",
            )
            rep = DriftCompiler().scan(root)
            # Historical 30d in 0001_init.sql was folded away; head is 14d & 5000 -> 0 conflicts!
            self.assertEqual(rep.findings, [])
            win_sql = [i for i in rep.invariants if i.source.path.endswith(".sql") and i.concept_key == "refund.window_days"]
            self.assertEqual(len(win_sql), 1)
            self.assertEqual(win_sql[0].source.path, "migrations/0002_tighten.sql")
            self.assertEqual(win_sql[0].quantity.value, 14.0)
            # Unmodified constraint from 0001_init.sql remains active!
            amt_sql = [i for i in rep.invariants if i.source.path.endswith(".sql") and i.concept_key == "refund.auto_approve_limit"]
            self.assertEqual(len(amt_sql), 1)
            self.assertEqual(amt_sql[0].quantity.value, 5000.0)

            # Also verify Flyway `V1__..` -> `V2__..` via direct helper
            fw = root / "flyway"
            fw.mkdir()
            v1 = fw / "V1__init.sql"
            v2 = fw / "V2__update.sql"
            v1.write_text("CREATE TABLE r (refund_window_days INT CHECK (refund_window_days <= 30));\n", encoding="utf-8")
            v2.write_text("ALTER TABLE r ADD CONSTRAINT chk_w CHECK (refund_window_days <= 7);\n", encoding="utf-8")
            folded = fold_sql_migrations([v2, v1], root, ConceptRegistry())
            self.assertEqual(len(folded), 1)
            self.assertEqual(folded[0].quantity.value, 7.0)

    def test_env_redaction_never_leaks_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            env_f = root / ".env.production"
            secrets = [
                "SuperSecretPassword!99",
                "sk-" + "proj-ABCDEF1234567890SECRETKEY",
                "ghp_" + "1234567890abcdefghijklmnopqrstuv",
                "sk_" + "live_9876543210ABCDEFGH123456",
                "ghp_" + "INLINELEAK1234567890abcdef",
            ]
            env_f.write_text(
                f"DB_PASSWORD={secrets[0]}\n"
                f"OPENAI_API_KEY={secrets[1]}\n"
                f"GITHUB_TOKEN={secrets[2]}\n"
                f"STRIPE_SECRET_KEY={secrets[3]}\n"
                f"MAX_REFUND_WINDOW_DAYS=30 # note {secrets[4]}\n",
                encoding="utf-8",
            )
            (root / "policy.md").write_text("全额退款申请窗口期不超过 14 天。\n", encoding="utf-8")

            # Direct extractor check
            invs = EnvConfigExtractor().extract(env_f, root, ConceptRegistry())
            self.assertEqual(len(invs), 1)
            self.assertEqual(invs[0].concept_key, "refund.window_days")
            # Full scan + open discovery must NEVER contain any secret string anywhere
            rep = DriftCompiler(open_discovery=True).scan(root)
            dumped = json.dumps(rep.model_dump(mode="json"), ensure_ascii=False)
            for s in secrets:
                self.assertNotIn(s, dumped, f"Secret leaked into ScanReport: {s}")

    def test_env_and_yaml_placeholder_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text(
                "MAX_REFUND_WINDOW_DAYS=${REFUND_DAYS:-30}\n"
                "AUTO_APPROVE_REFUND_LIMIT=${AUTO_LIMIT:-5000}\n",
                encoding="utf-8",
            )
            (root / "application.yaml").write_text(
                "billing:\n"
                "  max_refund_window_days: ${REFUND_DAYS:21}\n",
                encoding="utf-8",
            )
            (root / "app.properties").write_text(
                "billing.auto-approve-refund-limit=${AUTO_LIMIT:4000}\n",
                encoding="utf-8",
            )
            rep = DriftCompiler(respect_gitignore=False).scan(root)
            by_file = {(i.source.path, i.concept_key): i.quantity.value for i in rep.invariants}
            self.assertEqual(by_file[(".env", "refund.window_days")], 30.0)
            self.assertEqual(by_file[(".env", "refund.auto_approve_limit")], 5000.0)
            self.assertEqual(by_file[("application.yaml", "refund.window_days")], 21.0)
            self.assertEqual(by_file[("app.properties", "refund.auto_approve_limit")], 4000.0)

    def test_openapi_ref_allof_enum_oas30_exclusive_and_json_spans(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            oa_yaml = root / "openapi.yaml"
            oa_yaml.write_text(
                "openapi: '3.0.3'\n"
                "info:\n"
                "  title: Billing API\n"
                "  version: '2.0'\n"
                "paths:\n"
                "  /refund:\n"
                "    post:\n"
                "      requestBody:\n"
                "        content:\n"
                "          application/json:\n"
                "            schema:\n"
                "              allOf:\n"
                "                - $ref: '#/components/schemas/BaseRefund'\n"
                "                - type: object\n"
                "                  properties:\n"
                "                    amount_cny:\n"
                "                      type: number\n"
                "                      maximum: 5000\n"
                "                      exclusiveMaximum: true\n"
                "                    refund_period_days:\n"
                "                      type: integer\n"
                "                      enum: [7, 14]\n"
                "components:\n"
                "  schemas:\n"
                "    BaseRefund:\n"
                "      type: object\n"
                "      properties:\n"
                "        refund_window_days:\n"
                "          $ref: '#/components/schemas/RefundDays'\n"
                "    RefundDays:\n"
                "      type: integer\n"
                "      maximum: 30\n"
                "    CyclicRef:\n"
                "      $ref: '#/components/schemas/CyclicRef'\n",
                encoding="utf-8",
            )
            invs_y = OpenAPIExtractor().extract(oa_yaml, root, ConceptRegistry())
            self.assertTrue(any("refund_window_days" in (i.source.symbol or "") and i.quantity.value == 30.0 for i in invs_y))
            self.assertTrue(any(i.concept_key == "refund.auto_approve_limit" and i.quantity.operator == Operator.LT and i.quantity.value == 5000.0 for i in invs_y))
            self.assertTrue(any("refund_period_days.enum" in (i.source.symbol or "") and i.quantity.operator == Operator.BETWEEN for i in invs_y))

            # JSON OpenAPI with duplicate property names at different lines -> exact distinct line numbers & spans
            oa_json = root / "openapi.json"
            oa_json.write_text(
                json.dumps(
                    {
                        "openapi": "3.0.3",
                        "info": {"title": "API", "version": "2.0"},
                        "components": {
                            "schemas": {
                                "A": {
                                    "type": "object",
                                    "properties": {
                                        "amount_cny": {"type": "number", "maximum": 2000, "exclusiveMaximum": True}
                                    },
                                },
                                "B": {
                                    "type": "object",
                                    "properties": {
                                        "amount_cny": {"type": "number", "maximum": 5000}
                                    },
                                },
                            }
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            invs_j = OpenAPIExtractor().extract(oa_json, root, ConceptRegistry())
            amt_j = [i for i in invs_j if i.concept_key == "refund.auto_approve_limit"]
            self.assertEqual(len(amt_j), 2)
            self.assertNotEqual(amt_j[0].source.line_start, amt_j[1].source.line_start)
            self.assertEqual(amt_j[0].quantity.operator, Operator.LT)
            self.assertTrue(all(i.source.span is not None for i in amt_j))

    def test_excel_merged_cells_matrix_and_canonical_coord(self) -> None:
        import openpyxl

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            xlsx_f = root / "matrix.xlsx"
            wb = openpyxl.Workbook()
            ws = wb.active
            ws.title = "Matrix"
            ws.append(["地区", "客户层级", "退款窗口期（工作日）", "自动审批上限"])
            ws.append(["中国大陆", "VIP 客户", 30, "5000 元"])
            ws.append([None, "普通客户", 7, "2000 元"])
            ws.merge_cells("A2:A3")
            wb.save(str(xlsx_f))

            invs = TableExcelExtractor().extract(xlsx_f, root, ConceptRegistry())
            self.assertEqual(len(invs), 4)
            std_win = next(
                i for i in invs
                if i.concept_key == "refund.window_days"
                and any(c.var == "customer_tier" and c.value == "standard" for c in i.conditions)
            )
            # Merged cell A2:A3 propagated `region == cn` to row 3!
            self.assertTrue(any(c.var == "region" and c.value == "cn" for c in std_win.conditions))
            self.assertEqual(std_win.quantity.canonical_unit, "business_day")
            self.assertEqual(std_win.source.canonical_coord, "Matrix!C3")
            vip_amt = next(
                i for i in invs
                if i.concept_key == "refund.auto_approve_limit"
                and any(c.var == "customer_tier" and c.value == "vip" for c in i.conditions)
            )
            self.assertEqual(vip_amt.source.canonical_coord, "Matrix!D2")

    def test_markdown_escaped_pipe_tilde_fence_version_and_coord(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            md_f = root / "policy.md"
            md_f.write_text(
                "# 变更说明\n"
                "Set `bun-version: 1.2.23` in CI workflows.\n"
                "- 产品版本：**0.3.14**\n\n"
                "## 退款规则矩阵\n\n"
                "| 客户层级 | 退款窗口期（工作日） | 自动审批上限（元） |\n"
                "| --- | --- | --- |\n"
                "| VIP \\| 尊享版 | 30 个工作日 | 5000 |\n"
                "| 普通客户 | 7 个工作日 | 2000 |\n\n"
                "~~~python\n"
                "# 全额退款申请窗口期不超过 99 天\n"
                "~~~\n",
                encoding="utf-8",
            )
            invs = DocPolicyExtractor().extract(md_f, root, ConceptRegistry())
            # Tightened VERSION_LINE_RE rejects bun-version & 产品版本
            self.assertFalse(any(i.concept_key == "policy.version" for i in invs))
            # Tilde fence did NOT leak 99 days
            self.assertFalse(any(i.quantity.value == 99.0 for i in invs))
            # Escaped pipe `\|` preserved column alignment -> VIP auto_approve_limit=5000 extracted!
            vip_amt = [
                i for i in invs
                if i.concept_key == "refund.auto_approve_limit"
                and any(c.var == "customer_tier" and c.value == "vip" for c in i.conditions)
            ]
            self.assertEqual(len(vip_amt), 1)
            self.assertEqual(vip_amt[0].quantity.value, 5000.0)
            self.assertIsNotNone(vip_amt[0].source.canonical_coord)

    def test_yaml_anchor_merge_override_no_same_file_fp(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config.yaml").write_text(
                "defaults: &base\n"
                "  max_refund_days: 14\n"
                "  auto_approve_limit: 2000\n"
                "vip:\n"
                "  <<: *base\n"
                "  max_refund_days: 30\n"
                "enterprise:\n"
                "  <<: *base\n",
                encoding="utf-8",
            )
            # Standalone config.yaml has ZERO intra-file FP!
            self.assertEqual(DriftCompiler().scan(root / "config.yaml").findings, [])
            invs = PromptRulesExtractor().extract(root / "config.yaml", root, ConceptRegistry())
            # Enterprise inherited auto_approve_limit=2000 via <<: *base
            ent_amt = [
                i for i in invs
                if i.concept_key == "refund.auto_approve_limit"
                and any(c.var == "customer_tier" and c.value == "enterprise" for c in i.conditions)
            ]
            self.assertEqual(len(ent_amt), 1)
            self.assertEqual(ent_amt[0].quantity.value, 2000.0)
            # VIP has ONLY overridden max_refund_days=30 (NOT inherited 14)
            vip_days = [
                i for i in invs
                if i.concept_key == "refund.window_days"
                and any(c.var == "customer_tier" and c.value == "vip" for c in i.conditions)
            ]
            self.assertEqual(len(vip_days), 1)
            self.assertEqual(vip_days[0].quantity.value, 30.0)


class TestV30OpenDiscoveryDenoise(unittest.TestCase):
    def test_open_discovery_excludes_tests_fixtures_telemetry_kwargs_let_secrets(self) -> None:
        # Path exclusion checks
        self.assertTrue(is_excluded_open_discovery_path("tests/test_login.py"))
        self.assertTrue(is_excluded_open_discovery_path("src/foo.spec.ts"))
        self.assertTrue(is_excluded_open_discovery_path("results/eval_report_holdout.json"))
        self.assertTrue(is_excluded_open_discovery_path("docs/audit/verification.json"))
        self.assertTrue(is_excluded_open_discovery_path("telemetry_2026.json"))
        self.assertTrue(is_excluded_open_discovery_path("__fixtures__/sample.py"))
        self.assertFalse(is_excluded_open_discovery_path("src/billing/checkout.py"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Docstrings + kwargs + mutable let + test fixture + telemetry JSON + .env secret
            (root / "app.py").write_text(
                '"""Example:\nMAX_LOGIN_ATTEMPTS = 999\n"""\n'
                "def build():\n"
                "    return Chunk(bm25_score=10.0, dense_score=0.95)\n"
                "MAX_LOGIN_ATTEMPTS = 5\n",
                encoding="utf-8",
            )
            (root / "tests").mkdir()
            (root / "tests" / "test_login.py").write_text(
                "MAX_LOGIN_ATTEMPTS = 2\n"
                "def test_x(): return Chunk(bm25_score=6.0, dense_score=0.4)\n",
                encoding="utf-8",
            )
            (root / "worker.ts").write_text(
                "export function run() {\n"
                "  let settled = false;\n"
                "  settled = true;\n"
                "  let bindAttempts = 0;\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "results").mkdir()
            (root / "results" / "eval_report_holdout.json").write_text(
                '{"retrieval_p50_ms": 9.7, "latency_p95_ms": 26.2}\n',
                encoding="utf-8",
            )
            (root / ".env").write_text("API_SECRET_TOKEN=" + "sk-" + "proj-1234567890abcdef1234\n", encoding="utf-8")

            rep = DriftCompiler(open_discovery=True, respect_gitignore=False).scan(root)
            self.assertEqual(rep.findings, [])

    def test_open_discovery_complete_linkage_prevents_snowball_clustering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.ts").write_text(
                "export const WINDOW_STATE_SAVE_DEBOUNCE_MS = 400;\n"
                "export const LOAD_TIMEOUT_MS = 120_000;\n",
                encoding="utf-8",
            )
            (root / "b.ts").write_text(
                "export const WS_DEBOUNCE_MS = 500;\n"
                "export const ENGINE_STOP_TIMEOUT_MS = 4_000;\n",
                encoding="utf-8",
            )
            (root / "c.ts").write_text(
                "export const MODAL_FADE_DELAY_MS = 150;\n"
                "export const HEALTH_POLL_INTERVAL_MS = 3000;\n",
                encoding="utf-8",
            )
            rep = DriftCompiler(open_discovery=True).scan(root)
            self.assertEqual(rep.findings, [])

    def test_open_discovery_single_file_helper_and_serialization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p1 = root / "checkout.py"
            p2 = root / "policy.md"
            t1 = "FREE_SHIPPING_THRESHOLD_CNY = 99\n"
            t2 = "普通订单免运费门槛为 199 元。\n"
            p1.write_text(t1, encoding="utf-8")
            p2.write_text(t2, encoding="utf-8")

            c1 = extract_open_candidates_for_file(p1, t1, MediumType.CODE, root_dir=root)
            c2 = extract_open_candidates_for_file(p2, t2, MediumType.DOC, root_dir=root)
            self.assertEqual(len(c1), 1)
            self.assertEqual(len(c2), 1)

            # JSON round-trip for WAL cache serialization
            reloaded = [OpenCandidate.from_dict(c.to_dict()) for c in (c1 + c2)]
            clustered = cluster_open_candidates(reloaded)
            self.assertEqual(len(clustered), 2)
            self.assertEqual({i.concept_key for i in clustered}, {"open.free_shipping"})


if __name__ == "__main__":
    unittest.main()

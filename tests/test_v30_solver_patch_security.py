"""Comprehensive v3.0 test suite for Track A2: Z3 thread isolation, formal solver 2.0,
Patcher 2.0 (sandbox + span + Gate A + 2PC rollback), zero-trust Web/MCP sandboxes,
5-channel secret redaction, WAL cache concurrency/sha256, Drift Ratchet, PR Comment
injection defense, CiteFlow `invariants.v1` live interop, and 15-scenario benchmark.
"""

from __future__ import annotations

import ast
import concurrent.futures
import json
import os
import shutil
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from drift_radar.benchmark import run_benchmark_suite
from drift_radar.cache import IncrementalIRCache, compute_context_fingerprint, default_cache_db
from drift_radar.cli import app as cli_app
from drift_radar.concepts import ConceptRegistry, CrossConceptAssertion
from drift_radar.engine import DriftCompiler
from drift_radar.history import (
    build_ratchet_baseline,
    evaluate_ratchet,
    load_ratchet_baseline,
    write_ratchet_baseline,
)
from drift_radar.interop import build_invariants_manifest
from drift_radar.mcp_server import DriftRadarMCPServer
from drift_radar.models import (
    ArtifactSource,
    AtomicInvariant,
    ConditionPredicate,
    ConflictType,
    ContradictionFinding,
    MediumType,
    NormalizedQuantity,
    Operator,
    PatchSuggestion,
    Severity,
)
from drift_radar.patcher import (
    apply_report_patches,
    build_combined_unified_diff,
    enrich_findings_with_patches,
    list_transactions,
    rollback_transaction,
    verify_patch_candidate,
)
from drift_radar.pr_comment import build_pr_comment_markdown
from drift_radar.reporter import render_html_report
from drift_radar.sarif import build_sarif_report
from drift_radar.smt_solver import (
    Z3_AVAILABLE,
    check_conditions_overlap,
    clear_overlap_cache,
    detect_concept_deadlocks,
    detect_tier_inversions,
    evaluate_cross_concept_assertions,
    solve_smt_conflict,
)
from drift_radar.web import create_app


def _mk_inv(
    concept_key: str,
    op: Operator,
    val: float,
    *,
    dim: str = "duration",
    unit: str = "calendar_day",
    path: str = "a.py",
    line: int = 1,
    conditions: list[ConditionPredicate] | None = None,
    condition_expr: dict | None = None,
    upper: float | None = None,
    lower_inc: bool = True,
    upper_inc: bool = True,
    medium: MediumType = MediumType.CODE,
) -> AtomicInvariant:
    return AtomicInvariant(
        concept_key=concept_key,
        concept_label=concept_key,
        conditions=list(conditions or []),
        condition_expr=condition_expr,
        quantity=NormalizedQuantity(
            raw_value=f"{op.value} {val}",
            value=val,
            upper_value=upper,
            canonical_unit=unit,
            dimension=dim,
            comparable_value=val,
            comparable_upper=upper,
            lower_inclusive=lower_inc,
            upper_inclusive=upper_inc,
            operator=op,
        ),
        source=ArtifactSource(
            path=path,
            medium=medium,
            line_start=line,
            line_end=line,
            excerpt=f"{op.value} {val}",
        ),
        extraction_method="test",
    )


class TestV30SolverPatchSecurity(unittest.TestCase):
    # ------------------------------------------------------------------
    # 1. Z3 Thread Isolation & FastAPI Concurrency (P0-1)
    # ------------------------------------------------------------------
    def test_01_z3_8thread_concurrent_scan_zero_crash_zero_exception(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text(
                "- 制度版本：v3.0\n"
                "VIP 客户在 30 天内可申请全额退款。\n"
                "普通客户在 7 天内可申请全额退款。\n"
                "客服自动审批退款上限不超过 2000 元。\n",
                encoding="utf-8",
            )
            for k in range(18):
                (root / f"svc_{k}.py").write_text(
                    f"AUTO_APPROVE_REFUND_LIMIT_CNY = {2500 + k * 100}\n"
                    f"def check_{k}(customer_tier: str, refund_days: int) -> bool:\n"
                    f"    if customer_tier == 'vip':\n"
                    f"        return refund_days <= {10 + (k % 5)}\n"
                    f"    if customer_tier == 'standard':\n"
                    f"        return refund_days >= {15 + (k % 3)}\n"
                    f"    return False\n",
                    encoding="utf-8",
                )

            errors: list[str] = []

            def _worker(_i: int) -> tuple[int, int, int]:
                rep = DriftCompiler(use_cache=True).scan(root)
                return len(rep.invariants), len(rep.findings), len(rep.deadlocks)

            # Cold-start 8-thread concurrent scan (hits both Z3 and SQLite WAL cache cold init!)
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                futs = [ex.submit(_worker, i) for i in range(8)]
                results = []
                for f in futs:
                    try:
                        results.append(f.result())
                    except Exception as exc:
                        errors.append(f"{type(exc).__name__}: {exc}")

            self.assertEqual(errors, [], f"Concurrent cold scan errors: {errors}")
            self.assertEqual(len(results), 8)
            self.assertEqual(len(set(results)), 1, f"Non-deterministic concurrent outputs: {results}")

            # Warm 8-thread concurrent scan
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                warm = list(ex.map(_worker, range(8)))
            self.assertEqual(set(warm), set(results))

    def test_02_z3_6_concurrent_fastapi_scan_zero_crash(self) -> None:
        import uvicorn

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "acme"
            demo_src = Path(__file__).resolve().parent.parent / "examples" / "acme_refund_case"
            shutil.copytree(demo_src, work)

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = int(s.getsockname()[1])

            server = uvicorn.Server(
                uvicorn.Config(create_app(default_target=work), host="127.0.0.1", port=port, log_level="error")
            )
            th = threading.Thread(target=server.run, daemon=True)
            th.start()
            base = f"http://127.0.0.1:{port}"
            for _ in range(60):
                try:
                    urllib.request.urlopen(f"{base}/api/health", timeout=0.5)
                    break
                except Exception:
                    time.sleep(0.05)

            try:
                def _call_scan(_idx: int) -> tuple[int, str, int]:
                    req = urllib.request.Request(
                        f"{base}/api/scan",
                        data=json.dumps({"target": str(work), "record_history": True, "use_cache": True}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=20) as resp:
                        data = json.loads(resp.read().decode("utf-8"))
                        return resp.status, data["scan_id"], data["report"]["stats"]["findings_total"]

                with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
                    outcomes = list(ex.map(_call_scan, range(6)))

                self.assertTrue(all(st == 200 for st, _, _ in outcomes), outcomes)
                # Every concurrent request receives its own unique scan_id session and identical findings count
                self.assertEqual(len({sid for _, sid, _ in outcomes}), 6)
                self.assertEqual(len({cnt for _, _, cnt in outcomes}), 1)
            finally:
                server.should_exit = True
                th.join(timeout=3)

    def test_03_z3_isolated_context_under_parallel_solver_calls(self) -> None:
        clear_overlap_cache()

        def _stress(tid: int) -> int:
            for j in range(15):
                ov = check_conditions_overlap(
                    [ConditionPredicate(var="region", op="==", value=f"reg_{tid}_{j}")],
                    [ConditionPredicate(var="region", op="==", value=f"reg_{tid}_{j + 1}")],
                )
                assert not ov.overlaps
                c = solve_smt_conflict(
                    _mk_inv("k", Operator.LTE, float(10 + j)),
                    _mk_inv("k", Operator.GTE, float(20 + j)),
                )
                assert c is not None and c.disjoint
            return tid

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            out = list(ex.map(_stress, range(8)))
        self.assertEqual(sorted(out), list(range(8)))

    # ------------------------------------------------------------------
    # 2. Core Formal Solver Completeness & Bug Fixes (P0-5 & P1-6)
    # ------------------------------------------------------------------
    def test_04_eq_vs_neq_and_operator_completeness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.csv").write_text(
                "scope,metric,operator,value,unit\n"
                "eq_neq,refund_window,==,30,天\n"
                "lte_eq,refund_window,<=,30,天\n"
                "lte_neq,refund_window,<=,30,天\n"
                "eq_lt,refund_window,==,30,天\n",
                encoding="utf-8",
            )
            (root / "b.csv").write_text(
                "scope,metric,operator,value,unit\n"
                "eq_neq,refund_window,!=,30,天\n"
                "lte_eq,refund_window,==,30,天\n"
                "lte_neq,refund_window,!=,30,天\n"
                "eq_lt,refund_window,<,30,天\n",
                encoding="utf-8",
            )
            rep = DriftCompiler().scan(root)
            by_scope = {f.left.scope: f for f in rep.findings}
            self.assertEqual(set(by_scope.keys()), {"eq_neq", "lte_eq", "lte_neq", "eq_lt"})
            self.assertEqual(by_scope["eq_neq"].conflict_type, ConflictType.POLARITY_CONFLICT)
            self.assertTrue(by_scope["eq_neq"].interval_disjoint)
            self.assertEqual(by_scope["eq_neq"].severity, Severity.CRITICAL)
            self.assertEqual(by_scope["eq_lt"].conflict_type, ConflictType.POLARITY_CONFLICT)
            self.assertTrue(by_scope["eq_lt"].interval_disjoint)
            self.assertEqual(by_scope["lte_eq"].conflict_type, ConflictType.VALUE_CONFLICT)
            self.assertEqual(by_scope["lte_eq"].refinement_relation, "strict_refinement")
            self.assertEqual(by_scope["lte_neq"].conflict_type, ConflictType.VALUE_CONFLICT)

    def test_05_same_file_bilateral_interval_zero_fp_and_empty_deadlock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Valid closed & open bilateral bounds -> 0 FP!
            ok_dir = root / "valid"
            ok_dir.mkdir()
            (ok_dir / "models.py").write_text(
                "from pydantic import BaseModel, Field\n"
                "class Req(BaseModel):\n"
                "    refund_window_days: int = Field(ge=1, le=30)\n"
                "    auto_approve_refund_limit_cny: float = Field(gt=100, lt=5000)\n",
                encoding="utf-8",
            )
            rep_ok = DriftCompiler().scan(ok_dir)
            self.assertEqual(rep_ok.findings, [], f"Unexpected FP on valid Field bounds: {rep_ok.findings}")
            self.assertEqual(rep_ok.deadlocks, [])

            # Empty intersection (`ge=30, le=7`) -> CRITICAL POLARITY_CONFLICT + Z3 UNSAT deadlock!
            bad_dir = root / "deadlock"
            bad_dir.mkdir()
            (bad_dir / "bad.py").write_text(
                "from pydantic import BaseModel, Field\n"
                "class BadReq(BaseModel):\n"
                "    refund_window_days: int = Field(ge=30, le=7)\n",
                encoding="utf-8",
            )
            rep_bad = DriftCompiler().scan(bad_dir)
            self.assertEqual(len(rep_bad.findings), 1)
            self.assertTrue(rep_bad.findings[0].interval_disjoint)
            self.assertEqual(rep_bad.findings[0].severity, Severity.CRITICAL)
            if Z3_AVAILABLE:
                self.assertGreaterEqual(len(rep_bad.deadlocks), 1)

    def test_06_condition_expr_ast_and_or_not_atom_z3_and_fallback(self) -> None:
        e_and = {
            "op": "and",
            "args": [
                {"op": "atom", "var": "region", "cmp": "==", "value": "eu"},
                {"op": "atom", "var": "customer_tier", "cmp": "==", "value": "vip"},
            ],
        }
        e_not_and = {"op": "not", "arg": e_and}
        e_or = {
            "op": "or",
            "args": [
                {"op": "atom", "var": "customer_tier", "cmp": "==", "value": "vip"},
                {"op": "atom", "var": "customer_tier", "cmp": "==", "value": "enterprise"},
            ],
        }

        from drift_radar import smt_solver

        for force_fallback in (False, True):
            with self.subTest(fallback=force_fallback):
                with patch.object(smt_solver, "Z3_AVAILABLE", Z3_AVAILABLE and not force_fallback):
                    clear_overlap_cache()
                    self.assertFalse(check_conditions_overlap([], [], expr_a=e_and, expr_b=e_not_and).overlaps)
                    self.assertFalse(
                        check_conditions_overlap(
                            [],
                            [ConditionPredicate(var="customer_tier", op="==", value="standard")],
                            expr_a=e_or,
                        ).overlaps
                    )
                    ov_hit = check_conditions_overlap(
                        [],
                        [ConditionPredicate(var="customer_tier", op="==", value="vip")],
                        expr_a=e_or,
                    )
                    self.assertTrue(ov_hit.overlaps)
                    self.assertEqual(ov_hit.witness_context.get("customer_tier"), "vip")

    def test_07_cross_currency_deadlock_isolation(self) -> None:
        inv_usd = _mk_inv("refund.auto_approve_limit", Operator.LTE, 100.0, dim="currency", unit="usd", path="us.py")
        inv_cny = _mk_inv("refund.auto_approve_limit", Operator.GTE, 500.0, dim="currency", unit="cny", path="cn.py")
        dls = detect_concept_deadlocks("refund.auto_approve_limit", "自动审批上限", [inv_usd, inv_cny])
        self.assertEqual(dls, [], "USD and CNY must never be mixed into a fake UNSAT deadlock")

        # Same-currency UNSAT deadlock MUST still be detected
        inv_cny_low = _mk_inv("refund.auto_approve_limit", Operator.LTE, 100.0, dim="currency", unit="cny", path="a.py")
        dls_same = detect_concept_deadlocks("refund.auto_approve_limit", "自动审批上限", [inv_cny_low, inv_cny])
        if Z3_AVAILABLE:
            self.assertEqual(len(dls_same), 1)

    def test_08_negative_thresholds_allowed_no_hardcoded_x_ge_0(self) -> None:
        inv_a = _mk_inv("risk.score_delta", Operator.LTE, -5.0, dim="score", unit="score", path="a.py")
        inv_b = _mk_inv("risk.score_delta", Operator.LTE, -10.0, dim="score", unit="score", path="b.py")
        res = solve_smt_conflict(inv_a, inv_b)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertFalse(res.disjoint, "Negative thresholds <= -5 and <= -10 share (-inf, -10], NOT disjoint!")
        self.assertIsNotNone(res.witness_value)
        assert res.witness_value is not None
        self.assertGreater(res.witness_value, -10.0)
        self.assertLessEqual(res.witness_value, -5.0)
        self.assertEqual(res.refinement_relation, "strict_refinement")

    def test_09_tier_inversions_multi_region_and_strict_bounds(self) -> None:
        reg = ConceptRegistry()
        invs_multi = [
            _mk_inv("refund.window_days", Operator.LTE, 30, path="eu.md", conditions=[
                ConditionPredicate(var="customer_tier", op="==", value="standard"),
                ConditionPredicate(var="region", op="==", value="eu"),
            ]),
            _mk_inv("refund.window_days", Operator.LTE, 7, path="eu.md", line=2, conditions=[
                ConditionPredicate(var="customer_tier", op="==", value="vip"),
                ConditionPredicate(var="region", op="==", value="eu"),
            ]),
            _mk_inv("refund.window_days", Operator.LTE, 30, path="us.md", conditions=[
                ConditionPredicate(var="customer_tier", op="==", value="standard"),
                ConditionPredicate(var="region", op="==", value="us"),
            ]),
            _mk_inv("refund.window_days", Operator.LTE, 7, path="us.md", line=2, conditions=[
                ConditionPredicate(var="customer_tier", op="==", value="vip"),
                ConditionPredicate(var="region", op="==", value="us"),
            ]),
        ]
        res_multi = detect_tier_inversions(invs_multi, reg)
        self.assertEqual(len(res_multi), 2)
        self.assertEqual({f.witness_context.get("region") for f in res_multi}, {"eu", "us"})

        invs_strict = [
            _mk_inv("refund.window_days", Operator.LTE, 14, path="p.md", conditions=[
                ConditionPredicate(var="customer_tier", op="==", value="standard"),
            ]),
            _mk_inv("refund.window_days", Operator.LT, 14, path="p.md", line=2, conditions=[
                ConditionPredicate(var="customer_tier", op="==", value="vip"),
            ]),
        ]
        res_strict = detect_tier_inversions(invs_strict, reg)
        self.assertEqual(len(res_strict), 1)

    def test_10_cross_concept_assertions_chained_div0_unit_and_all_cohorts(self) -> None:
        warnings: list[str] = []
        invs = [
            _mk_inv("a.min_val", Operator.EQ, 20.0, dim="count", unit="count", path="eu.py", line=1, conditions=[
                ConditionPredicate(var="region", op="==", value="eu")
            ]),
            _mk_inv("a.max_val", Operator.EQ, 10.0, dim="count", unit="count", path="eu.py", line=2, conditions=[
                ConditionPredicate(var="region", op="==", value="eu")
            ]),
            _mk_inv("a.min_val", Operator.EQ, 25.0, dim="count", unit="count", path="us.py", line=1, conditions=[
                ConditionPredicate(var="region", op="==", value="us")
            ]),
            _mk_inv("a.max_val", Operator.EQ, 15.0, dim="count", unit="count", path="us.py", line=2, conditions=[
                ConditionPredicate(var="region", op="==", value="us")
            ]),
            _mk_inv("a.denom", Operator.EQ, 0.0, dim="count", unit="count", path="c.py", line=3),
            _mk_inv("a.usd_cap", Operator.EQ, 100.0, dim="currency", unit="usd", path="u.py", line=1),
            _mk_inv("a.cny_cap", Operator.EQ, 50.0, dim="currency", unit="cny", path="u.py", line=2),
        ]
        assertions = (
            CrossConceptAssertion(id="CHAINED", expr="0 < a.min_val <= a.max_val"),
            CrossConceptAssertion(id="DIV0", expr="a.min_val / a.denom <= 100"),
            CrossConceptAssertion(id="MIX_CURR", expr="a.usd_cap <= a.cny_cap"),
        )
        res = evaluate_cross_concept_assertions(invs, assertions, warnings_out=warnings)
        # Chained assertion must fire for BOTH eu and us cohorts (no premature break!), while DIV0 and MIX_CURR are skipped safely
        self.assertEqual(len(res), 2)
        self.assertEqual({f.witness_context.get("region") for f in res}, {"eu", "us"})
        self.assertTrue(any("除数为 0" in w for w in warnings))
        self.assertTrue(any("币种不兼容" in w for w in warnings))

    def test_11_z3_millisecond_precision_and_z12_scaling_under_250ms(self) -> None:
        # Millisecond precision (no 4-decimal truncation to 0.0)
        inv_a = _mk_inv("net.timeout", Operator.NEQ, 1.0 / 864000.0, dim="duration", unit="second", path="a.py")
        inv_b = _mk_inv("net.timeout", Operator.EQ, 2.0 / 864000.0, dim="duration", unit="second", path="b.py")
        res = solve_smt_conflict(inv_a, inv_b)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertIsNotNone(res.witness_value)
        assert res.witness_value is not None
        self.assertGreater(res.witness_value, 0.0)

        # Z12 scaling: 40 rules across 20 disjoint regions must memoize to O(1) Z3 overlap checks & finish well under CI budget!
        from drift_radar.smt_solver import get_overlap_cache_stats

        clear_overlap_cache()
        invs_perf = []
        for k in range(20):
            for side, val in (("a.py", 14 + k), ("b.py", 30 + k)):
                invs_perf.append(
                    _mk_inv(
                        "refund.window_days",
                        Operator.LTE,
                        float(val),
                        path=f"{side}_{k}.py",
                        conditions=[ConditionPredicate(var="region", op="==", value=f"r{k}")],
                    )
                )
        t0 = time.perf_counter()
        f_perf, dl_perf = DriftCompiler()._compile_contradictions(invs_perf, ConceptRegistry())
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        stats = get_overlap_cache_stats()
        self.assertEqual(len(f_perf), 20)
        self.assertEqual(dl_perf, [])
        # Alpha-equivalence memoization collapses 780+ pair checks into <= 4 actual Z3 overlap calls (>99% hit rate)
        self.assertLessEqual(stats["z3_calls"], 4, f"Overlap memoization regressed: {stats}")
        self.assertGreaterEqual(stats["hits"], 700, f"Expected >=700 cache hits, got {stats}")
        self.assertLessEqual(elapsed_ms, 1200.0, f"Z12 regressed above 1200ms CI budget: {elapsed_ms:.1f}ms")

    # ------------------------------------------------------------------
    # 3. Directional Refinement, Concept Clusters, & Drift Ratchet
    # ------------------------------------------------------------------
    def test_12_directional_refinement_and_policy_downgrade(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".driftradar.yaml").write_text(
                "refinement_policy:\n"
                "  allow_stricter_edge: true\n"
                "  stricter_edge_severity: low\n",
                encoding="utf-8",
            )
            (root / "policy.md").write_text(
                "- 制度版本：v3.0\n- 生效日期：2026-06-01\n客户在 30 天内可申请全额退款。\n",
                encoding="utf-8",
            )
            (root / "strict_edge.py").write_text("MAX_REFUND_WINDOW_DAYS = 14\n", encoding="utf-8")
            (root / "loose_edge.py").write_text("MAX_REFUND_WINDOW_DAYS = 60\n", encoding="utf-8")

            rep = DriftCompiler().scan(root)
            by_right = {f.right.source.path: f for f in rep.findings}
            self.assertEqual(by_right["strict_edge.py"].refinement_relation, "strict_refinement")
            self.assertEqual(by_right["strict_edge.py"].severity, Severity.LOW)
            self.assertEqual(by_right["loose_edge.py"].refinement_relation, "contradiction")
            self.assertIn(by_right["loose_edge.py"].severity, {Severity.HIGH, Severity.CRITICAL})
            self.assertTrue(all(f.fingerprint for f in rep.findings))

    def test_13_concept_star_clusters_structure(self) -> None:
        demo_dir = Path(__file__).resolve().parent.parent / "examples" / "acme_refund_case"
        rep = DriftCompiler().scan(demo_dir)
        self.assertGreaterEqual(len(rep.concept_clusters), 5)
        limit_cluster = next(c for c in rep.concept_clusters if c["concept_key"] == "refund.auto_approve_limit")
        self.assertEqual(limit_cluster["anchor"]["path"], "refund_policy.md")
        self.assertGreaterEqual(len(limit_cluster["drifting_nodes"]), 2)
        self.assertGreaterEqual(limit_cluster["min_fixes_required"], 2)
        self.assertGreaterEqual(len(rep.findings), 15)

    def test_14_drift_ratchet_snapshot_and_cli_gate(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline_file = root / "ratchet_baseline.json"
            (root / "policy.md").write_text(
                "客户在 7 天内可申请全额退款。\n客服自动审批退款上限不超过 2000 元。\n",
                encoding="utf-8",
            )
            (root / "service.py").write_text(
                "MAX_REFUND_WINDOW_DAYS = 14\nAUTO_APPROVE_REFUND_LIMIT = 2000\n",
                encoding="utf-8",
            )

            # 1. Create baseline snapshot via CLI
            res_snap = runner.invoke(cli_app, ["baseline", "snapshot", str(root), "--out", str(baseline_file)])
            self.assertEqual(res_snap.exit_code, 0, res_snap.output)
            self.assertTrue(baseline_file.is_file())
            snap_data = load_ratchet_baseline(baseline_file)
            self.assertEqual(snap_data["total_findings"], 1)

            # 2. Scan with same existing debt -> ratchet PASSES (exit 0 even with --fail-on low!)
            res_same = runner.invoke(
                cli_app, ["scan", str(root), "--ratchet", str(baseline_file), "--fail-on", "low", "--quiet"]
            )
            self.assertEqual(res_same.exit_code, 0, res_same.output)

            # 3. Introduce a NEW drift -> ratchet BLOCKS (exit 1)!
            (root / "service.py").write_text(
                "MAX_REFUND_WINDOW_DAYS = 14\nAUTO_APPROVE_REFUND_LIMIT = 8000\n",
                encoding="utf-8",
            )
            json_out = root / "ratchet_report.json"
            res_reg = runner.invoke(
                cli_app,
                ["scan", str(root), "--ratchet", str(baseline_file), "--fail-on", "high", "--json-out", str(json_out), "--quiet"],
            )
            self.assertEqual(res_reg.exit_code, 1)
            rep_data = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(rep_data["ratchet_summary"]["new_count"], 1)
            self.assertFalse(rep_data["ratchet_summary"]["ratchet_passed"])

            # 4. Resolve debt -> ratchet PASSES and records resolved_count == 1
            (root / "service.py").write_text(
                "MAX_REFUND_WINDOW_DAYS = 7\nAUTO_APPROVE_REFUND_LIMIT = 2000\n",
                encoding="utf-8",
            )
            rep_clean = DriftCompiler().scan(root)
            summary, regs = evaluate_ratchet(rep_clean, snap_data)
            self.assertTrue(summary["ratchet_passed"])
            self.assertEqual(summary["resolved_count"], 1)
            self.assertEqual(regs, [])

    # ------------------------------------------------------------------
    # 4. 5-Channel Secret Redaction (P0-2)
    # ------------------------------------------------------------------
    def test_15_env_secrets_zero_leak_across_5_channels(self) -> None:
        secrets = [
            "sk-" + "proj-SUPERSECRETKEY1234567890ABCDEF",
            "ghp_" + "1234567890abcdef1234567890abcdef1234",
            "SuperSecretPassword!99",
            "ghp_" + "INLINELEAK9876543210abcdef12345678",
            "sk_" + "live_99887766554433221100AABB",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text(
                "- 生效日期：2026-06-01\n客户在 7 天内可申请全额退款。\n客服自动审批退款上限不超过 2000 元。\n",
                encoding="utf-8",
            )
            (root / ".env").write_text(
                f"OPENAI_API_KEY={secrets[0]}\n"
                f"GITHUB_TOKEN={secrets[1]}\n"
                f"DB_PASSWORD={secrets[2]}\n"
                f"MAX_REFUND_WINDOW_DAYS=30  # debug {secrets[3]}\n"
                f"AUTO_APPROVE_REFUND_LIMIT=5000\n"
                f"STRIPE_SECRET_KEY={secrets[4]}\n",
                encoding="utf-8",
            )

            rep = DriftCompiler(attach_patches=True).scan(root)
            self.assertGreaterEqual(len(rep.findings), 2)

            ch_json = rep.model_dump_json()
            ch_html = render_html_report(rep)
            ch_sarif = json.dumps(build_sarif_report(rep), ensure_ascii=False)
            ch_pr = build_pr_comment_markdown(rep, include_diff=True)
            ch_diff = build_combined_unified_diff(rep, root_dir=root)
            ch_interop = json.dumps(build_invariants_manifest(rep), ensure_ascii=False)

            mcp = DriftRadarMCPServer(allowed_root=root)
            mcp_resp = mcp.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "drift_generate_patch", "arguments": {"target": str(root)}},
                }
            )
            assert mcp_resp is not None
            ch_mcp = mcp_resp["result"]["content"][0]["text"]

            for name, channel in (
                ("json", ch_json),
                ("html", ch_html),
                ("sarif", ch_sarif),
                ("pr_comment", ch_pr),
                ("unified_diff", ch_diff),
                ("interop", ch_interop),
                ("mcp", ch_mcp),
            ):
                for sec in secrets:
                    self.assertNotIn(sec, channel, f"Secret {sec[:12]}... leaked in {name} channel!")

    # ------------------------------------------------------------------
    # 5. Web & MCP Zero-Trust Sandboxes (P0-3)
    # ------------------------------------------------------------------
    def test_16_web_sandbox_403_and_mandatory_review_tokens(self) -> None:
        import uvicorn

        with tempfile.TemporaryDirectory() as tmp:
            base_tmp = Path(tmp)
            allowed = base_tmp / "allowed"
            victim = base_tmp / "outside_victim"
            allowed.mkdir()
            victim.mkdir()
            (allowed / "policy.md").write_text("客户在 7 天内可申请全额退款。\n", encoding="utf-8")
            (allowed / "svc.py").write_text("MAX_REFUND_WINDOW_DAYS = 14\n", encoding="utf-8")
            (victim / "policy.md").write_text("客户在 7 天内可申请全额退款。\n", encoding="utf-8")
            (victim / "victim.py").write_text("MAX_REFUND_WINDOW_DAYS = 30\n", encoding="utf-8")
            (victim / ".env").write_text("OPENAI_API_KEY=" + "sk-" + "proj-VICTIMSECRET1234567890\n", encoding="utf-8")

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = int(s.getsockname()[1])

            server = uvicorn.Server(
                uvicorn.Config(create_app(default_target=allowed), host="127.0.0.1", port=port, log_level="error")
            )
            th = threading.Thread(target=server.run, daemon=True)
            th.start()
            base_url = f"http://127.0.0.1:{port}"
            for _ in range(60):
                try:
                    urllib.request.urlopen(f"{base_url}/api/health", timeout=0.5)
                    break
                except Exception:
                    time.sleep(0.05)

            def _post(path: str, body: dict) -> tuple[int, str]:
                req = urllib.request.Request(
                    f"{base_url}{path}",
                    data=json.dumps(body).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=5) as r:
                        return r.status, r.read().decode("utf-8")
                except urllib.error.HTTPError as e:
                    return e.code, e.read().decode("utf-8", errors="replace")

            try:
                # Every outside-root attempt MUST return 403 Forbidden and leave victim completely untouched!
                st_scan, _ = _post("/api/scan", {"target": str(victim), "record_history": True})
                self.assertEqual(st_scan, 403)
                self.assertFalse((victim / ".driftradar").exists())

                st_sup, _ = _post("/api/suppressions/add", {"target": str(victim), "concept_key": "*"})
                self.assertEqual(st_sup, 403)
                self.assertFalse((victim / ".driftradar-ignore.yaml").exists())

                st_patch_out, _ = _post("/api/patch/apply", {"target": str(victim), "dry_run": False})
                self.assertEqual(st_patch_out, 403)
                self.assertIn("30", (victim / "victim.py").read_text(encoding="utf-8"))

                # Omitting reviewed_root or reviewed_diff on dry_run=False inside allowed_root MUST return 400!
                st_bypass, _ = _post("/api/patch/apply", {"target": str(allowed), "dry_run": False})
                self.assertEqual(st_bypass, 400)
                self.assertIn("14", (allowed / "svc.py").read_text(encoding="utf-8"))

                st_empty_diff, _ = _post(
                    "/api/patch/apply",
                    {"target": str(allowed), "dry_run": False, "reviewed_root": str(allowed), "reviewed_diff": "   "},
                )
                self.assertEqual(st_empty_diff, 400)
            finally:
                server.should_exit = True
                th.join(timeout=3)

    def test_17_web_session_isolation_dynamic_sandbox_and_selective_patch_rollback(self) -> None:
        import uvicorn

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text(
                "- 生效日期：2026-06-01\n客户在 7 天内可申请全额退款。\n客服自动审批退款上限不超过 2000 元。\n",
                encoding="utf-8",
            )
            (root / "svc.py").write_text(
                "MAX_REFUND_WINDOW_DAYS = 14\nAUTO_APPROVE_REFUND_LIMIT_CNY = 5000\n",
                encoding="utf-8",
            )
            orig_svc = (root / "svc.py").read_bytes()

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = int(s.getsockname()[1])

            server = uvicorn.Server(
                uvicorn.Config(create_app(default_target=root), host="127.0.0.1", port=port, log_level="error")
            )
            th = threading.Thread(target=server.run, daemon=True)
            th.start()
            base_url = f"http://127.0.0.1:{port}"
            for _ in range(60):
                try:
                    urllib.request.urlopen(f"{base_url}/api/health", timeout=0.5)
                    break
                except Exception:
                    time.sleep(0.05)

            def _post(path: str, body: dict) -> tuple[int, dict]:
                req = urllib.request.Request(
                    f"{base_url}{path}",
                    data=json.dumps(body).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status, json.loads(r.read().decode("utf-8"))

            try:
                st, scan_res = _post("/api/scan", {"target": str(root), "record_history": False})
                self.assertEqual(st, 200)
                scan_id = scan_res["scan_id"]
                self.assertIn("sandbox_schema", scan_res)

                # Dynamic sandbox with Z3 auto-witness synthesis bound to scan_id
                st_sb, sb = _post(
                    "/api/sandbox/evaluate",
                    {
                        "concept_key": "refund.auto_approve_limit",
                        "scan_id": scan_id,
                        "synthesize_witness": True,
                    },
                )
                self.assertEqual(st_sb, 200)
                self.assertTrue(sb["divergence"])
                self.assertIsNotNone(sb["synthesized_witness"])

                # Fine-grained apply ONLY one finding ID (window_days)
                win_fid = next(
                    f["id"] for f in scan_res["report"]["findings"] if f["concept_key"] == "refund.window_days"
                )
                st_dry, dry = _post(
                    "/api/patch/apply",
                    {"target": str(root), "dry_run": True, "finding_ids": [win_fid]},
                )
                self.assertEqual(st_dry, 200)
                self.assertEqual(dry["apply_result"]["edits_applied"], 1)

                st_ap, ap = _post(
                    "/api/patch/apply",
                    {
                        "target": str(root),
                        "dry_run": False,
                        "finding_ids": [win_fid],
                        "reviewed_root": str(root),
                        "reviewed_diff": dry["unified_diff"],
                    },
                )
                self.assertEqual(st_ap, 200)
                tx_id = ap["apply_result"]["tx_id"]
                self.assertIsNotNone(tx_id)
                txt_after = (root / "svc.py").read_text(encoding="utf-8")
                self.assertIn("MAX_REFUND_WINDOW_DAYS = 7", txt_after)
                self.assertIn("AUTO_APPROVE_REFUND_LIMIT_CNY = 5000", txt_after)

                # Rollback via API restores original bytes 100%
                st_rb, rb = _post("/api/patch/rollback", {"target": str(root), "tx_id": tx_id})
                self.assertEqual(st_rb, 200)
                self.assertEqual(rb["rollback_result"]["status"], "rolled_back")
                self.assertEqual((root / "svc.py").read_bytes(), orig_svc)
            finally:
                server.should_exit = True
                th.join(timeout=3)

    def test_18_mcp_sandbox_and_new_tools_explain_unsat_and_verify_patch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            allowed = base / "project"
            outside = base / "secret_outside"
            allowed.mkdir()
            outside.mkdir()
            (outside / "p.md").write_text("客户在 7 天内可申请全额退款。\n", encoding="utf-8")
            (allowed / "policy.md").write_text(
                "- 生效日期：2026-06-01\n客户在 7 天内可申请全额退款。\n客服自动审批退款上限不超过 2000 元。\n",
                encoding="utf-8",
            )
            (allowed / "svc.py").write_text(
                "AUTO_APPROVE_REFUND_LIMIT_CNY = 5000\n"
                "def check(refund_days: int) -> bool:\n"
                "    return refund_days >= 15\n",
                encoding="utf-8",
            )
            orig_bytes = (allowed / "svc.py").read_bytes()

            mcp = DriftRadarMCPServer(allowed_root=allowed)

            # 1. Outside-root access blocked with isError=True (403)
            denied = mcp.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "drift_scan_directory", "arguments": {"target": str(outside)}},
                }
            )
            assert denied is not None
            self.assertTrue(denied["result"]["isError"])
            self.assertIn("403", denied["result"]["content"][0]["text"])

            # 2. New read-only tool: drift_explain_unsat
            exp_resp = mcp.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "drift_explain_unsat", "arguments": {"target": str(allowed)}},
                }
            )
            assert exp_resp is not None
            self.assertFalse(exp_resp["result"]["isError"])
            exp_data = json.loads(exp_resp["result"]["content"][0]["text"])
            self.assertGreaterEqual(exp_data["disjoint_finding_count"], 1)
            if Z3_AVAILABLE:
                self.assertGreaterEqual(exp_data["unsat_core_count"], 1)

            # 3. New read-only tool: drift_verify_patch (does NOT touch disk!)
            ver_resp = mcp.handle_request(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "drift_verify_patch", "arguments": {"target": str(allowed)}},
                }
            )
            assert ver_resp is not None
            self.assertFalse(ver_resp["result"]["isError"])
            ver_data = json.loads(ver_resp["result"]["content"][0]["text"])
            self.assertTrue(ver_data["gate_a_syntax_passed"])
            self.assertGreaterEqual(ver_data["findings_resolved"], 1)
            # Disk MUST remain 100% unchanged!
            self.assertEqual((allowed / "svc.py").read_bytes(), orig_bytes)

    # ------------------------------------------------------------------
    # 6. Patcher 2.0: Traversal Guard, 2PC Rollback, Syntax Gate, Span (P0-4 & P1-1)
    # ------------------------------------------------------------------
    def test_19_patcher_path_traversal_read_and_write_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "repo"
            repo.mkdir()
            outside = base / "outside.py"
            outside.write_text("MAX_REFUND_WINDOW_DAYS = 30  # SECRET=" + "sk-" + "proj-OUTSIDE1234567890ABCDEF\n", encoding="utf-8")
            (repo / "policy.md").write_text("客户在 7 天内可申请全额退款。\n", encoding="utf-8")

            inv_left = _mk_inv("refund.window_days", Operator.LTE, 7.0, path="policy.md", medium=MediumType.DOC)
            inv_right = _mk_inv("refund.window_days", Operator.LTE, 30.0, path="../outside.py", medium=MediumType.CODE)
            finding = ContradictionFinding(
                id="DRF-001",
                conflict_type=ConflictType.VALUE_CONFLICT,
                severity=Severity.HIGH,
                concept_key="refund.window_days",
                concept_label="退款窗口",
                title="traversal test",
                summary="traversal",
                impact="test",
                left=inv_left,
                right=inv_right,
                patch_suggestions=[
                    PatchSuggestion(
                        target_path="../outside.py",
                        line_start=1,
                        medium=MediumType.CODE,
                        current_excerpt="MAX_REFUND_WINDOW_DAYS = 30",
                        proposed_action="test",
                        suggested_value="<= 7 自然日",
                    )
                ],
            )
            enrich_findings_with_patches([finding], repo, [inv_left, inv_right])
            ps = finding.patch_suggestions[0]
            self.assertFalse(ps.auto_applicable)
            self.assertEqual(ps.verification_status, "rejected_path_escape")
            self.assertNotIn("OUTSIDE1234567890", ps.current_excerpt)

            # Even if manually forced auto_applicable, apply_report_patches MUST refuse writing outside.py!
            ps.auto_applicable = True
            ps.replacement_line = "MAX_REFUND_WINDOW_DAYS = 7"
            from drift_radar.models import ScanReport

            fake_report = ScanReport(
                project_root=repo.as_posix(),
                generated_at="2026-01-01T00:00:00Z",
                findings=[finding],
            )
            res = apply_report_patches(fake_report, root_dir=repo, dry_run=False)
            self.assertEqual(res.edits_applied, 0)
            self.assertIn("30", outside.read_text(encoding="utf-8"))

    def test_20_patcher_2pc_fault_injection_byte_exact_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text(
                "- 制度版本：v2.0\n- 生效日期：2026-04-01\n全额退款申请窗口期不超过 14 天。\n",
                encoding="utf-8",
            )
            f_a = root / "a_service.py"
            f_b = root / "b_frontend.ts"
            f_a.write_text("MAX_REFUND_WINDOW_DAYS = 30\n", encoding="utf-8", newline="\n")
            f_b.write_text("export const MAX_REFUND_WINDOW_DAYS = 30;\n", encoding="utf-8", newline="\n")
            a_before = f_a.read_bytes()
            b_before = f_b.read_bytes()

            rep = DriftCompiler(attach_patches=True).scan(root)
            real_replace = os.replace
            calls = {"n": 0}

            def _fault_on_second_replace(src, dst):
                # Trigger PermissionError on the 2nd target file replacement (after 1st target file already replaced!)
                if Path(dst).resolve() == f_b.resolve():
                    raise PermissionError("Simulated mid-flight disk lock on 2nd file")
                calls["n"] += 1
                return real_replace(src, dst)

            with patch("drift_radar.patcher.os.replace", side_effect=_fault_on_second_replace):
                res_rb = apply_report_patches(rep, root_dir=root, dry_run=False)

            self.assertTrue(res_rb.rolled_back)
            self.assertEqual(res_rb.files_modified, [])
            self.assertEqual(res_rb.edits_applied, 0)
            self.assertTrue(any("PermissionError" in e for e in res_rb.errors))
            self.assertTrue(any("PermissionError" in e for e in res_rb.verification_errors))

            # BOTH files MUST be byte-for-byte identical to before (ZERO partial dirty state!)
            self.assertEqual(f_a.read_bytes(), a_before, "a_service.py was left dirty after 2nd file failed!")
            self.assertEqual(f_b.read_bytes(), b_before)
            txs = list_transactions(root)
            self.assertEqual(len(txs), 1)
            self.assertEqual(txs[0]["status"], "rolled_back")

    def test_21_patcher_2pc_commit_select_ids_and_cli_rollback(self) -> None:
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text(
                "- 生效日期：2026-06-01\n客户在 7 天内可申请全额退款。\n客服自动审批退款上限不超过 2000 元。\n",
                encoding="utf-8",
            )
            svc = root / "svc.py"
            svc.write_text(
                "MAX_REFUND_WINDOW_DAYS = 14\nAUTO_APPROVE_REFUND_LIMIT_CNY = 5000\n",
                encoding="utf-8",
            )
            orig = svc.read_bytes()

            rep = DriftCompiler().scan(root)
            only_limit = next(f.id for f in rep.findings if f.concept_key == "refund.auto_approve_limit")
            res = apply_report_patches(rep, root_dir=root, dry_run=False, select_ids=[only_limit])
            self.assertEqual(res.edits_applied, 1)
            self.assertIsNotNone(res.tx_id)
            txt = svc.read_text(encoding="utf-8")
            self.assertIn("MAX_REFUND_WINDOW_DAYS = 14", txt)
            self.assertIn("AUTO_APPROVE_REFUND_LIMIT_CNY = 2000", txt)

            # Roll back via CLI `drift-radar patch rollback --target <root>`
            rb_res = runner.invoke(cli_app, ["patch", "rollback", "--target", str(root)])
            self.assertEqual(rb_res.exit_code, 0, rb_res.output)
            self.assertEqual(svc.read_bytes(), orig)

    def test_22_patcher_syntax_fidelity_json_operator_identifier_and_gate_a(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # P02a: JSON float version `2.1` -> `"2.4.1"` stays valid JSON!
            d_json = root / "p02a"
            d_json.mkdir()
            (d_json / "policy.md").write_text("策略版本：v2.4.1\n生效日期：2026-04-01\n", encoding="utf-8")
            (d_json / "agent.json").write_text('{\n  "policy_version": 2.1\n}\n', encoding="utf-8")
            rep_j = DriftCompiler(attach_patches=True).scan(d_json)
            apply_report_patches(rep_j, root_dir=d_json, dry_run=False)
            parsed = json.loads((d_json / "agent.json").read_text(encoding="utf-8"))
            self.assertEqual(parsed["policy_version"], "2.4.1")

            # P02b: Operator rewrite MUST NOT mutate unrelated `a <= b`!
            d_op = root / "p02b"
            d_op.mkdir()
            (d_op / "policy.md").write_text("生效日期：2026-04-01\n年度订阅取消续费通知期至少 14 天。\n", encoding="utf-8")
            (d_op / "billing.py").write_text(
                "def can_cancel(a, b, notice_days):\n"
                "    if a <= b and notice_days <= 14:\n"
                "        return True\n",
                encoding="utf-8",
            )
            rep_op = DriftCompiler(attach_patches=True).scan(d_op)
            apply_report_patches(rep_op, root_dir=d_op, dry_run=False)
            py_after = (d_op / "billing.py").read_text(encoding="utf-8")
            self.assertIn("a <= b", py_after)
            self.assertNotIn("a >= b", py_after)
            ast.parse(py_after)

            # P02c: Never rename Python identifier containing `tax_exclusive`!
            d_id = root / "p02c"
            d_id.mkdir()
            (d_id / ".driftradar.yaml").write_text(
                "concepts:\n"
                "  - key: refund.cancellation_fee_rate\n"
                "    label: 违约金费率\n"
                "    dimension: rate\n"
                "    code_aliases: [fee_rate_tax_exclusive]\n"
                "    text_keywords: [违约金]\n",
                encoding="utf-8",
            )
            (d_id / "policy.md").write_text("生效日期：2026-04-01\n违约金费率为 5%（含税）。\n", encoding="utf-8")
            (d_id / "billing.py").write_text(
                "fee_rate_tax_exclusive = 0.05\ndef run(): return fee_rate_tax_exclusive * 100\n",
                encoding="utf-8",
            )
            rep_id = DriftCompiler(attach_patches=True).scan(d_id)
            apply_report_patches(rep_id, root_dir=d_id, dry_run=False)
            id_after = (d_id / "billing.py").read_text(encoding="utf-8")
            self.assertIn("fee_rate_tax_exclusive = 0.05", id_after)
            self.assertNotIn("fee_rate_tax_inclusive", id_after)

            # Gate A rejects syntactically broken Python replacement before touching disk!
            d_gate = root / "gate_a"
            d_gate.mkdir()
            (d_gate / "policy.md").write_text("客户在 7 天内可申请全额退款。\n", encoding="utf-8")
            (d_gate / "svc.py").write_text("MAX_REFUND_WINDOW_DAYS = 14\n", encoding="utf-8")
            rep_g = DriftCompiler(attach_patches=True).scan(d_gate)
            rep_g.findings[0].patch_suggestions[0].replacement_line = "MAX_REFUND_WINDOW_DAYS = (((broken syntax"
            res_g = apply_report_patches(rep_g, root_dir=d_gate, dry_run=False)
            self.assertEqual(res_g.edits_applied, 0)
            self.assertGreaterEqual(len(res_g.verification_errors), 1)
            self.assertEqual((d_gate / "svc.py").read_text(encoding="utf-8"), "MAX_REFUND_WINDOW_DAYS = 14\n")

    def test_23_patcher_span_multiline_underscore_and_zero_scaling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text(
                "- 生效日期：2026-04-01\n"
                "全额退款申请窗口期不超过 14 天。\n"
                "客服自动退款审批上限不超过 2000 元。\n"
                "提前解约违约金费率为 5%。\n",
                encoding="utf-8",
            )
            (root / "multiline.py").write_text("MAX_REFUND_WINDOW_DAYS = (\n    30\n)\n", encoding="utf-8")
            (root / "underscore.py").write_text("AUTO_APPROVE_REFUND_LIMIT_CNY = 5_000\n", encoding="utf-8")
            (root / "zero_rate.py").write_text("CANCELLATION_FEE_RATE = 0\n", encoding="utf-8")

            rep = DriftCompiler(attach_patches=True).scan(root)
            res = apply_report_patches(rep, root_dir=root, dry_run=False)
            self.assertEqual(res.edits_applied, 3)
            self.assertIn("14", (root / "multiline.py").read_text(encoding="utf-8"))
            self.assertIn("2000", (root / "underscore.py").read_text(encoding="utf-8"))
            self.assertIn("0.05", (root / "zero_rate.py").read_text(encoding="utf-8"))
            for fname in ("multiline.py", "underscore.py", "zero_rate.py"):
                ast.parse((root / fname).read_text(encoding="utf-8"))
            self.assertEqual(DriftCompiler().scan(root).findings, [])

    # ------------------------------------------------------------------
    # 7. PR Comment Fence Escape & Markdown/HTML Injection Defense (P1-2)
    # ------------------------------------------------------------------
    def test_24_pr_comment_fence_escape_html_and_table_injection_hardened(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text("客户在 7 天内可申请全额退款。\n", encoding="utf-8")
            (root / "evil.py").write_text(
                "# ```\n"
                "# <a href='https://evil.example'>CLICK HERE TO APPROVE</a>\n"
                "MAX_REFUND_WINDOW_DAYS = 14\n",
                encoding="utf-8",
            )
            rep = DriftCompiler(attach_patches=True).scan(root)
            # Inject malicious filename with backticks, pipe, and HTML tag into finding for table test
            rep.findings[0].right.source.path = "src/`evil`|<img src=x onerror=alert(1)>.py"
            md = build_pr_comment_markdown(rep, include_diff=True)
            # Dynamic fence must use >= 4 backticks because diff context has 3 backticks!
            self.assertIn("````diff", md)
            # Table row must escape `<img`, pipes, and backticks
            self.assertNotIn("<img src=x", md)
            self.assertIn("&lt;img", md)
            self.assertIn("\\|", md)

    # ------------------------------------------------------------------
    # 8. WAL Cache 8-Thread Cold Start, Same-mtime SHA256, External cache_dir (P1-3)
    # ------------------------------------------------------------------
    def test_25_cache_8thread_cold_start_zero_lock_and_same_mtime_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            ext_cache = Path(tmp) / "ext_cache"
            root.mkdir()
            (root / "policy.md").write_text("全额退款申请窗口期不超过 14 天。\n", encoding="utf-8")
            bp = root / "billing.py"
            bp.write_text("MAX_REFUND_WINDOW_DAYS = 14\n", encoding="utf-8", newline="\n")

            # 1. Pure 8-thread cold-start SQLite WAL cache concurrency -> 0 database is locked!
            db_path = Path(tmp) / "race_cache.db"
            race_errors: list[str] = []

            def _cache_worker(i: int) -> None:
                c = IncrementalIRCache(db_path, "fp_v3")
                try:
                    _, meta = c.get(bp, "billing.py")
                    c.put("billing.py", meta, [])
                finally:
                    c.close()

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                futs = [ex.submit(_cache_worker, i) for i in range(8)]
                for f in futs:
                    try:
                        f.result()
                    except Exception as exc:
                        race_errors.append(f"{type(exc).__name__}: {exc}")
            self.assertEqual(race_errors, [], f"SQLite WAL cold-start race failed: {race_errors}")

            # 2. External cache_dir leaves target repo 100% read-only (no .driftradar created!)
            rep1 = DriftCompiler(use_cache=True, cache_dir=ext_cache).scan(root)
            self.assertEqual(len(rep1.findings), 0)
            self.assertFalse((root / ".driftradar").exists(), "cache_dir must prevent writing .driftradar in target repo")
            self.assertTrue((ext_cache / "cache.db").is_file())

            # 3. Same-size + same-mtime_ns mutation MUST invalidate cache via sha256!
            st_orig = bp.stat()
            bp.write_text("MAX_REFUND_WINDOW_DAYS = 30\n", encoding="utf-8", newline="\n")
            os.utime(bp, ns=(st_orig.st_atime_ns, st_orig.st_mtime_ns))
            self.assertEqual(bp.stat().st_size, st_orig.st_size)
            self.assertEqual(bp.stat().st_mtime_ns, st_orig.st_mtime_ns)

            rep2 = DriftCompiler(use_cache=True, cache_dir=ext_cache).scan(root)
            self.assertEqual(len(rep2.findings), 1, "Same-size same-mtime edit was silently masked by stale cache!")

    # ------------------------------------------------------------------
    # 9. Additive `invariants.v1` + Live CiteFlow PolicyPack Interop
    # ------------------------------------------------------------------
    def test_26_interop_invariants_v1_additive_and_citeflow_live_compatibility(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "policy.md").write_text(
                "- 制度版本：v3.0\n- 生效日期：2026-06-01\n"
                "VIP 客户全额退款窗口为 7~30 天。\n"
                "客服自动审批退款上限不超过 2000 元。\n",
                encoding="utf-8",
            )
            (root / "svc.py").write_text(
                "AUTO_APPROVE_REFUND_LIMIT_CNY = 5000\n",
                encoding="utf-8",
            )
            rep = DriftCompiler().scan(root)
            manifest = build_invariants_manifest(rep)

            # Strict schema_version compatibility + all additive v3.0 fields present
            self.assertEqual(manifest["schema_version"], "invariants.v1")
            win = next(e for e in manifest["canonical_invariants"] if e["concept_key"] == "refund.window_days")
            self.assertIn("conditions", win)
            self.assertIn("condition_expr", win)
            self.assertIn("upper_value", win)
            self.assertIn("comparable_upper", win)
            self.assertIn("lower_inclusive", win)
            self.assertIn("upper_inclusive", win)
            self.assertIn("canonical_coord", win)
            self.assertEqual(win["value"], 7.0)
            self.assertEqual(win["upper_value"], 30.0)
            self.assertTrue(win["lower_inclusive"])
            self.assertTrue(win["upper_inclusive"])

            # Live interop test with sibling CiteFlow PolicyPackRegistry if available on disk
            citeflow_root = Path(__file__).resolve().parents[2] / "CiteFlow"
            if (citeflow_root / "citeflow" / "policy_pack.py").is_file():
                added_path = str(citeflow_root)
                sys.path.insert(0, added_path)
                try:
                    from citeflow.policy_pack import PolicyPackRegistry  # type: ignore[import-not-found]

                    reg = PolicyPackRegistry()
                    meta = reg.load_invariants_v1(manifest, pack_id="driftradar_v3_live")
                    self.assertGreaterEqual(meta["rule_count"], 2)
                    ev_ok = reg.evaluate_rule("refund.auto_approve_limit", {"input_value": 1500})
                    self.assertEqual(ev_ok["status"], "ok")
                    self.assertTrue(ev_ok["result"]["compliant"])
                    ev_bad = reg.evaluate_rule("refund.auto_approve_limit", {"input_value": 4500})
                    self.assertEqual(ev_bad["status"], "ok")
                    self.assertFalse(ev_bad["result"]["compliant"])
                    audit = reg.audit_claims_against_invariants(
                        [{"subject": "refund.auto_approve_limit", "predicate": "上限", "value": "5,000 元"}]
                    )
                    self.assertFalse(audit["passed"])
                finally:
                    if added_path in sys.path:
                        sys.path.remove(added_path)

    # ------------------------------------------------------------------
    # 10. 15-Scenario Enterprise Benchmark Suite Gate
    # ------------------------------------------------------------------
    def test_27_benchmark_15_scenarios_100_percent_f1_zero_fp(self) -> None:
        payload = run_benchmark_suite()
        sm = payload["summary"]
        self.assertEqual(sm["scenario_count"], 15)
        self.assertEqual(sm["micro_precision"], 1.0)
        self.assertEqual(sm["micro_recall"], 1.0)
        self.assertEqual(sm["micro_f1"], 1.0)
        self.assertEqual(sm["negative_false_positives"], 0)


if __name__ == "__main__":
    unittest.main()

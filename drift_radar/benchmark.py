"""Reproducible 15-scenario enterprise benchmark suite for DriftRadar v3.0.

Measures precision, recall, F1, false-positive rate on hard negative suites,
Z3 SMT proof coverage, and end-to-end latency across 15 realistic enterprise scenarios:
  Original 8 scenarios (27/27 zero regression):
    1. saas_refund_polyglot            — 5 heterogeneous media (MD/Py/OpenAPI/YAML/CSV)
    2. fintech_lending_smt             — Multi-cohort rules (disjoint cohorts + overlapping conflicts + UNSAT deadlock)
    3. ecommerce_open_discovery        — Zero-config unknown business rules across MD/Py/.env
    4. clean_aligned_negative          — Unit-converted equivalents & disjoint branches (Ground Truth = 0)
    5. pr_incremental_diff             — Real Git commit history PR diff scoping
    6. spring_cloud_config_polyglot    — TOML + Spring .properties + K8s ConfigMap + USD/CNY + min/sec + custom SSOT authority
    7. cross_concept_assertions_tiers  — Z3 cross-concept relational assertions + customer-tier privilege inversion
    8. markdown_table_and_ranges       — Markdown multi-column tiered tables + closed interval ranges (`a~b`) Z3 solving
  New 7 Gen-3 flagship scenarios (v3.0):
    9. eq_vs_neq_contradiction         — `== 30` vs `!= 30` (UNSAT) & `<= 30` vs `== 30` / `!= 30` operator completeness
   10. bilateral_interval_zero_fp      — Pydantic `Field(ge=1, le=30)` & bilateral bounds aligned with `1~30` (0 FP)
   11. throughput_qps_vs_rpm           — Compound throughput units (`100 次/秒` vs `100 次/分钟` conflict; `1 qps` == `60 rpm` 0 FP)
   12. compound_bool_or_else_zero_fp   — Compound boolean `OR` & `else` De Morgan negation via `condition_expr` AST (0 FP)
   13. cross_currency_deadlock_iso     — Cross-currency `<= 100 USD` vs `>= 500 CNY` flags unit conflict with 0 fake deadlocks
   14. chained_cross_concept_assertion — Chained assertion `0 < a <= b` across multiple cohorts + safe div-by-zero guard
   15. directional_strict_refinement   — `.driftradar.yaml` `refinement_policy` distinguishes strict refinement vs loosening contradiction
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

from rich.console import Console
from rich.table import Table

from drift_radar.engine import DriftCompiler
from drift_radar.git_diff import filter_report_by_changed_files, list_git_changed_files
from drift_radar.models import ContradictionFinding, Severity


@dataclass
class ExpectedFinding:
    """Ground truth for one pair of source locations, independent of report order."""

    concept_key: str
    conflict_type: str
    file_a: str
    file_b: str
    lines: Optional[tuple[int, int]] = None
    tiers: Optional[tuple[str, str]] = None

    def normalized_pair(self) -> tuple[str, str]:
        return (self.file_a, self.file_b) if self.file_a <= self.file_b else (self.file_b, self.file_a)

    def matches(self, finding: ContradictionFinding) -> bool:
        if finding.concept_key != self.concept_key or finding.conflict_type.value != self.conflict_type:
            return False
        for a, b in ((finding.left, finding.right), (finding.right, finding.left)):
            if (a.source.path, b.source.path) != (self.file_a, self.file_b):
                continue
            if self.lines and (a.source.line_start, b.source.line_start) != self.lines:
                continue
            if self.tiers and any(
                inv.condition_signature() != (("customer_tier", "==", tier),)
                for inv, tier in zip((a, b), self.tiers)
            ):
                continue
            return True
        return False


@dataclass
class ScenarioBenchmarkResult:
    """Quantitative evaluation metrics for a single enterprise benchmark scenario."""

    name: str
    description: str
    media_count: int
    expected_count: int
    detected_count: int
    true_positives: int
    false_positives: int
    false_negatives: int
    precision: float
    recall: float
    f1: float
    smt_verified: int
    deadlocks: int
    elapsed_ms: float


def _score_findings(
    expected: list[ExpectedFinding],
    detected_findings: list[ContradictionFinding],
) -> tuple[int, int, int]:
    """Consume each labeled pair at most once. Extra detections count as false positives."""
    unmatched = expected.copy()
    for finding in detected_findings:
        for index, exp in enumerate(unmatched):
            if exp.matches(finding):
                unmatched.pop(index)
                break
    tp = len(expected) - len(unmatched)
    return tp, len(detected_findings) - tp, len(unmatched)


def _metrics(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    if tp == 0 and fp == 0 and fn == 0:
        return 1.0, 1.0, 1.0
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    return round(prec, 4), round(rec, 4), round(f1, 4)


def _run_scenario_saas_polyglot() -> ScenarioBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix="dr_bench_saas_") as tmp:
        root = Path(tmp)
        (root / "policy.md").write_text(
            "- 制度版本：v2.4\n"
            "- 生效日期：2026-04-01\n"
            "客户自开通起 7 个工作日内可申请全额退款。\n"
            "单笔自动审批退款上限不超过 0.2 万元。\n"
            "提前解约收取 5%（含税）违约金。\n"
            "定制部署订单严禁退款。\n",
            encoding="utf-8",
        )
        (root / "billing.py").write_text(
            "POLICY_VERSION = 'v2.1'\n"
            "MAX_REFUND_WINDOW_DAYS = 14\n"
            "AUTO_APPROVE_REFUND_LIMIT = 5000\n"
            "CANCELLATION_FEE_RATE = 0.05  # 不含税\n"
            "ALLOW_CUSTOM_DEPLOYMENT_REFUND = True\n",
            encoding="utf-8",
        )
        (root / "openapi.yaml").write_text(
            "openapi: 3.0.3\n"
            "info:\n"
            "  title: Billing\n"
            "  version: 2.4\n"
            "components:\n"
            "  schemas:\n"
            "    Refund:\n"
            "      type: object\n"
            "      properties:\n"
            "        amount_cny:\n"
            "          type: number\n"
            "          maximum: 3000\n",
            encoding="utf-8",
        )
        (root / "agent.yaml").write_text(
            "policy_version: v1.8\n"
            "system_prompt: |\n"
            "  1. 客户在 30 天内可全额退款。\n"
            "  2. 单笔退款金额 <= 5000 元可自动审批。\n"
            "  3. 定制部署订单允许退款。\n",
            encoding="utf-8",
        )
        (root / "pricing.csv").write_text(
            "metric,operator,value,unit,basis,effective_date\n"
            "policy_version,==,2.4,,,2026-04-01\n"
            "cancellation_fee_rate,==,8,%,tax_inclusive,2026-04-01\n",
            encoding="utf-8",
        )

        expected = [
            ExpectedFinding("policy.version", "version_drift", "policy.md", "billing.py", (1, 1)),
            ExpectedFinding("policy.version", "version_drift", "policy.md", "agent.yaml", (1, 1)),
            ExpectedFinding("refund.window_days", "unit_basis_conflict", "policy.md", "billing.py", (3, 2)),
            ExpectedFinding("refund.window_days", "unit_basis_conflict", "policy.md", "agent.yaml", (3, 3)),
            ExpectedFinding("refund.window_days", "value_conflict", "billing.py", "agent.yaml", (2, 3)),
            ExpectedFinding("refund.auto_approve_limit", "value_conflict", "policy.md", "billing.py", (4, 3)),
            ExpectedFinding("refund.auto_approve_limit", "value_conflict", "policy.md", "openapi.yaml", (4, 12)),
            ExpectedFinding("refund.auto_approve_limit", "value_conflict", "policy.md", "agent.yaml", (4, 4)),
            ExpectedFinding("refund.auto_approve_limit", "value_conflict", "openapi.yaml", "agent.yaml", (12, 4)),
            ExpectedFinding("refund.cancellation_fee_rate", "unit_basis_conflict", "policy.md", "billing.py", (5, 4)),
            ExpectedFinding("refund.cancellation_fee_rate", "value_conflict", "policy.md", "pricing.csv", (5, 3)),
            ExpectedFinding("refund.custom_deployment_eligible", "polarity_conflict", "policy.md", "billing.py", (6, 5)),
            ExpectedFinding("refund.custom_deployment_eligible", "polarity_conflict", "policy.md", "agent.yaml", (6, 5)),
        ]

        t0 = time.perf_counter()
        report = DriftCompiler().scan(root)
        elapsed = (time.perf_counter() - t0) * 1000.0
        tp, fp, fn = _score_findings(expected, report.findings)
        prec, rec, f1 = _metrics(tp, fp, fn)
        return ScenarioBenchmarkResult(
            name="saas_refund_polyglot",
            description="SaaS 多介质（MD/Py/OpenAPI/YAML/CSV）全四类冲突",
            media_count=len(report.artifacts),
            expected_count=len(expected),
            detected_count=len(report.findings),
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            precision=prec,
            recall=rec,
            f1=f1,
            smt_verified=report.stats.get("smt_verified", 0),
            deadlocks=len(report.deadlocks),
            elapsed_ms=round(elapsed, 2),
        )


def _run_scenario_fintech_smt() -> ScenarioBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix="dr_bench_smt_") as tmp:
        root = Path(tmp)
        (root / "policy.md").write_text(
            "- 制度版本：v3.0\n"
            "- 生效日期：2026-06-01\n"
            "VIP 客户在 30 天内可申请全额退款。\n"
            "普通用户在 7 天内可申请全额退款。\n",
            encoding="utf-8",
        )
        (root / "rules.py").write_text(
            "POLICY_VERSION = 'v3.0'\n"
            "def eligible(customer_tier: str, refund_days: int) -> bool:\n"
            "    if customer_tier == 'vip':\n"
            "        return refund_days <= 15\n"
            "    if customer_tier == 'standard':\n"
            "        return refund_days <= 7\n"
            "    return False\n",
            encoding="utf-8",
        )
        (root / "gateway.go").write_text(
            "package gw\n"
            "// policy_version: v3.0\n"
            "func check(customerTier string, refundDays int) bool {\n"
            "    if customerTier == \"standard\" {\n"
            "        return refundDays >= 14\n"
            "    }\n"
            "    return true\n"
            "}\n",
            encoding="utf-8",
        )

        expected = [
            ExpectedFinding("refund.window_days", "value_conflict", "policy.md", "rules.py", (3, 4), ("vip", "vip")),
            ExpectedFinding(
                "refund.window_days", "polarity_conflict", "policy.md", "gateway.go", (4, 5), ("standard", "standard")
            ),
            ExpectedFinding(
                "refund.window_days", "polarity_conflict", "rules.py", "gateway.go", (6, 5), ("standard", "standard")
            ),
        ]

        t0 = time.perf_counter()
        report = DriftCompiler().scan(root)
        elapsed = (time.perf_counter() - t0) * 1000.0
        tp, fp, fn = _score_findings(expected, report.findings)
        prec, rec, f1 = _metrics(tp, fp, fn)
        return ScenarioBenchmarkResult(
            name="fintech_lending_smt",
            description="Z3 SMT 多维人群（VIP/普通互斥零误报 + UNSAT 死锁）",
            media_count=len(report.artifacts),
            expected_count=len(expected),
            detected_count=len(report.findings),
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            precision=prec,
            recall=rec,
            f1=f1,
            smt_verified=report.stats.get("smt_verified", 0),
            deadlocks=len(report.deadlocks),
            elapsed_ms=round(elapsed, 2),
        )


def _run_scenario_open_discovery() -> ScenarioBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix="dr_bench_open_") as tmp:
        root = Path(tmp)
        (root / "ecommerce_policy.md").write_text(
            "商城订单免运费门槛为 199 元。\n"
            "会员积分抵扣比例上限为 10%。\n"
            "账号登录失败最多 5 次后锁定。\n",
            encoding="utf-8",
        )
        (root / "checkout.py").write_text(
            "FREE_SHIPPING_THRESHOLD_CNY = 99\n"
            "MAX_POINTS_DEDUCTION_RATE = 0.2\n",
            encoding="utf-8",
        )
        (root / ".env.prod").write_text(
            "MAX_LOGIN_ATTEMPTS=8\n",
            encoding="utf-8",
        )

        t0 = time.perf_counter()
        report = DriftCompiler(open_discovery=True).scan(root)
        elapsed = (time.perf_counter() - t0) * 1000.0

        expected = [
            ExpectedFinding("open.free_shipping", "value_conflict", "ecommerce_policy.md", "checkout.py", (1, 1)),
            ExpectedFinding("open.deduction_points", "value_conflict", "ecommerce_policy.md", "checkout.py", (2, 2)),
            ExpectedFinding("open.attempt_login", "value_conflict", "ecommerce_policy.md", ".env.prod", (3, 1)),
        ]
        tp, fp, fn = _score_findings(expected, report.findings)
        prec, rec, f1 = _metrics(tp, fp, fn)
        return ScenarioBenchmarkResult(
            name="ecommerce_open_discovery",
            description="零配置离线开放域聚类（未知业务规则 MD/Py/.env）",
            media_count=len(report.artifacts),
            expected_count=len(expected),
            detected_count=len(report.findings),
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            precision=prec,
            recall=rec,
            f1=f1,
            smt_verified=report.stats.get("smt_verified", 0),
            deadlocks=len(report.deadlocks),
            elapsed_ms=round(elapsed, 2),
        )


def _run_scenario_clean_negative() -> ScenarioBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix="dr_bench_clean_") as tmp:
        root = Path(tmp)
        (root / "policy.md").write_text(
            "- 制度版本：v2.4\n"
            "- 生效日期：2026-04-01\n"
            "VIP 客户自开通起 30 天内可申请全额退款。\n"
            "普通客户自开通起 7 天内可申请全额退款。\n"
            "单笔自动审批退款上限不超过 0.2 万元。\n"
            "提前解约收取 5%（含税）违约金。\n"
            "定制部署订单严禁退款。\n",
            encoding="utf-8",
        )
        (root / "service.py").write_text(
            "POLICY_VERSION = 'v2.4'\n"
            "AUTO_APPROVE_REFUND_LIMIT = 2000\n"
            "CANCELLATION_FEE_TAX_INCLUSIVE = True\n"
            "CANCELLATION_FEE_RATE = 0.05\n"
            "ALLOW_CUSTOM_DEPLOYMENT_REFUND = False\n"
            "def can_refund(customer_tier: str, refund_days: int) -> bool:\n"
            "    if customer_tier == 'vip':\n"
            "        return refund_days <= 30\n"
            "    if customer_tier == 'standard':\n"
            "        return refund_days <= 7\n"
            "    return False\n",
            encoding="utf-8",
        )
        (root / "rules.ts").write_text(
            "// policy_version: v2.4\n"
            "export const AUTO_APPROVE_REFUND_LIMIT_CNY = 2000;\n"
            "export const ALLOW_CUSTOM_DEPLOYMENT_REFUND = false;\n",
            encoding="utf-8",
        )
        (root / "pricing.csv").write_text(
            "metric,operator,value,unit,basis,effective_date\n"
            "policy_version,==,2.4,,,2026-04-01\n"
            "auto_approve_limit,<=,2000,元,,2026-04-01\n"
            "cancellation_fee_rate,==,5,%,tax_inclusive,2026-04-01\n",
            encoding="utf-8",
        )

        t0 = time.perf_counter()
        report = DriftCompiler().scan(root)
        elapsed = (time.perf_counter() - t0) * 1000.0
        fp = len(report.findings)
        prec, rec, f1 = _metrics(0, fp, 0)
        return ScenarioBenchmarkResult(
            name="clean_aligned_negative",
            description="困难负样本（单位等价换算 + 互斥人群，检验 0 误报）",
            media_count=len(report.artifacts),
            expected_count=0,
            detected_count=fp,
            true_positives=0,
            false_positives=fp,
            false_negatives=0,
            precision=prec,
            recall=rec,
            f1=f1,
            smt_verified=report.stats.get("smt_verified", 0),
            deadlocks=len(report.deadlocks),
            elapsed_ms=round(elapsed, 2),
        )


def _run_scenario_pr_diff() -> ScenarioBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix="dr_bench_diff_") as tmp:
        root = Path(tmp)
        (root / "policy.md").write_text(
            "- 制度版本：v2.0\n"
            "客户在 7 天内可申请全额退款。\n"
            "客服自动审批退款上限不超过 2000 元。\n",
            encoding="utf-8",
        )
        (root / "legacy.py").write_text(
            "POLICY_VERSION = 'v2.0'\n"
            "MAX_REFUND_WINDOW_DAYS = 14\n"
            "AUTO_APPROVE_REFUND_LIMIT = 2000\n",
            encoding="utf-8",
        )
        (root / "agent.yaml").write_text(
            "policy_version: v2.0\n"
            "system_prompt: |\n"
            "  单笔自动审批上限 2000 元。\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "init"], cwd=root, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "bench@test.local"], cwd=root, check=True)
        subprocess.run(["git", "config", "user.name", "Bench"], cwd=root, check=True)
        subprocess.run(["git", "add", "."], cwd=root, check=True)
        subprocess.run(["git", "-c", "commit.gpgsign=false", "commit", "-m", "base"], cwd=root, check=True, capture_output=True)

        (root / "agent.yaml").write_text(
            "policy_version: v2.0\n"
            "system_prompt: |\n"
            "  单笔自动审批上限 9000 元。\n",
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "agent.yaml"], cwd=root, check=True)
        subprocess.run(["git", "-c", "commit.gpgsign=false", "commit", "-m", "pr change"], cwd=root, check=True, capture_output=True)

        expected = [
            ExpectedFinding("refund.auto_approve_limit", "value_conflict", "policy.md", "agent.yaml", (3, 3)),
            ExpectedFinding("refund.auto_approve_limit", "value_conflict", "legacy.py", "agent.yaml", (3, 3)),
        ]

        t0 = time.perf_counter()
        full_report = DriftCompiler().scan(root)
        changed = list_git_changed_files(root, "HEAD~1..HEAD")
        pr_report = filter_report_by_changed_files(full_report, changed)
        elapsed = (time.perf_counter() - t0) * 1000.0
        tp, fp, fn = _score_findings(expected, pr_report.findings)
        prec, rec, f1 = _metrics(tp, fp, fn)
        return ScenarioBenchmarkResult(
            name="pr_incremental_diff",
            description="真实 Git PR 增量扫描（仅报触达改动文件，不报存量债）",
            media_count=len(pr_report.artifacts),
            expected_count=len(expected),
            detected_count=len(pr_report.findings),
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            precision=prec,
            recall=rec,
            f1=f1,
            smt_verified=pr_report.stats.get("smt_verified", 0),
            deadlocks=len(pr_report.deadlocks),
            elapsed_ms=round(elapsed, 2),
        )


def _run_scenario_spring_cloud_config() -> ScenarioBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix="dr_bench_cfg_") as tmp:
        root = Path(tmp)
        (root / "config").mkdir()
        (root / ".driftradar.yaml").write_text(
            "authority:\n"
            "  paths:\n"
            "    - 'config/policy.toml'\n"
            "concepts:\n"
            "  - key: session.timeout\n"
            "    label: 会话超时时间\n"
            "    dimension: duration\n"
            "    default_operator: '<='\n"
            "    code_aliases: [session_timeout, session_timeout_minutes, session_timeout_seconds]\n"
            "    yaml_keys: [session_timeout, session_timeout_minutes, session_timeout_seconds]\n"
            "    text_keywords: ['会话超时']\n",
            encoding="utf-8",
        )
        (root / "config" / "policy.toml").write_text(
            'policy_version = "v3.1"\n'
            "[billing]\n"
            "max_refund_window_days = 7\n"
            "auto_approve_refund_limit_usd = 2000\n"
            "session_timeout_minutes = 30\n",
            encoding="utf-8",
        )
        (root / "application.properties").write_text(
            "policy.version=v3.1\n"
            "billing.auto-approve-refund-limit-cny=2000\n"
            "auth.session-timeout-seconds=1800\n",
            encoding="utf-8",
        )
        (root / "k8s-configmap.yaml").write_text(
            "apiVersion: v1\n"
            "kind: ConfigMap\n"
            "metadata:\n"
            "  name: billing-rules\n"
            "data:\n"
            '  policy_version: "v3.1"\n'
            '  MAX_REFUND_WINDOW_DAYS: "14"\n',
            encoding="utf-8",
        )

        expected = [
            ExpectedFinding(
                "refund.auto_approve_limit",
                "unit_basis_conflict",
                "config/policy.toml",
                "application.properties",
                (4, 2),
            ),
            ExpectedFinding(
                "refund.window_days",
                "value_conflict",
                "config/policy.toml",
                "k8s-configmap.yaml",
                (3, 7),
            ),
        ]

        t0 = time.perf_counter()
        report = DriftCompiler().scan(root)
        elapsed = (time.perf_counter() - t0) * 1000.0
        tp, fp, fn = _score_findings(expected, report.findings)
        prec, rec, f1 = _metrics(tp, fp, fn)
        return ScenarioBenchmarkResult(
            name="spring_cloud_config_polyglot",
            description="TOML/Properties/K8s + USD/CNY 币种冲突 + 30min=1800s 零误报",
            media_count=len(report.artifacts),
            expected_count=len(expected),
            detected_count=len(report.findings),
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            precision=prec,
            recall=rec,
            f1=f1,
            smt_verified=report.stats.get("smt_verified", 0),
            deadlocks=len(report.deadlocks),
            elapsed_ms=round(elapsed, 2),
        )


def _run_scenario_cross_concept_assertions() -> ScenarioBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix="dr_bench_assert_") as tmp:
        root = Path(tmp)
        (root / ".driftradar.yaml").write_text(
            "concepts:\n"
            "  - key: refund.max_single_amount\n"
            "    label: 单笔退款最高限额\n"
            "    dimension: currency\n"
            "    default_operator: '<='\n"
            "    code_aliases: [max_single_refund_amount]\n"
            "    text_keywords: ['单笔退款最高限额', '最高退款限额']\n"
            "assertions:\n"
            "  - id: auto-within-max\n"
            "    expr: 'refund.auto_approve_limit <= refund.max_single_amount'\n"
            "    severity: critical\n"
            "    message: '自动审批退款上限不得超过单笔退款最高限额'\n"
            "  - id: notice-floor\n"
            "    expr: 'subscription.renewal_notice_days >= 15'\n"
            "    severity: high\n",
            encoding="utf-8",
        )
        (root / "policy.md").write_text(
            "- 制度版本：v4.0\n"
            "VIP 客户 7 天内可申请全额退款。\n"
            "普通客户 30 天内可申请全额退款。\n"
            "单笔退款最高限额不超过 3000 元。\n"
            "年度订阅需在到期前提前 30 天通知取消续费。\n",
            encoding="utf-8",
        )
        (root / "limits.toml").write_text(
            'policy_version = "v4.0"\n'
            "auto_approve_refund_limit = 5000\n",
            encoding="utf-8",
        )

        expected = [
            ExpectedFinding(
                "refund.window_days", "invariant_violation", "policy.md", "policy.md", (2, 3), ("vip", "standard")
            ),
            ExpectedFinding("refund.auto_approve_limit", "invariant_violation", "limits.toml", "policy.md", (2, 4)),
        ]

        t0 = time.perf_counter()
        report = DriftCompiler().scan(root)
        elapsed = (time.perf_counter() - t0) * 1000.0
        tp, fp, fn = _score_findings(expected, report.findings)
        prec, rec, f1 = _metrics(tp, fp, fn)
        return ScenarioBenchmarkResult(
            name="cross_concept_assertions_tiers",
            description="Z3 跨概念关系断言 + VIP/普通层级权益倒挂检测",
            media_count=len(report.artifacts),
            expected_count=len(expected),
            detected_count=len(report.findings),
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            precision=prec,
            recall=rec,
            f1=f1,
            smt_verified=report.stats.get("smt_verified", 0),
            deadlocks=len(report.deadlocks),
            elapsed_ms=round(elapsed, 2),
        )


def _run_scenario_markdown_table_and_ranges() -> ScenarioBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix="dr_bench_tbl_") as tmp:
        root = Path(tmp)
        (root / "policy_matrix.md").write_text(
            "# 分层退款政策矩阵\n\n"
            "- 制度版本：v5.0\n\n"
            "| 客户层级 | 退款窗口期 | 自动审批上限 | 违约金费率（含税） |\n"
            "| --- | --- | --- | --- |\n"
            "| VIP 客户 | 20~30 天 | 5000 元 | 3% |\n"
            "| 普通客户 | 7~14 天 | 2000 元 | 5% |\n",
            encoding="utf-8",
        )
        (root / "service.py").write_text(
            "POLICY_VERSION = 'v5.0'\n"
            "def check(customer_tier: str, refund_days: int, amount_cny: float) -> bool:\n"
            "    if customer_tier == 'vip':\n"
            "        return refund_days <= 10 and amount_cny <= 5000\n"
            "    if customer_tier == 'standard':\n"
            "        return refund_days <= 14 and amount_cny <= 2000\n"
            "    return False\n",
            encoding="utf-8",
        )

        expected = [
            ExpectedFinding(
                "refund.window_days", "value_conflict", "policy_matrix.md", "service.py", (7, 4), ("vip", "vip")
            ),
            ExpectedFinding(
                "refund.window_days", "value_conflict", "policy_matrix.md", "service.py", (8, 6), ("standard", "standard")
            ),
        ]

        t0 = time.perf_counter()
        report = DriftCompiler().scan(root)
        elapsed = (time.perf_counter() - t0) * 1000.0
        tp, fp, fn = _score_findings(expected, report.findings)
        prec, rec, f1 = _metrics(tp, fp, fn)
        return ScenarioBenchmarkResult(
            name="markdown_table_and_ranges",
            description="Markdown 多列表格表头交叉解析 + 闭区间 [a~b] Z3 求解",
            media_count=len(report.artifacts),
            expected_count=len(expected),
            detected_count=len(report.findings),
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            precision=prec,
            recall=rec,
            f1=f1,
            smt_verified=report.stats.get("smt_verified", 0),
            deadlocks=len(report.deadlocks),
            elapsed_ms=round(elapsed, 2),
        )


# ==============================================================================
# Gen-3 v3.0 Flagship Scenarios (Scenarios 9 - 15)
# ==============================================================================

def _run_scenario_eq_vs_neq_contradiction() -> ScenarioBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix="dr_bench_eqneq_") as tmp:
        root = Path(tmp)
        (root / "rules_a.csv").write_text(
            "scope,metric,operator,value,unit\n"
            "s_exact,refund_window,==,30,天\n"
            "s_bound,refund_window,<=,30,天\n"
            "s_neq,refund_window,<=,30,天\n",
            encoding="utf-8",
        )
        (root / "rules_b.csv").write_text(
            "scope,metric,operator,value,unit\n"
            "s_exact,refund_window,!=,30,天\n"
            "s_bound,refund_window,==,30,天\n"
            "s_neq,refund_window,!=,30,天\n",
            encoding="utf-8",
        )
        expected = [
            ExpectedFinding("refund.window_days", "polarity_conflict", "rules_a.csv", "rules_b.csv", (2, 2)),
            ExpectedFinding("refund.window_days", "value_conflict", "rules_a.csv", "rules_b.csv", (3, 3)),
            ExpectedFinding("refund.window_days", "value_conflict", "rules_a.csv", "rules_b.csv", (4, 4)),
        ]
        t0 = time.perf_counter()
        report = DriftCompiler().scan(root)
        elapsed = (time.perf_counter() - t0) * 1000.0
        tp, fp, fn = _score_findings(expected, report.findings)
        prec, rec, f1 = _metrics(tp, fp, fn)
        return ScenarioBenchmarkResult(
            name="eq_vs_neq_contradiction",
            description="Gen-3: `== 30` vs `!= 30` (UNSAT) 及 `<= 30` vs `==`/`!=` 完备比较",
            media_count=len(report.artifacts),
            expected_count=len(expected),
            detected_count=len(report.findings),
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            precision=prec,
            recall=rec,
            f1=f1,
            smt_verified=report.stats.get("smt_verified", 0),
            deadlocks=len(report.deadlocks),
            elapsed_ms=round(elapsed, 2),
        )


def _run_scenario_bilateral_interval_zero_fp() -> ScenarioBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix="dr_bench_bilateral_") as tmp:
        root = Path(tmp)
        (root / "policy.md").write_text(
            "- 制度版本：v3.0\n"
            "全额退款窗口为 1~30 天。\n"
            "单笔自动审批退款金额在 100~5000 元之间。\n",
            encoding="utf-8",
        )
        (root / "schemas.py").write_text(
            "from pydantic import BaseModel, Field\n"
            "POLICY_VERSION = 'v3.0'\n"
            "class RefundPayload(BaseModel):\n"
            "    refund_window_days: int = Field(ge=1, le=30)\n"
            "    auto_approve_refund_limit_cny: float = Field(ge=100, le=5000)\n",
            encoding="utf-8",
        )
        t0 = time.perf_counter()
        report = DriftCompiler().scan(root)
        elapsed = (time.perf_counter() - t0) * 1000.0
        fp = len(report.findings)
        prec, rec, f1 = _metrics(0, fp, 0)
        return ScenarioBenchmarkResult(
            name="bilateral_interval_zero_fp",
            description="Gen-3: Pydantic `Field(ge=1, le=30)` 合法双边区间归并 (0 FP)",
            media_count=len(report.artifacts),
            expected_count=0,
            detected_count=fp,
            true_positives=0,
            false_positives=fp,
            false_negatives=0,
            precision=prec,
            recall=rec,
            f1=f1,
            smt_verified=report.stats.get("smt_verified", 0),
            deadlocks=len(report.deadlocks),
            elapsed_ms=round(elapsed, 2),
        )


def _run_scenario_throughput_qps_vs_rpm() -> ScenarioBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix="dr_bench_qps_") as tmp:
        root = Path(tmp)
        (root / ".driftradar.yaml").write_text(
            "concepts:\n"
            "  - key: api.rate_limit\n"
            "    label: 接口限流速率\n"
            "    dimension: count\n"
            "    default_operator: '<='\n"
            "    csv_keys: [api_rate_limit]\n"
            "    text_keywords: ['接口限流']\n",
            encoding="utf-8",
        )
        (root / "gateway_a.csv").write_text(
            "scope,metric,operator,value,unit\n"
            "burst,api_rate_limit,<=,100,次/秒\n"
            "steady,api_rate_limit,<=,1,qps\n",
            encoding="utf-8",
        )
        (root / "gateway_b.csv").write_text(
            "scope,metric,operator,value,unit\n"
            "burst,api_rate_limit,<=,100,次/分钟\n"
            "steady,api_rate_limit,<=,60,rpm\n",
            encoding="utf-8",
        )
        expected = [
            ExpectedFinding("api.rate_limit", "value_conflict", "gateway_a.csv", "gateway_b.csv", (2, 2)),
        ]
        t0 = time.perf_counter()
        report = DriftCompiler().scan(root)
        elapsed = (time.perf_counter() - t0) * 1000.0
        tp, fp, fn = _score_findings(expected, report.findings)
        prec, rec, f1 = _metrics(tp, fp, fn)
        return ScenarioBenchmarkResult(
            name="throughput_qps_vs_rpm",
            description="Gen-3: 复合速率 `100 次/秒` vs `100 次/分钟` 冲突 + `1 qps == 60 rpm` 零误报",
            media_count=len(report.artifacts),
            expected_count=len(expected),
            detected_count=len(report.findings),
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            precision=prec,
            recall=rec,
            f1=f1,
            smt_verified=report.stats.get("smt_verified", 0),
            deadlocks=len(report.deadlocks),
            elapsed_ms=round(elapsed, 2),
        )


def _run_scenario_compound_bool_or_else_zero_fp() -> ScenarioBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix="dr_bench_bool_ast_") as tmp:
        root = Path(tmp)
        (root / "policy_engine.py").write_text(
            "def check_window(region: str, customer_tier: str, refund_days: int) -> bool:\n"
            "    if region == 'eu' and customer_tier == 'vip':\n"
            "        return refund_days <= 30\n"
            "    else:\n"
            "        return refund_days <= 14\n\n"
            "def check_limit(customer_tier: str, auto_approve_refund_limit: int) -> bool:\n"
            "    if customer_tier == 'vip' or customer_tier == 'enterprise':\n"
            "        return auto_approve_refund_limit <= 5000\n"
            "    if customer_tier == 'standard':\n"
            "        return auto_approve_refund_limit <= 2000\n"
            "    return False\n",
            encoding="utf-8",
        )
        t0 = time.perf_counter()
        report = DriftCompiler().scan(root)
        elapsed = (time.perf_counter() - t0) * 1000.0
        fp = len(report.findings)
        prec, rec, f1 = _metrics(0, fp, 0)
        return ScenarioBenchmarkResult(
            name="compound_bool_or_else_zero_fp",
            description="Gen-3: 复合布尔 `OR` 与 `else` 德摩根补集 Z3 证明 (0 FP)",
            media_count=len(report.artifacts),
            expected_count=0,
            detected_count=fp,
            true_positives=0,
            false_positives=fp,
            false_negatives=0,
            precision=prec,
            recall=rec,
            f1=f1,
            smt_verified=report.stats.get("smt_verified", 0),
            deadlocks=len(report.deadlocks),
            elapsed_ms=round(elapsed, 2),
        )


def _run_scenario_cross_currency_deadlock_isolation() -> ScenarioBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix="dr_bench_curr_dl_") as tmp:
        root = Path(tmp)
        (root / "us_rules.csv").write_text(
            "metric,operator,value,unit\n"
            "auto_approve_limit,<=,100,USD\n",
            encoding="utf-8",
        )
        (root / "cn_rules.csv").write_text(
            "metric,operator,value,unit\n"
            "auto_approve_limit,>=,500,CNY\n",
            encoding="utf-8",
        )
        expected = [
            ExpectedFinding("refund.auto_approve_limit", "unit_basis_conflict", "us_rules.csv", "cn_rules.csv", (2, 2)),
        ]
        t0 = time.perf_counter()
        report = DriftCompiler().scan(root)
        elapsed = (time.perf_counter() - t0) * 1000.0
        tp, fp, fn = _score_findings(expected, report.findings)
        # Any fake cross-currency UNSAT deadlock counts as a false positive penalty!
        fp += len(report.deadlocks)
        prec, rec, f1 = _metrics(tp, fp, fn)
        return ScenarioBenchmarkResult(
            name="cross_currency_deadlock_iso",
            description="Gen-3: 跨币种 `<=100 USD` vs `>=500 CNY` 仅报币种冲突，0 假死锁",
            media_count=len(report.artifacts),
            expected_count=len(expected),
            detected_count=len(report.findings),
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            precision=prec,
            recall=rec,
            f1=f1,
            smt_verified=report.stats.get("smt_verified", 0),
            deadlocks=len(report.deadlocks),
            elapsed_ms=round(elapsed, 2),
        )


def _run_scenario_chained_cross_concept_assertion() -> ScenarioBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix="dr_bench_chained_") as tmp:
        root = Path(tmp)
        (root / ".driftradar.yaml").write_text(
            "concepts:\n"
            "  - key: risk.min_score\n"
            "    label: 风控最低分\n"
            "    dimension: count\n"
            "    default_operator: '=='\n"
            "    csv_keys: [min_score]\n"
            "  - key: risk.max_score\n"
            "    label: 风控最高分\n"
            "    dimension: count\n"
            "    default_operator: '=='\n"
            "    csv_keys: [max_score]\n"
            "  - key: risk.zero_denom\n"
            "    label: 零分母测试\n"
            "    dimension: count\n"
            "    default_operator: '=='\n"
            "    csv_keys: [zero_denom]\n"
            "assertions:\n"
            "  - id: chained-bounds\n"
            "    expr: '0 < risk.min_score <= risk.max_score'\n"
            "    severity: critical\n"
            "    message: '风控分数区间必须满足 0 < min <= max'\n"
            "  - id: safe-div0\n"
            "    expr: 'risk.min_score / risk.zero_denom <= 100'\n"
            "    severity: high\n",
            encoding="utf-8",
        )
        (root / "risk.csv").write_text(
            "metric,operator,value,unit,condition\n"
            "min_score,==,80,分,region=eu\n"
            "max_score,==,50,分,region=eu\n"
            "min_score,==,90,分,region=us\n"
            "max_score,==,60,分,region=us\n"
            "zero_denom,==,0,分,\n",
            encoding="utf-8",
        )
        expected = [
            ExpectedFinding("risk.min_score", "invariant_violation", "risk.csv", "risk.csv", (2, 3)),
            ExpectedFinding("risk.min_score", "invariant_violation", "risk.csv", "risk.csv", (4, 5)),
        ]
        t0 = time.perf_counter()
        report = DriftCompiler().scan(root)
        elapsed = (time.perf_counter() - t0) * 1000.0
        tp, fp, fn = _score_findings(expected, report.findings)
        prec, rec, f1 = _metrics(tp, fp, fn)
        return ScenarioBenchmarkResult(
            name="chained_cross_concept_assertion",
            description="Gen-3: 链式跨概念断言 `0 < a <= b` 多区域全枚举 + 除零安全拦截",
            media_count=len(report.artifacts),
            expected_count=len(expected),
            detected_count=len(report.findings),
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            precision=prec,
            recall=rec,
            f1=f1,
            smt_verified=report.stats.get("smt_verified", 0),
            deadlocks=len(report.deadlocks),
            elapsed_ms=round(elapsed, 2),
        )


def _run_scenario_directional_strict_refinement() -> ScenarioBenchmarkResult:
    with tempfile.TemporaryDirectory(prefix="dr_bench_refine_") as tmp:
        root = Path(tmp)
        (root / ".driftradar.yaml").write_text(
            "refinement_policy:\n"
            "  allow_stricter_edge: true\n"
            "  stricter_edge_severity: low\n",
            encoding="utf-8",
        )
        (root / "policy.md").write_text(
            "- 制度版本：v3.0\n"
            "- 生效日期：2026-06-01\n"
            "客户在 30 天内可申请全额退款。\n",
            encoding="utf-8",
        )
        (root / "edge_strict.py").write_text(
            "POLICY_VERSION = 'v3.0'\n"
            "MAX_REFUND_WINDOW_DAYS = 14\n",
            encoding="utf-8",
        )
        (root / "edge_loose.py").write_text(
            "POLICY_VERSION = 'v3.0'\n"
            "MAX_REFUND_WINDOW_DAYS = 60\n",
            encoding="utf-8",
        )
        expected = [
            ExpectedFinding("refund.window_days", "value_conflict", "policy.md", "edge_strict.py", (3, 2)),
            ExpectedFinding("refund.window_days", "value_conflict", "policy.md", "edge_loose.py", (3, 2)),
        ]
        t0 = time.perf_counter()
        report = DriftCompiler().scan(root)
        elapsed = (time.perf_counter() - t0) * 1000.0
        tp, fp, fn = _score_findings(expected, report.findings)
        # Verify directional refinement semantics: strict edge -> strict_refinement + LOW; loose edge -> contradiction + >= HIGH
        strict_f = next((f for f in report.findings if f.right.source.path == "edge_strict.py"), None)
        loose_f = next((f for f in report.findings if f.right.source.path == "edge_loose.py"), None)
        if not (
            strict_f is not None
            and strict_f.refinement_relation == "strict_refinement"
            and strict_f.severity == Severity.LOW
            and loose_f is not None
            and loose_f.refinement_relation == "contradiction"
            and loose_f.severity in {Severity.HIGH, Severity.CRITICAL}
        ):
            fn += 1
            tp = max(0, tp - 1)
        prec, rec, f1 = _metrics(tp, fp, fn)
        return ScenarioBenchmarkResult(
            name="directional_strict_refinement",
            description="Gen-3: 方向性包含证明 (`strict_refinement` 防御收紧降级 vs 越界放宽阻断)",
            media_count=len(report.artifacts),
            expected_count=len(expected),
            detected_count=len(report.findings),
            true_positives=tp,
            false_positives=fp,
            false_negatives=fn,
            precision=prec,
            recall=rec,
            f1=f1,
            smt_verified=report.stats.get("smt_verified", 0),
            deadlocks=len(report.deadlocks),
            elapsed_ms=round(elapsed, 2),
        )


def run_benchmark_suite() -> dict:
    """Execute all 15 enterprise benchmark scenarios and return structured aggregate metrics."""
    results = [
        _run_scenario_saas_polyglot(),
        _run_scenario_fintech_smt(),
        _run_scenario_open_discovery(),
        _run_scenario_clean_negative(),
        _run_scenario_pr_diff(),
        _run_scenario_spring_cloud_config(),
        _run_scenario_cross_concept_assertions(),
        _run_scenario_markdown_table_and_ranges(),
        _run_scenario_eq_vs_neq_contradiction(),
        _run_scenario_bilateral_interval_zero_fp(),
        _run_scenario_throughput_qps_vs_rpm(),
        _run_scenario_compound_bool_or_else_zero_fp(),
        _run_scenario_cross_currency_deadlock_isolation(),
        _run_scenario_chained_cross_concept_assertion(),
        _run_scenario_directional_strict_refinement(),
    ]
    total_tp = sum(r.true_positives for r in results)
    total_fp = sum(r.false_positives for r in results)
    total_fn = sum(r.false_negatives for r in results)
    micro_p, micro_r, micro_f1 = _metrics(total_tp, total_fp, total_fn)
    total_ms = round(sum(r.elapsed_ms for r in results), 2)

    return {
        "engine_version": __import__("drift_radar").__version__,
        "scenarios": [asdict(r) for r in results],
        "summary": {
            "scenario_count": len(results),
            "total_expected": sum(r.expected_count for r in results),
            "total_detected": sum(r.detected_count for r in results),
            "true_positives": total_tp,
            "false_positives": total_fp,
            "false_negatives": total_fn,
            "micro_precision": micro_p,
            "micro_recall": micro_r,
            "micro_f1": micro_f1,
            "negative_false_positives": sum(r.false_positives for r in results if r.expected_count == 0),
            "total_smt_verified": sum(r.smt_verified for r in results),
            "total_elapsed_ms": total_ms,
        },
    }


def render_benchmark_markdown(payload: dict) -> str:
    lines = [
        "# DriftRadar v3.0 Enterprise Benchmark Report (15 Scenarios)",
        "",
        "| Scenario | Media | Expected | Detected | Precision | Recall | F1 | Z3 Verified | Latency (ms) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for s in payload["scenarios"]:
        lines.append(
            f"| `{s['name']}` | {s['media_count']} | {s['expected_count']} | {s['detected_count']} | "
            f"{s['precision']*100:.1f}% | {s['recall']*100:.1f}% | {s['f1']*100:.1f}% | "
            f"{s['smt_verified']} | {s['elapsed_ms']:.1f} |"
        )
    sm = payload["summary"]
    lines.append(
        f"| **Micro Total** | — | **{sm['total_expected']}** | **{sm['total_detected']}** | "
        f"**{sm['micro_precision']*100:.1f}%** | **{sm['micro_recall']*100:.1f}%** | **{sm['micro_f1']*100:.1f}%** | "
        f"**{sm['total_smt_verified']}** | **{sm['total_elapsed_ms']:.1f}** |"
    )
    lines.append("")
    return "\n".join(lines)


def run_benchmark_cli(
    *,
    json_out: Optional[Path] = None,
    md_out: Optional[Path] = None,
) -> dict:
    payload = run_benchmark_suite()
    console = Console()
    table = Table(title="DriftRadar v3.0 Enterprise Benchmark Suite (15 Scenarios)", show_header=True, header_style="bold")
    table.add_column("Scenario", style="cyan")
    table.add_column("Media", justify="right")
    table.add_column("Exp / Det", justify="right")
    table.add_column("Precision", justify="right")
    table.add_column("Recall", justify="right")
    table.add_column("F1", justify="right")
    table.add_column("Z3", justify="right")
    table.add_column("Latency", justify="right")

    for s in payload["scenarios"]:
        table.add_row(
            s["name"],
            str(s["media_count"]),
            f"{s['expected_count']} / {s['detected_count']}",
            f"{s['precision']*100:.1f}%",
            f"{s['recall']*100:.1f}%",
            f"{s['f1']*100:.1f}%",
            str(s["smt_verified"]),
            f"{s['elapsed_ms']:.1f} ms",
        )
    sm = payload["summary"]
    table.add_section()
    table.add_row(
        "Micro Aggregate",
        "—",
        f"{sm['total_expected']} / {sm['total_detected']}",
        f"{sm['micro_precision']*100:.1f}%",
        f"{sm['micro_recall']*100:.1f}%",
        f"{sm['micro_f1']*100:.1f}%",
        str(sm["total_smt_verified"]),
        f"{sm['total_elapsed_ms']:.1f} ms",
        style="bold green",
    )
    console.print(table)

    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if md_out is not None:
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(render_benchmark_markdown(payload), encoding="utf-8")
    return payload


if __name__ == "__main__":
    run_benchmark_cli()

"""Local interactive FastAPI workbench backend for DriftRadar v3.0 (`drift-radar serve`).

Security & concurrency architecture:
  - Hard `allowed_root` sandbox lock: every path-bearing request outside `allowed_root` returns `403 Forbidden`.
  - Write protection: `POST /api/patch/apply` with `dry_run=False` mandates valid `reviewed_root` (inside
    `allowed_root`) and non-empty `reviewed_diff` matching the current preflighted diff; supports fine-grained
    `finding_ids` selection and `POST /api/patch/rollback` for 2PC transaction undo.
  - Thread-safe `scan_id`-indexed LRU session table replacing single global state.
  - Dynamic multi-dimensional Z3 counterexample sandbox supporting `condition_expr` AST, `NEQ`, open/closed
    `BETWEEN` intervals, and automatic Z3 counterexample synthesis.
  - Full `redact_structure` / `redact_secrets` / `redact_diff` credential scrubbing across every response.
"""

from __future__ import annotations

import shutil
import tempfile
import threading
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field

from drift_radar import __version__
from drift_radar.engine import DriftCompiler
from drift_radar.git_diff import enrich_report_with_git_blame
from drift_radar.history import default_history_db, get_drift_trend, record_scan_run
from drift_radar.models import AtomicInvariant, ConditionPredicate, Operator, ScanReport
from drift_radar.patcher import (
    apply_report_patches,
    build_combined_unified_diff,
    list_transactions,
    rollback_transaction,
)
from drift_radar.redaction import redact_diff, redact_secrets, redact_structure
from drift_radar.reporter import render_html_report
from drift_radar.sarif import build_sarif_report
from drift_radar.smt_solver import (
    DEFAULT_ENUM_UNIVERSE,
    Z3_AVAILABLE,
    _collect_atoms_from_expr,
    check_conditions_overlap,
    solve_smt_conflict,
)
from drift_radar.solver import quantity_accepts
from drift_radar.suppressions import (
    add_ledger_suppression,
    load_ledger_suppressions,
    remove_ledger_suppression,
)
from drift_radar.web_ui import render_workbench_html


class ScanRequest(BaseModel):
    target: str
    open_discovery: bool = False
    record_history: bool = True
    include_blame: bool = False
    use_cache: bool = False


class SandboxEvaluateRequest(BaseModel):
    concept_key: str
    input_value: Optional[float] = None
    input_boolean: Optional[bool] = None
    context: dict[str, Any] = Field(default_factory=dict)
    target: Optional[str] = None
    scan_id: Optional[str] = None
    open_discovery: bool = False
    synthesize_witness: bool = False


class SuppressionAddRequest(BaseModel):
    target: str
    concept_key: str
    path: Optional[str] = None
    reason: str = "经评审临时豁免"
    approved_by: Optional[str] = None
    expires: Optional[str] = None
    open_discovery: bool = False
    reviewed_root: Optional[str] = None


class PatchApplyRequest(BaseModel):
    target: str
    dry_run: bool = True
    reviewed_root: Optional[str] = None
    reviewed_diff: Optional[str] = None
    finding_ids: Optional[list[str]] = None
    scan_id: Optional[str] = None
    open_discovery: bool = False


class PatchRollbackRequest(BaseModel):
    target: str
    tx_id: Optional[str] = None
    open_discovery: bool = False


@dataclass
class _ScanSession:
    scan_id: str
    report: ScanReport
    root_dir: Path
    is_ephemeral: bool
    created_at: str


class _ScanSessionStore:
    """Thread-safe LRU session table indexed by `scan_id`."""

    def __init__(self, max_entries: int = 32) -> None:
        self._lock = threading.RLock()
        self._max_entries = max(1, max_entries)
        self._sessions: "OrderedDict[str, _ScanSession]" = OrderedDict()
        self._latest_id: Optional[str] = None

    def put(self, report: ScanReport, root_dir: Path, *, is_ephemeral: bool = False) -> _ScanSession:
        with self._lock:
            sid = uuid.uuid4().hex[:12]
            sess = _ScanSession(
                scan_id=sid,
                report=report,
                root_dir=root_dir,
                is_ephemeral=is_ephemeral,
                created_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            )
            self._sessions[sid] = sess
            self._sessions.move_to_end(sid)
            self._latest_id = sid
            while len(self._sessions) > self._max_entries:
                self._sessions.popitem(last=False)
            return sess

    def get(self, scan_id: Optional[str] = None) -> Optional[_ScanSession]:
        with self._lock:
            if scan_id:
                sess = self._sessions.get(scan_id)
                if sess is not None:
                    self._sessions.move_to_end(scan_id)
                return sess
            if self._latest_id:
                return self._sessions.get(self._latest_id)
            return None


def _collect_dimensions_for_invariants(matching: list[AtomicInvariant]) -> list[dict[str, Any]]:
    """Extract all dynamic condition dimensions & observed values across `matching` invariants."""
    dim_values: dict[str, set[str]] = {}
    dim_numeric: dict[str, list[float]] = {}

    for inv in matching:
        atoms: list[ConditionPredicate] = list(inv.conditions)
        if inv.condition_expr:
            _collect_atoms_from_expr(inv.condition_expr, atoms)
        for p in atoms:
            if isinstance(p.value, (int, float)) and not isinstance(p.value, bool):
                dim_numeric.setdefault(p.var, []).append(float(p.value))
            else:
                vals = dim_values.setdefault(p.var, set(DEFAULT_ENUM_UNIVERSE.get(p.var, ())))
                if isinstance(p.value, list):
                    for item in p.value:
                        vals.add(str(item).lower())
                else:
                    vals.add(str(p.value).lower())

    dimensions: list[dict[str, Any]] = []
    for var in sorted(set(dim_values.keys()) | set(dim_numeric.keys())):
        if var in dim_numeric and var not in dim_values:
            nums = sorted(set(dim_numeric[var]))
            dimensions.append(
                {
                    "var": var,
                    "kind": "number",
                    "min": min(nums),
                    "max": max(nums),
                    "samples": nums,
                }
            )
        else:
            dimensions.append(
                {
                    "var": var,
                    "kind": "enum",
                    "values": sorted(dim_values[var]),
                }
            )
    return dimensions


def build_sandbox_schema(report: ScanReport) -> dict[str, Any]:
    """Return per-concept dynamic dimensions, units, and witness seeds for interactive UI controls."""
    by_concept: dict[str, list[AtomicInvariant]] = {}
    for inv in report.invariants:
        by_concept.setdefault(inv.concept_key, []).append(inv)

    witness_by_concept: dict[str, dict[str, Any]] = {}
    for f in report.findings:
        if f.concept_key not in witness_by_concept and (f.witness_value is not None or f.witness_context):
            witness_by_concept[f.concept_key] = {
                "witness_value": f.witness_value,
                "witness_context": f.witness_context,
                "witness_summary": redact_secrets(f.witness_summary or ""),
            }

    concepts: list[dict[str, Any]] = []
    for ck, grp in sorted(by_concept.items()):
        vals = [
            float(inv.quantity.comparable_value if inv.quantity.comparable_value is not None else inv.quantity.value)
            for inv in grp
            if (inv.quantity.comparable_value is not None or inv.quantity.value is not None)
        ]
        concepts.append(
            {
                "concept_key": ck,
                "concept_label": grp[0].concept_label,
                "dimension": grp[0].quantity.dimension,
                "canonical_unit": grp[0].quantity.canonical_unit,
                "value_min": min(vals) if vals else None,
                "value_max": max(vals) if vals else None,
                "dimensions": _collect_dimensions_for_invariants(grp),
                "witness_seed": witness_by_concept.get(ck),
            }
        )
    return redact_structure({"concepts": concepts})


def evaluate_sandbox_against_invariants(
    invariants: list[AtomicInvariant],
    *,
    concept_key: str,
    input_value: Optional[float] = None,
    input_boolean: Optional[bool] = None,
    context: Optional[dict[str, Any]] = None,
    synthesize_witness: bool = False,
) -> dict[str, Any]:
    """Evaluate a concrete hypothetical business input against every medium's rule for `concept_key`."""
    matching = [inv for inv in invariants if inv.concept_key == concept_key]
    if not matching:
        return {
            "concept_key": concept_key,
            "verdicts": [],
            "divergence": False,
            "available_dimensions": [],
            "summary": "当前扫描结果中未找到该概念的不变量。",
        }

    available_dimensions = _collect_dimensions_for_invariants(matching)
    ctx = dict(context or {})

    # Optional Z3 automatic counterexample synthesis when requested or when input_value is omitted
    synthesized_witness: Optional[dict[str, Any]] = None
    if synthesize_witness and len(matching) >= 2:
        for i in range(len(matching)):
            for j in range(i + 1, len(matching)):
                res = solve_smt_conflict(matching[i], matching[j])
                if res is not None and (res.witness_value is not None or res.witness_context):
                    synthesized_witness = {
                        "witness_value": res.witness_value,
                        "witness_context": res.witness_context,
                        "witness_summary": redact_secrets(res.witness_label or ""),
                        "disjoint": res.disjoint,
                        "smt_verified": res.smt_verified,
                        "refinement_relation": res.refinement_relation,
                    }
                    if input_value is None and res.witness_value is not None:
                        input_value = res.witness_value
                    if not ctx and res.witness_context:
                        ctx = dict(res.witness_context)
                    break
            if synthesized_witness is not None:
                break

    ctx_preds: list[ConditionPredicate] = []
    for k, v in ctx.items():
        if v is None or str(v).strip() == "" or str(v).lower() == "any":
            continue
        val: Any = v
        if isinstance(v, str):
            try:
                val = float(v)
            except ValueError:
                val = v.strip().lower()
        ctx_preds.append(ConditionPredicate(var=k, op="==", value=val))

    verdicts: list[dict[str, Any]] = []
    allow_count = 0
    reject_count = 0

    seen_loc: set[tuple[str, int]] = set()
    for inv in matching:
        loc_key = (inv.source.path, inv.source.line_start)
        if loc_key in seen_loc:
            continue
        seen_loc.add(loc_key)

        applies = True
        if (inv.conditions or inv.condition_expr) and ctx_preds:
            ov = check_conditions_overlap(inv.conditions, ctx_preds, expr_a=inv.condition_expr)
            applies = ov.overlaps

        qty = inv.quantity
        decision = "not_applicable"
        detail = ""

        if not applies:
            decision = "not_applicable"
            detail = f"条件不适用（需满足 {inv.condition_display() or '复合条件表达式'}）"
        elif qty.dimension == "boolean":
            if qty.operator == Operator.ALLOW:
                decision = "allow"
                detail = "该介质明确允许此操作"
            else:
                decision = "reject"
                detail = "该介质明确禁止此操作"
        elif qty.dimension == "version":
            decision = "info"
            detail = f"声明基线版本 {qty.display_compact()}"
        else:
            if input_value is None:
                decision = "info"
                detail = f"规则约束 {qty.display_compact()}"
            else:
                accepted = quantity_accepts(qty, float(input_value))
                if accepted:
                    decision = "allow"
                    detail = f"满足 {qty.display_compact()}"
                else:
                    decision = "reject"
                    detail = f"违反 {qty.display_compact()}"

        if decision == "allow":
            allow_count += 1
        elif decision == "reject":
            reject_count += 1

        verdicts.append(
            {
                "path": inv.source.path,
                "location": inv.source.location_label,
                "medium": inv.source.medium.value,
                "symbol": inv.source.symbol or "",
                "rule_display": qty.display_compact(),
                "conditions": inv.condition_display(),
                "decision": decision,
                "detail": detail,
                "excerpt": redact_secrets(inv.source.excerpt),
            }
        )

    divergence = allow_count > 0 and reject_count > 0
    if divergence:
        summary = f"触发跨介质裁决分裂：{allow_count} 处介质放行，{reject_count} 处介质拒绝。"
    elif allow_count > 0:
        summary = f"所有适用介质一致放行（{allow_count} 处）。"
    elif reject_count > 0:
        summary = f"所有适用介质一致拒绝（{reject_count} 处）。"
    else:
        summary = "当前输入条件下无触发冲突的适用规则。"

    return redact_structure(
        {
            "concept_key": concept_key,
            "concept_label": matching[0].concept_label,
            "dimension": matching[0].quantity.dimension,
            "input_value": input_value,
            "context": ctx,
            "allow_count": allow_count,
            "reject_count": reject_count,
            "divergence": divergence,
            "summary": summary,
            "available_dimensions": available_dimensions,
            "synthesized_witness": synthesized_witness,
            "verdicts": verdicts,
        }
    )


def _capabilities() -> dict[str, bool]:
    import importlib.util

    return {
        "z3_smt": Z3_AVAILABLE,
        "tree_sitter": importlib.util.find_spec("tree_sitter") is not None,
        "sqlglot": importlib.util.find_spec("sqlglot") is not None,
        "excel": importlib.util.find_spec("openpyxl") is not None,
        "word": importlib.util.find_spec("docx") is not None,
        "pdf": importlib.util.find_spec("pymupdf") is not None or importlib.util.find_spec("fitz") is not None,
    }


def create_app(
    default_target: Optional[Path] = None,
    *,
    allowed_root: Optional[Path] = None,
) -> FastAPI:
    """Create the sandboxed FastAPI interactive DriftRadar v3.0 workbench application."""
    app = FastAPI(title="DriftRadar Workbench", version=__version__)
    repo_demo = Path(__file__).resolve().parent.parent / "examples" / "acme_refund_case"
    pkg_demo = Path(__file__).resolve().parent / "demo_data" / "acme_refund_case"
    demo_fallback = repo_demo if repo_demo.is_dir() else pkg_demo
    initial_target = (default_target or demo_fallback).resolve()
    sandbox_root = (
        Path(allowed_root).resolve()
        if allowed_root is not None
        else (initial_target if initial_target.is_dir() else initial_target.parent)
    )

    sessions = _ScanSessionStore(max_entries=32)

    def _resolve_within_sandbox(raw_target: str) -> Path:
        try:
            resolved = Path(raw_target).expanduser().resolve()
        except OSError as exc:
            raise HTTPException(status_code=400, detail=f"非法路径: {raw_target}") from exc
        if not resolved.is_relative_to(sandbox_root):
            raise HTTPException(
                status_code=403,
                detail=f"禁止访问允许根目录沙箱之外的路径: {raw_target}",
            )
        return resolved

    def _serialize_scan_bundle(
        session: _ScanSession,
        *,
        select_ids: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        report = session.report
        root_dir = session.root_dir
        is_ephemeral = session.is_ephemeral
        diff_text = redact_diff(build_combined_unified_diff(report, root_dir=root_dir, select_ids=select_ids))
        ledger = [] if is_ephemeral else [r.model_dump() for r in load_ledger_suppressions(root_dir)]
        trend = (
            {"exists": False, "run_count": 0, "runs": [], "delta": None}
            if is_ephemeral
            else get_drift_trend(default_history_db(root_dir))
        )
        transactions = [] if is_ephemeral else list_transactions(root_dir)[:10]
        return redact_structure(
            {
                "scan_id": session.scan_id,
                "report": report.model_dump(),
                "unified_diff": diff_text,
                "ledger_suppressions": ledger,
                "trend": trend,
                "transactions": transactions,
                "sandbox_schema": build_sandbox_schema(report),
                "is_ephemeral": is_ephemeral,
            }
        )

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        return HTMLResponse(
            content=render_workbench_html(
                default_target=str(initial_target),
                capabilities=_capabilities(),
            )
        )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": __version__,
            "api_version": "3.0",
            "default_target": str(initial_target),
            "allowed_root": str(sandbox_root),
            "capabilities": _capabilities(),
        }

    @app.post("/api/scan")
    def api_scan(req: ScanRequest) -> dict[str, Any]:
        target_path = _resolve_within_sandbox(req.target)
        if not target_path.exists():
            raise HTTPException(status_code=404, detail=f"目录或文件不存在: {req.target}")
        root_dir = target_path if target_path.is_dir() else target_path.parent
        compiler = DriftCompiler(
            open_discovery=req.open_discovery,
            use_cache=req.use_cache,
        )
        report = compiler.scan(target_path)
        if req.include_blame and report.findings:
            enrich_report_with_git_blame(report, repo_root=root_dir)
        if req.record_history:
            record_scan_run(report)
        sess = sessions.put(report, root_dir, is_ephemeral=False)
        return _serialize_scan_bundle(sess)

    @app.post("/api/upload-scan")
    async def api_upload_scan(
        files: list[UploadFile] = File(...),
        open_discovery: bool = Form(default=False),
    ) -> dict[str, Any]:
        if not files:
            raise HTTPException(status_code=400, detail="请至少上传 1 个文件")
        tmp_dir = Path(tempfile.mkdtemp(prefix="driftradar_upload_"))
        try:
            saved_count = 0
            for uf in files:
                raw_name = Path(uf.filename or "uploaded.txt").name
                if not raw_name or raw_name.startswith(".."):
                    continue
                dest = tmp_dir / raw_name
                content = await uf.read()
                dest.write_bytes(content)
                saved_count += 1
            if saved_count == 0:
                raise HTTPException(status_code=400, detail="未收到有效文件")
            compiler = DriftCompiler(open_discovery=open_discovery)
            report = compiler.scan(tmp_dir)
            sess = sessions.put(report, tmp_dir, is_ephemeral=True)
            return _serialize_scan_bundle(sess)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    @app.get("/api/sandbox/schema")
    def api_sandbox_schema(scan_id: Optional[str] = None) -> dict[str, Any]:
        sess = sessions.get(scan_id)
        if sess is None:
            raise HTTPException(status_code=404 if scan_id else 400, detail="请先运行一次扫描后再查询试算维度")
        return build_sandbox_schema(sess.report)

    @app.post("/api/sandbox/evaluate")
    def api_sandbox_evaluate(req: SandboxEvaluateRequest) -> dict[str, Any]:
        sess = sessions.get(req.scan_id)
        if req.scan_id and sess is None:
            raise HTTPException(status_code=404, detail=f"未找到扫描会话: {req.scan_id}")
        report: Optional[ScanReport] = sess.report if sess else None
        if req.target:
            target_path = _resolve_within_sandbox(req.target)
            if not target_path.exists():
                raise HTTPException(status_code=404, detail=f"目录不存在: {req.target}")
            t_root = target_path if target_path.is_dir() else target_path.parent
            if report is None or Path(report.project_root).resolve() != t_root:
                report = DriftCompiler(open_discovery=req.open_discovery).scan(target_path)
                sessions.put(report, t_root, is_ephemeral=False)
        if report is None:
            raise HTTPException(status_code=400, detail="请先运行一次扫描后再进入试算沙盒")
        return evaluate_sandbox_against_invariants(
            report.invariants,
            concept_key=req.concept_key,
            input_value=req.input_value,
            input_boolean=req.input_boolean,
            context=req.context,
            synthesize_witness=req.synthesize_witness,
        )

    @app.post("/api/suppressions/add")
    def api_suppression_add(req: SuppressionAddRequest) -> dict[str, Any]:
        target_path = _resolve_within_sandbox(req.target)
        if req.reviewed_root is not None:
            rev = _resolve_within_sandbox(req.reviewed_root)
            if rev != (target_path if target_path.is_dir() else target_path.parent):
                raise HTTPException(status_code=409, detail="目标目录与预审目录不一致。")
        if not target_path.exists():
            raise HTTPException(status_code=404, detail=f"目录不存在: {req.target}")
        root_dir = target_path if target_path.is_dir() else target_path.parent
        rule = add_ledger_suppression(
            root_dir,
            concept_key=req.concept_key,
            path=req.path,
            reason=req.reason,
            approved_by=req.approved_by,
            expires=req.expires,
        )
        report = DriftCompiler(open_discovery=req.open_discovery).scan(root_dir)
        sess = sessions.put(report, root_dir, is_ephemeral=False)
        bundle = _serialize_scan_bundle(sess)
        bundle["added_rule"] = redact_structure(rule.model_dump())
        return bundle

    @app.delete("/api/suppressions/{sup_id}")
    def api_suppression_delete(sup_id: str, target: str, open_discovery: bool = False) -> dict[str, Any]:
        target_path = _resolve_within_sandbox(target)
        if not target_path.exists():
            raise HTTPException(status_code=404, detail=f"目录不存在: {target}")
        root_dir = target_path if target_path.is_dir() else target_path.parent
        removed = remove_ledger_suppression(root_dir, sup_id)
        if not removed:
            raise HTTPException(status_code=404, detail=f"未找到豁免编号: {sup_id}")
        report = DriftCompiler(open_discovery=open_discovery).scan(root_dir)
        sess = sessions.put(report, root_dir, is_ephemeral=False)
        return _serialize_scan_bundle(sess)

    @app.post("/api/patch/apply")
    def api_patch_apply(req: PatchApplyRequest) -> dict[str, Any]:
        target_path = _resolve_within_sandbox(req.target)
        if not target_path.exists():
            raise HTTPException(status_code=404, detail=f"目录不存在: {req.target}")
        root_dir = target_path if target_path.is_dir() else target_path.parent

        # Mandatory pre-review token check on every real disk write (eliminates optional-param bypass!)
        if not req.dry_run:
            if not req.reviewed_root or not req.reviewed_root.strip():
                raise HTTPException(
                    status_code=400,
                    detail="执行实际写盘前必须显式提供经预审的 reviewed_root。",
                )
            if not req.reviewed_diff or not req.reviewed_diff.strip():
                raise HTTPException(
                    status_code=400,
                    detail="执行实际写盘前必须显式提供非空的 reviewed_diff 预审令牌。",
                )
            reviewed_root_path = _resolve_within_sandbox(req.reviewed_root)
            if reviewed_root_path != root_dir:
                raise HTTPException(status_code=409, detail="目标目录已更换，请重新扫描并核对补丁。")
        elif req.reviewed_root is not None:
            reviewed_root_path = _resolve_within_sandbox(req.reviewed_root)
            if reviewed_root_path != root_dir:
                raise HTTPException(status_code=409, detail="目标目录已更换，请重新扫描并核对补丁。")

        report = DriftCompiler(open_discovery=req.open_discovery).scan(target_path)
        expected_diff = redact_diff(
            build_combined_unified_diff(report, root_dir=root_dir, select_ids=req.finding_ids)
        )
        if not req.dry_run:
            if req.reviewed_diff != expected_diff:
                raise HTTPException(status_code=409, detail="补丁与预览不一致，请重新扫描并核对差异。")
        elif req.reviewed_diff is not None and req.reviewed_diff != expected_diff:
            raise HTTPException(status_code=409, detail="补丁与预览不一致，请重新扫描并核对差异。")

        try:
            res = apply_report_patches(
                report,
                root_dir=root_dir,
                dry_run=req.dry_run,
                select_ids=req.finding_ids,
            )
        except Exception as exc:
            raise HTTPException(
                status_code=500,
                detail=redact_secrets(f"2PC 原子写回失败（已自动回滚所有文件）: {type(exc).__name__}: {exc}"),
            ) from exc

        if not req.dry_run and res.rolled_back:
            reason = "; ".join(res.errors or res.verification_errors) or "写入磁盘失败"
            raise HTTPException(
                status_code=500,
                detail=redact_secrets(f"2PC 原子写回失败（已自动回滚所有文件）: {reason}"),
            )

        if not req.dry_run:
            report = DriftCompiler(open_discovery=req.open_discovery).scan(target_path)
            record_scan_run(report)
        sess = sessions.put(report, root_dir, is_ephemeral=False)
        bundle = _serialize_scan_bundle(sess, select_ids=req.finding_ids if req.dry_run else None)
        bundle["apply_result"] = redact_structure(
            {
                "dry_run": res.dry_run,
                "tx_id": res.tx_id,
                "rolled_back": res.rolled_back,
                "files_modified": res.files_modified,
                "edits_applied": res.edits_applied,
                "edits_skipped": res.edits_skipped,
                "skipped_reasons": res.skipped_reasons,
                "errors": res.errors,
                "verification_errors": res.verification_errors,
            }
        )
        return bundle

    @app.post("/api/patch/rollback")
    def api_patch_rollback(req: PatchRollbackRequest) -> dict[str, Any]:
        target_path = _resolve_within_sandbox(req.target)
        if not target_path.exists():
            raise HTTPException(status_code=404, detail=f"目录不存在: {req.target}")
        root_dir = target_path if target_path.is_dir() else target_path.parent
        try:
            rb = rollback_transaction(root_dir, tx_id=req.tx_id)
        except FileNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=500, detail=redact_secrets(str(exc))) from exc
        report = DriftCompiler(open_discovery=req.open_discovery).scan(target_path)
        record_scan_run(report)
        sess = sessions.put(report, root_dir, is_ephemeral=False)
        bundle = _serialize_scan_bundle(sess)
        bundle["rollback_result"] = redact_structure(rb)
        return bundle

    @app.get("/api/patch/transactions")
    def api_patch_transactions(target: str) -> dict[str, Any]:
        target_path = _resolve_within_sandbox(target)
        root_dir = target_path if target_path.is_dir() else target_path.parent
        return redact_structure({"transactions": list_transactions(root_dir)})

    @app.get("/api/trend")
    def api_trend(target: str) -> dict[str, Any]:
        target_path = _resolve_within_sandbox(target)
        root_dir = target_path if target_path.is_dir() else target_path.parent
        return redact_structure(get_drift_trend(default_history_db(root_dir)))

    @app.get("/api/export")
    def api_export(format: str = "html", scan_id: Optional[str] = None) -> Response:
        import json as _json

        sess = sessions.get(scan_id)
        if sess is None:
            raise HTTPException(
                status_code=404 if scan_id else 400,
                detail="请先运行一次扫描后再导出报告",
            )
        report = sess.report
        fmt = format.strip().lower()
        if fmt == "html":
            return Response(
                content=redact_secrets(render_html_report(report)),
                media_type="text/html; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="driftradar-report.html"'},
            )
        if fmt == "sarif":
            sarif_json = _json.dumps(build_sarif_report(report), ensure_ascii=False, indent=2) + "\n"
            return Response(
                content=sarif_json,
                media_type="application/sarif+json; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="driftradar-report.sarif"'},
            )
        if fmt == "json":
            raw_json = _json.dumps(redact_structure(report.model_dump(mode="json")), ensure_ascii=False, indent=2) + "\n"
            return Response(
                content=raw_json,
                media_type="application/json; charset=utf-8",
                headers={"Content-Disposition": 'attachment; filename="driftradar-report.json"'},
            )
        raise HTTPException(status_code=400, detail=f"不支持的导出格式: {format}（支持 html | sarif | json）")

    return app


def run_server(
    target: Optional[Path] = None,
    *,
    host: str = "127.0.0.1",
    port: int = 8785,
) -> None:
    import uvicorn

    app = create_app(default_target=target)
    uvicorn.run(app, host=host, port=port, log_level="info")

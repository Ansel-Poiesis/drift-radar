"""Local interactive FastAPI workbench backend for DriftRadar (`drift-radar serve`).

Provides:
  - Directory scan & multi-file drag-and-drop upload compilation
  - Real-time Z3 / rule counterexample sandbox evaluation across every scanned medium
  - Atomic `.driftradar-ignore.yaml` suppression sign-off & undo
  - Safe unified-diff patch dry-run & atomic application
  - SQLite drift history trend inspection
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field

from drift_radar.engine import DriftCompiler
from drift_radar.git_diff import enrich_report_with_git_blame
from drift_radar.history import default_history_db, get_drift_trend, record_scan_run
from drift_radar.models import AtomicInvariant, ConditionPredicate, Operator, ScanReport
from drift_radar.patcher import apply_report_patches, build_combined_unified_diff
from drift_radar.reporter import render_html_report
from drift_radar.sarif import build_sarif_report
from drift_radar.smt_solver import Z3_AVAILABLE, check_conditions_overlap
from drift_radar.solver import quantity_to_interval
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
    open_discovery: bool = False


class SuppressionAddRequest(BaseModel):
    target: str
    concept_key: str
    path: Optional[str] = None
    reason: str = "经评审临时豁免"
    approved_by: Optional[str] = None
    expires: Optional[str] = None
    open_discovery: bool = False


class PatchApplyRequest(BaseModel):
    target: str
    dry_run: bool = True
    reviewed_root: Optional[str] = None
    reviewed_diff: Optional[str] = None
    open_discovery: bool = False


def evaluate_sandbox_against_invariants(
    invariants: list[AtomicInvariant],
    *,
    concept_key: str,
    input_value: Optional[float] = None,
    input_boolean: Optional[bool] = None,
    context: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Evaluate a concrete hypothetical business input against every medium's rule for `concept_key`."""
    matching = [inv for inv in invariants if inv.concept_key == concept_key]
    if not matching:
        return {
            "concept_key": concept_key,
            "verdicts": [],
            "divergence": False,
            "summary": "当前扫描结果中未找到该概念的不变量。",
        }

    ctx = context or {}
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

    # Deduplicate by (path, line_start) so each concrete rule appears once
    seen_loc: set[tuple[str, int]] = set()
    for inv in matching:
        loc_key = (inv.source.path, inv.source.line_start)
        if loc_key in seen_loc:
            continue
        seen_loc.add(loc_key)

        # Check whether this rule's cohort conditions apply to the hypothetical context
        applies = True
        if inv.conditions and ctx_preds:
            ov = check_conditions_overlap(inv.conditions, ctx_preds)
            applies = ov.overlaps

        qty = inv.quantity
        decision = "not_applicable"
        detail = ""

        if not applies:
            decision = "not_applicable"
            detail = f"条件不适用（需满足 {inv.condition_display()}）"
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
                interval = quantity_to_interval(qty)
                if interval is not None and interval.contains(float(input_value)):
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
                "excerpt": inv.source.excerpt,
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

    return {
        "concept_key": concept_key,
        "concept_label": matching[0].concept_label,
        "dimension": matching[0].quantity.dimension,
        "input_value": input_value,
        "context": ctx,
        "allow_count": allow_count,
        "reject_count": reject_count,
        "divergence": divergence,
        "summary": summary,
        "verdicts": verdicts,
    }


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


def create_app(default_target: Optional[Path] = None) -> FastAPI:
    """Create the FastAPI interactive DriftRadar workbench application."""
    app = FastAPI(title="DriftRadar Workbench", version="2.3.0")
    repo_demo = Path(__file__).resolve().parent.parent / "examples" / "acme_refund_case"
    pkg_demo = Path(__file__).resolve().parent / "demo_data" / "acme_refund_case"
    demo_fallback = repo_demo if repo_demo.is_dir() else pkg_demo
    initial_target = (default_target or demo_fallback).resolve()

    # Keep the latest upload-scan report in memory so the Z3 sandbox works on uploaded files too
    state: dict[str, Any] = {
        "last_report": None,
        "last_target": str(initial_target),
    }

    def _serialize_scan_bundle(report: ScanReport, root_dir: Path, *, is_ephemeral: bool = False) -> dict[str, Any]:
        diff_text = build_combined_unified_diff(report, root_dir=root_dir)
        ledger = [] if is_ephemeral else [r.model_dump() for r in load_ledger_suppressions(root_dir)]
        trend = (
            {"exists": False, "run_count": 0, "runs": [], "delta": None}
            if is_ephemeral
            else get_drift_trend(default_history_db(root_dir))
        )
        return {
            "report": report.model_dump(),
            "unified_diff": diff_text,
            "ledger_suppressions": ledger,
            "trend": trend,
            "is_ephemeral": is_ephemeral,
        }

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
            "version": "2.3.0",
            "default_target": str(initial_target),
            "capabilities": _capabilities(),
        }

    @app.post("/api/scan")
    def api_scan(req: ScanRequest) -> dict[str, Any]:
        target_path = Path(req.target).expanduser().resolve()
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
        state["last_report"] = report
        state["last_target"] = str(root_dir)
        return _serialize_scan_bundle(report, root_dir, is_ephemeral=False)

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
            state["last_report"] = report
            state["last_target"] = str(tmp_dir)
            return _serialize_scan_bundle(report, tmp_dir, is_ephemeral=True)
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    @app.post("/api/sandbox/evaluate")
    def api_sandbox_evaluate(req: SandboxEvaluateRequest) -> dict[str, Any]:
        report: Optional[ScanReport] = state.get("last_report")
        if req.target:
            target_path = Path(req.target).expanduser().resolve()
            if target_path.exists():
                if report is None or Path(report.project_root).resolve() != (
                    target_path if target_path.is_dir() else target_path.parent
                ):
                    report = DriftCompiler(open_discovery=req.open_discovery).scan(target_path)
                    state["last_report"] = report
        if report is None:
            raise HTTPException(status_code=400, detail="请先运行一次扫描后再进入试算沙盒")
        return evaluate_sandbox_against_invariants(
            report.invariants,
            concept_key=req.concept_key,
            input_value=req.input_value,
            input_boolean=req.input_boolean,
            context=req.context,
        )

    @app.post("/api/suppressions/add")
    def api_suppression_add(req: SuppressionAddRequest) -> dict[str, Any]:
        target_path = Path(req.target).expanduser().resolve()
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
        state["last_report"] = report
        bundle = _serialize_scan_bundle(report, root_dir, is_ephemeral=False)
        bundle["added_rule"] = rule.model_dump()
        return bundle

    @app.delete("/api/suppressions/{sup_id}")
    def api_suppression_delete(sup_id: str, target: str, open_discovery: bool = False) -> dict[str, Any]:
        target_path = Path(target).expanduser().resolve()
        if not target_path.exists():
            raise HTTPException(status_code=404, detail=f"目录不存在: {target}")
        root_dir = target_path if target_path.is_dir() else target_path.parent
        removed = remove_ledger_suppression(root_dir, sup_id)
        if not removed:
            raise HTTPException(status_code=404, detail=f"未找到豁免编号: {sup_id}")
        report = DriftCompiler(open_discovery=open_discovery).scan(root_dir)
        state["last_report"] = report
        return _serialize_scan_bundle(report, root_dir, is_ephemeral=False)

    @app.post("/api/patch/apply")
    def api_patch_apply(req: PatchApplyRequest) -> dict[str, Any]:
        target_path = Path(req.target).expanduser().resolve()
        if not target_path.exists():
            raise HTTPException(status_code=404, detail=f"目录不存在: {req.target}")
        root_dir = target_path if target_path.is_dir() else target_path.parent
        # The workbench sends the exact preview. Legacy API callers can still run a fresh dry run.
        if req.reviewed_root is not None or req.reviewed_diff is not None:
            if not req.reviewed_root or Path(req.reviewed_root).resolve() != root_dir:
                raise HTTPException(status_code=409, detail="目标目录已更换，请重新扫描并核对补丁。")
        report = DriftCompiler(open_discovery=req.open_discovery).scan(target_path)
        if req.reviewed_root is not None:
            if req.reviewed_diff != build_combined_unified_diff(report, root_dir=root_dir):
                raise HTTPException(status_code=409, detail="补丁与预览不一致，请重新扫描并核对差异。")
        res = apply_report_patches(report, root_dir=root_dir, dry_run=req.dry_run)
        if not req.dry_run:
            report = DriftCompiler(open_discovery=req.open_discovery).scan(target_path)
            record_scan_run(report)
            state["last_report"] = report
        bundle = _serialize_scan_bundle(report, root_dir, is_ephemeral=False)
        bundle["apply_result"] = {
            "dry_run": res.dry_run,
            "files_modified": res.files_modified,
            "edits_applied": res.edits_applied,
            "edits_skipped": res.edits_skipped,
            "skipped_reasons": res.skipped_reasons,
        }
        return bundle

    @app.get("/api/trend")
    def api_trend(target: str) -> dict[str, Any]:
        target_path = Path(target).expanduser().resolve()
        root_dir = target_path if target_path.is_dir() else target_path.parent
        return get_drift_trend(default_history_db(root_dir))

    @app.get("/api/export")
    def api_export(format: str = "html") -> Response:
        import json as _json

        report: Optional[ScanReport] = state.get("last_report")
        if report is None:
            raise HTTPException(status_code=400, detail="请先运行一次扫描后再导出报告")
        fmt = format.strip().lower()
        if fmt == "html":
            return Response(
                content=render_html_report(report),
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
            raw_json = _json.dumps(report.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n"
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

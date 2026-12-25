"""Typer CLI entrypoint for DriftRadar v2.0 (`scan`, `init`, `demo`, `benchmark`, `mcp`)."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from drift_radar.engine import DriftCompiler
from drift_radar.git_diff import filter_report_by_changed_files, list_git_changed_files
from drift_radar.history import default_history_db, get_drift_trend, record_scan_run
from drift_radar.interop import write_invariants_manifest
from drift_radar.llm_discovery import OpenAISemanticDiscoverer
from drift_radar.mcp_server import serve_stdio
from drift_radar.models import Severity, SEVERITY_RANK
from drift_radar.open_discovery import generate_driftradar_config
from drift_radar.patcher import apply_report_patches, write_patch_file
from drift_radar.pr_comment import write_pr_comment
from drift_radar.reporter import render_rich_terminal, write_html_report, write_json_report
from drift_radar.sarif import write_sarif_report
from drift_radar.suppressions import (
    add_ledger_suppression,
    load_ledger_suppressions,
    remove_ledger_suppression,
)

app = typer.Typer(
    name="drift-radar",
    help="DriftRadar v2.1 — 跨介质企业业务不变量与自相矛盾编译器（Tree-sitter AST + Z3 SMT + Web 工作台）",
    no_args_is_help=True,
    add_completion=False,
)
suppress_app = typer.Typer(help="管理带到期日的项目豁免台账（.driftradar-ignore.yaml）")
app.add_typer(suppress_app, name="suppress")


def _project_root() -> Path:
    return Path(__file__).resolve().parent.parent


def resolve_demo_dir() -> tuple[Optional[Path], Path]:
    """Return `(demo_dir, default_output_dir)` supporting both repo checkout and installed wheel."""
    repo_demo = _project_root() / "examples" / "acme_refund_case"
    if repo_demo.is_dir():
        return repo_demo, _project_root() / ".runtime"
    pkg_demo = Path(__file__).resolve().parent / "demo_data" / "acme_refund_case"
    if pkg_demo.is_dir():
        return pkg_demo, Path.cwd() / ".driftradar-demo"
    return None, Path.cwd() / ".driftradar-demo"


@app.command("scan")
def scan_command(
    target: Path = typer.Argument(..., help="待扫描目录或单文件路径", exists=True),
    json_out: Optional[Path] = typer.Option(None, "--json-out", help="导出 JSON 报告路径"),
    html_out: Optional[Path] = typer.Option(None, "--html-out", help="导出单文件 HTML 并排报告路径"),
    sarif_out: Optional[Path] = typer.Option(None, "--sarif-out", help="导出 OASIS SARIF 2.1.0 报告路径"),
    invariants_out: Optional[Path] = typer.Option(
        None,
        "--invariants-out",
        help="导出 invariants.v1.json 跨项目契约（供 PR-Autopsy / ToxiLLM 等下游消费）",
    ),
    patch_out: Optional[Path] = typer.Option(
        None,
        "--patch-out",
        help="导出可直接 `git apply` 的标准 Unified Diff 对齐补丁路径",
    ),
    pr_comment_out: Optional[Path] = typer.Option(
        None,
        "--pr-comment-out",
        help="导出 GitHub Pull Request Markdown 评审评论路径",
    ),
    diff: Optional[str] = typer.Option(
        None,
        "--diff",
        help="增量 PR 扫描范围（如 HEAD~1..HEAD），全仓建图但仅保留触达改动文件的冲突",
    ),
    open_discovery: bool = typer.Option(
        False,
        "--open-discovery",
        help="启用零配置离线开放域概念聚类，自动发现未知跨介质业务阈值",
    ),
    discover_llm: bool = typer.Option(
        False,
        "--discover-llm",
        help="启用神经符号模式：LLM 发现未知概念，确定性 Z3 引擎核验数值与冲突",
    ),
    apply_patch: bool = typer.Option(
        False,
        "--apply",
        help="将自动对齐补丁原子写回漂移文件（配合 --dry-run 仅预演不写盘）",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="与 --apply 合用时仅预演补丁效果，不修改磁盘文件",
    ),
    record: bool = typer.Option(
        False,
        "--record",
        help="将本次扫描快照写入 `.driftradar/history.db` 供 `drift-radar trend` 追踪",
    ),
    fail_on: str = typer.Option(
        "none",
        "--fail-on",
        help="CI 门禁退出级别：none | low | medium | high | critical",
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="静默终端输出，仅写出文件或退出码"),
) -> None:
    """扫描目录中的多语种代码、SQL、OpenAPI/.env、制度文档、Prompt 与表格，检出跨介质矛盾。"""
    discoverer = OpenAISemanticDiscoverer() if discover_llm else None
    compiler = DriftCompiler(discoverer=discoverer, open_discovery=open_discovery)
    report = compiler.scan(target)

    if diff:
        repo_dir = target if target.is_dir() else target.parent
        try:
            changed = list_git_changed_files(repo_dir, diff)
        except RuntimeError as exc:
            typer.echo(f"Git diff 失败: {exc}", err=True)
            raise typer.Exit(code=2) from exc
        report = filter_report_by_changed_files(report, changed)

    console = Console()

    if not quiet:
        render_rich_terminal(report, console=console)

    if json_out is not None:
        saved = write_json_report(report, json_out)
        if not quiet:
            console.print(f"[dim]JSON 报告已写入: {saved.as_posix()}[/dim]")

    if html_out is not None:
        saved = write_html_report(report, html_out)
        if not quiet:
            console.print(f"[dim]HTML 报告已写入: {saved.as_posix()}[/dim]")

    if sarif_out is not None:
        saved = write_sarif_report(report, sarif_out)
        if not quiet:
            console.print(f"[dim]SARIF 2.1.0 已写入: {saved.as_posix()}[/dim]")

    if invariants_out is not None:
        saved = write_invariants_manifest(report, invariants_out)
        if not quiet:
            console.print(f"[dim]invariants.v1 契约已写入: {saved.as_posix()}[/dim]")

    if patch_out is not None:
        saved, diff_txt = write_patch_file(report, patch_out)
        if not quiet:
            note = "（无自动补丁）" if not diff_txt.strip() else ""
            console.print(f"[dim]Unified Diff 补丁已写入: {saved.as_posix()} {note}[/dim]")

    if pr_comment_out is not None:
        saved = write_pr_comment(report, pr_comment_out)
        if not quiet:
            console.print(f"[dim]PR Comment Markdown 已写入: {saved.as_posix()}[/dim]")

    if record:
        run_id = record_scan_run(report)
        if not quiet:
            console.print(f"[dim]已写入 SQLite 历史快照: Run #{run_id}[/dim]")

    if apply_patch:
        res = apply_report_patches(report, dry_run=dry_run)
        if not quiet:
            mode = "预演 (dry-run)" if res.dry_run else "原子写回"
            console.print(
                f"[bold cyan]补丁{mode}:[/bold cyan] "
                f"涉及文件 {len(res.files_modified)} 个，生效编辑 {res.edits_applied} 处，跳过 {res.edits_skipped} 处"
            )
            if res.skipped_reasons:
                for reason in res.skipped_reasons:
                    console.print(f"  [yellow]- {reason}[/yellow]")

    threshold_key = fail_on.strip().lower()
    if threshold_key != "none":
        try:
            threshold = Severity(threshold_key)
        except ValueError as exc:
            raise typer.BadParameter(
                f"无效 --fail-on 值: {fail_on}，可选 none|low|medium|high|critical"
            ) from exc
        if any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK[threshold] for f in report.findings):
            raise typer.Exit(code=1)


@app.command("init")
def init_command(
    target: Path = typer.Argument(Path("."), help="待初始化的目标项目目录", exists=True),
    out: Optional[Path] = typer.Option(None, "--out", help="输出配置路径（默认 <target>/.driftradar.yaml）"),
    dry_run: bool = typer.Option(False, "--dry-run", help="仅打印生成结果，不写入磁盘"),
    force: bool = typer.Option(False, "--force", help="若目标配置已存在则允许覆盖"),
) -> None:
    """零配置扫描仓库并自动生成可提交入仓的 `.driftradar.yaml` 业务概念映射。"""
    target_dir = target.resolve() if target.is_dir() else target.resolve().parent
    out_path = out or (target_dir / ".driftradar.yaml")
    yaml_text = generate_driftradar_config(target_dir)
    console = Console()

    if dry_run:
        console.print(yaml_text)
        return

    if out_path.exists() and not force:
        console.print(f"[yellow]配置文件已存在: {out_path.as_posix()}（加 --force 可覆盖）[/yellow]")
        raise typer.Exit(code=1)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(yaml_text, encoding="utf-8")
    console.print(f"[green]已生成项目配置:[/green] {out_path.as_posix()}")


@app.command("demo")
def demo_command(
    json_out: Optional[Path] = typer.Option(
        None,
        "--json-out",
        help="自定义 JSON 导出路径（默认写入 .runtime/demo_report.json）",
    ),
    html_out: Optional[Path] = typer.Option(
        None,
        "--html-out",
        help="自定义 HTML 导出路径（默认写入 .runtime/demo_report.html）",
    ),
    no_files: bool = typer.Option(False, "--no-files", help="仅终端打印，不写出 .runtime 报告文件"),
) -> None:
    """运行内置 Acme SaaS 多语种多介质样例，输出并排 HTML、JSON、SARIF、补丁与 invariants.v1 契约。"""
    demo_dir, out_root = resolve_demo_dir()
    if demo_dir is None:
        typer.echo("未找到内置 Acme 样例目录。", err=True)
        raise typer.Exit(code=2)

    compiler = DriftCompiler()
    report = compiler.scan(demo_dir)
    console = Console()
    render_rich_terminal(report, console=console)

    if not no_files:
        j_path = json_out or (out_root / "demo_report.json")
        h_path = html_out or (out_root / "demo_report.html")
        s_path = out_root / "demo_report.sarif"
        i_path = out_root / "demo_invariants.v1.json"
        p_path = out_root / "demo_alignment.diff"
        c_path = out_root / "demo_pr_comment.md"
        write_json_report(report, j_path)
        write_html_report(report, h_path)
        write_sarif_report(report, s_path)
        write_invariants_manifest(report, i_path)
        write_patch_file(report, p_path)
        write_pr_comment(report, c_path)
        console.print(
            f"\n[green]已导出演示产物:[/green] {j_path.as_posix()} | {h_path.as_posix()} | "
            f"{s_path.as_posix()} | {i_path.as_posix()} | {p_path.as_posix()}"
        )


@app.command("benchmark")
def benchmark_command(
    json_out: Optional[Path] = typer.Option(None, "--json-out", help="导出 Benchmark JSON 结果路径"),
    md_out: Optional[Path] = typer.Option(None, "--md-out", help="导出 Benchmark Markdown 表格路径"),
) -> None:
    """运行多场景企业级 Benchmark 套件并输出精确率 / 召回率 / F1 / 耗时实测报告。"""
    from drift_radar.benchmark import run_benchmark_cli

    run_benchmark_cli(json_out=json_out, md_out=md_out)


@app.command("trend")
def trend_command(
    target: Path = typer.Argument(Path("."), help="目标项目目录", exists=True),
    limit: int = typer.Option(15, "--limit", help="展示最近 N 次扫描记录"),
) -> None:
    """查看 `.driftradar/history.db` 中的跨次扫描漂移趋势与新增/已修复明细。"""
    from rich.table import Table

    root_dir = target.resolve() if target.is_dir() else target.resolve().parent
    data = get_drift_trend(default_history_db(root_dir), limit=limit)
    console = Console()
    if not data["exists"] or not data["runs"]:
        console.print("[yellow]尚无历史扫描快照，请先运行 `drift-radar scan <dir> --record`。[/yellow]")
        return

    tbl = Table(title=f"DriftRadar 漂移历史趋势（共 {data['run_count']} 次）", show_header=True)
    tbl.add_column("Run", justify="right")
    tbl.add_column("时间")
    tbl.add_column("Commit")
    tbl.add_column("总矛盾", justify="right")
    tbl.add_column("Critical", justify="right", style="red")
    tbl.add_column("High", justify="right", style="dark_orange")
    tbl.add_column("已豁免", justify="right", style="green")
    tbl.add_column("Z3", justify="right")
    for r in data["runs"]:
        tbl.add_row(
            f"#{r['id']}",
            str(r["created_at"]),
            str(r["git_commit"] or "-"),
            str(r["findings_total"]),
            str(r["critical"]),
            str(r["high"]),
            str(r["suppressed_total"]),
            str(r["smt_verified"]),
        )
    console.print(tbl)
    delta = data.get("delta")
    if delta:
        console.print(
            f"\n[bold]最近两次变化 (#{delta['from_run_id']} → #{delta['to_run_id']}):[/bold] "
            f"新增 {len(delta['newly_introduced'])} 处 | 已修复 {len(delta['resolved'])} 处 | 持续存量 {delta['persisting_count']} 处"
        )


@suppress_app.command("list")
def suppress_list(
    target: Path = typer.Argument(Path("."), help="目标项目目录", exists=True),
) -> None:
    """列出 `.driftradar-ignore.yaml` 中的所有豁免规则与过期状态。"""
    from rich.table import Table

    root_dir = target.resolve() if target.is_dir() else target.resolve().parent
    rules = load_ledger_suppressions(root_dir)
    console = Console()
    if not rules:
        console.print("[dim]当前目录无 .driftradar-ignore.yaml 豁免记录。[/dim]")
        return
    tbl = Table(title="DriftRadar 豁免台账", show_header=True)
    tbl.add_column("ID")
    tbl.add_column("概念键")
    tbl.add_column("路径")
    tbl.add_column("到期日")
    tbl.add_column("状态")
    tbl.add_column("原因")
    for r in rules:
        status = "[red]已过期[/red]" if r.is_expired() else "[green]生效中[/green]"
        tbl.add_row(r.id, r.concept_key, r.path or "*", r.expires or "无期限", status, r.reason)
    console.print(tbl)


@suppress_app.command("add")
def suppress_add(
    concept_key: str = typer.Argument(..., help="要豁免的概念键或通配符，如 refund.window_days"),
    target: Path = typer.Option(Path("."), "--target", help="项目根目录", exists=True),
    path: Optional[str] = typer.Option(None, "--path", help="限定漂移文件路径或通配符"),
    expires: Optional[str] = typer.Option(None, "--expires", help="到期日期 YYYY-MM-DD（过期自动恢复告警）"),
    reason: str = typer.Option("经评审临时豁免", "--reason", help="豁免理由"),
    approved_by: Optional[str] = typer.Option(None, "--approved-by", help="审批人"),
) -> None:
    """向 `.driftradar-ignore.yaml` 原子新增一条带到期日的豁免规则。"""
    root_dir = target.resolve() if target.is_dir() else target.resolve().parent
    rule = add_ledger_suppression(
        root_dir,
        concept_key=concept_key,
        path=path,
        reason=reason,
        approved_by=approved_by,
        expires=expires,
    )
    Console().print(f"[green]已签收豁免 {rule.id}:[/green] {rule.concept_key} (到期: {rule.expires or '无期限'})")


@suppress_app.command("remove")
def suppress_remove(
    sup_id: str = typer.Argument(..., help="豁免编号，如 SUP-001"),
    target: Path = typer.Option(Path("."), "--target", help="项目根目录", exists=True),
) -> None:
    """从 `.driftradar-ignore.yaml` 撤销指定豁免编号。"""
    root_dir = target.resolve() if target.is_dir() else target.resolve().parent
    ok = remove_ledger_suppression(root_dir, sup_id)
    if not ok:
        Console().print(f"[red]未找到豁免编号: {sup_id}[/red]")
        raise typer.Exit(code=1)
    Console().print(f"[green]已撤销豁免 {sup_id}[/green]")


@app.command("serve")
def serve_command(
    target: Optional[Path] = typer.Argument(None, help="启动时默认预加载的目录（默认内置 Acme 样例）"),
    host: str = typer.Option("127.0.0.1", "--host", help="监听地址"),
    port: int = typer.Option(8785, "--port", help="监听端口"),
) -> None:
    """启动本地交互式 Web 工作台（扫仓 / 拖拽体检 / Z3 反例试算沙盒 / 豁免签收 / 漂移趋势）。"""
    try:
        from drift_radar.web import run_server
    except ImportError as exc:
        typer.echo(
            '启动 Web 工作台需要可选依赖，请先安装: pip install "drift-radar[web]"',
            err=True,
        )
        raise typer.Exit(code=2) from exc

    Console().print(f"[bold green]DriftRadar 工作台已启动:[/bold green] http://{host}:{port}")
    run_server(target=target, host=host, port=port)


@app.command("mcp")
def mcp_command() -> None:
    """启动零依赖只读 JSON-RPC 2.0 stdio MCP Server，供 Claude Code / Cursor / Codex 直接调用。"""
    serve_stdio()


def main() -> None:
    app()


if __name__ == "__main__":
    main()

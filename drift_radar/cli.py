"""Typer CLI entrypoint for DriftRadar (`scan`, `demo`, `mcp`)."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from drift_radar.engine import DriftCompiler
from drift_radar.git_diff import filter_report_by_changed_files, list_git_changed_files
from drift_radar.interop import write_invariants_manifest
from drift_radar.llm_discovery import OpenAISemanticDiscoverer
from drift_radar.mcp_server import serve_stdio
from drift_radar.models import Severity, SEVERITY_RANK
from drift_radar.reporter import render_rich_terminal, write_html_report, write_json_report
from drift_radar.sarif import write_sarif_report

app = typer.Typer(
    name="drift-radar",
    help="DriftRadar v1.0 — 跨介质企业业务不变量与自相矛盾编译器",
    no_args_is_help=True,
    add_completion=False,
)


def _project_root() -> Path:
    return Path(__file__).resolve().parent.parent


@app.command("scan")
def scan_command(
    target: Path = typer.Argument(..., help="待扫描目录或单文件路径", exists=True),
    json_out: Optional[Path] = typer.Option(None, "--json-out", help="导出 JSON 报告路径"),
    html_out: Optional[Path] = typer.Option(None, "--html-out", help="导出单文件 HTML 并排报告路径"),
    sarif_out: Optional[Path] = typer.Option(None, "--sarif-out", help="导出 OASIS SARIF 2.1.0 报告路径"),
    invariants_out: Optional[Path] = typer.Option(
        None,
        "--invariants-out",
        help="导出 invariants.v1.json 跨项目契约（供 PR-Autopsy / ChaosLLM 消费）",
    ),
    diff: Optional[str] = typer.Option(
        None,
        "--diff",
        help="增量 PR 扫描范围（如 HEAD~1..HEAD），全仓建图但仅保留触达改动文件的冲突",
    ),
    discover_llm: bool = typer.Option(
        False,
        "--discover-llm",
        help="启用神经符号模式：LLM 发现未知概念，确定性引擎核验数值与冲突",
    ),
    fail_on: str = typer.Option(
        "none",
        "--fail-on",
        help="CI 门禁退出级别：none | low | medium | high | critical",
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="静默终端输出，仅写出文件或退出码"),
) -> None:
    """扫描目录中的 Python/TS/SQL 代码、Markdown/PDF 制度、Prompt 与 CSV 表格，检出跨介质矛盾。"""
    discoverer = OpenAISemanticDiscoverer() if discover_llm else None
    compiler = DriftCompiler(discoverer=discoverer)
    report = compiler.scan(target)

    if diff:
        repo_dir = target if target.is_dir() else target.parent
        changed = list_git_changed_files(repo_dir, diff)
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
    """运行内置 Acme SaaS 多语种多介质样例，输出并排 HTML、JSON、SARIF 与 invariants.v1 契约。"""
    root = _project_root()
    demo_dir = root / "examples" / "acme_refund_case"
    if not demo_dir.exists():
        typer.echo(f"未找到内置样例目录: {demo_dir}", err=True)
        raise typer.Exit(code=2)

    compiler = DriftCompiler()
    report = compiler.scan(demo_dir)
    console = Console()
    render_rich_terminal(report, console=console)

    if not no_files:
        j_path = json_out or (root / ".runtime" / "demo_report.json")
        h_path = html_out or (root / ".runtime" / "demo_report.html")
        s_path = root / ".runtime" / "demo_report.sarif"
        i_path = root / ".runtime" / "demo_invariants.v1.json"
        write_json_report(report, j_path)
        write_html_report(report, h_path)
        write_sarif_report(report, s_path)
        write_invariants_manifest(report, i_path)
        console.print(
            f"\n[green]已导出演示产物:[/green] {j_path.as_posix()} | {h_path.as_posix()} | "
            f"{s_path.as_posix()} | {i_path.as_posix()}"
        )


@app.command("mcp")
def mcp_command() -> None:
    """启动零依赖只读 JSON-RPC 2.0 stdio MCP Server，供 Claude Code / Cursor / Codex 直接调用。"""
    serve_stdio()


def main() -> None:
    app()


if __name__ == "__main__":
    main()

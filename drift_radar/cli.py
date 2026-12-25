"""Typer CLI entrypoint for DriftRadar v2.0 (`scan`, `init`, `demo`, `benchmark`, `mcp`)."""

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
from drift_radar.open_discovery import generate_driftradar_config
from drift_radar.patcher import apply_report_patches, write_patch_file
from drift_radar.pr_comment import write_pr_comment
from drift_radar.reporter import render_rich_terminal, write_html_report, write_json_report
from drift_radar.sarif import write_sarif_report

app = typer.Typer(
    name="drift-radar",
    help="DriftRadar v2.0 — 跨介质企业业务不变量与自相矛盾编译器（Tree-sitter AST + Z3 SMT）",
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

    if patch_out is not None:
        saved, diff_txt = write_patch_file(report, patch_out)
        if not quiet:
            note = "（无自动补丁）" if not diff_txt.strip() else ""
            console.print(f"[dim]Unified Diff 补丁已写入: {saved.as_posix()} {note}[/dim]")

    if pr_comment_out is not None:
        saved = write_pr_comment(report, pr_comment_out)
        if not quiet:
            console.print(f"[dim]PR Comment Markdown 已写入: {saved.as_posix()}[/dim]")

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
        p_path = root / ".runtime" / "demo_alignment.diff"
        c_path = root / ".runtime" / "demo_pr_comment.md"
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


@app.command("mcp")
def mcp_command() -> None:
    """启动零依赖只读 JSON-RPC 2.0 stdio MCP Server，供 Claude Code / Cursor / Codex 直接调用。"""
    serve_stdio()


def main() -> None:
    app()


if __name__ == "__main__":
    main()

"""Lazy-loading Typer CLI entrypoint for DriftRadar v3.0 (`scan`, `watch`, `init`, `demo`, `doctor`, `benchmark`, `trend`, `suppress`, `baseline`, `patch`, `serve`, `mcp`).

Heavy compiler, Z3 SMT, parser, and web modules are imported lazily inside each
subcommand so lightweight commands (`--help`, `doctor`, `suppress`, `trend`) keep
sub-100ms cold-start latency.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

app = typer.Typer(
    name="drift-radar",
    help="DriftRadar v3.0 — 跨介质企业业务不变量与自相矛盾编译器（AST + 线程隔离 Z3 SMT + 2PC 原子补丁 + 棘轮治理 + Web 工作台）",
    no_args_is_help=True,
    add_completion=False,
)
suppress_app = typer.Typer(help="管理带到期日的项目豁免台账（.driftradar-ignore.yaml）")
baseline_app = typer.Typer(help="管理 Drift Ratchet 只缩不增基线快照")
patch_app = typer.Typer(help="管理 2PC 原子补丁事务记录与字节级回滚")
app.add_typer(suppress_app, name="suppress")
app.add_typer(baseline_app, name="baseline")
app.add_typer(patch_app, name="patch")


def _version_callback(value: bool) -> None:
    if value:
        from drift_radar import __version__

        typer.echo(f"DriftRadar {__version__}")
        raise typer.Exit()


@app.callback()
def _root_callback(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        callback=_version_callback,
        is_eager=True,
        help="显示 DriftRadar 版本号并退出",
    ),
) -> None:
    """DriftRadar v3.0 命令行入口。"""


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
        help="导出 invariants.v1.json 跨项目契约（供 CiteFlow / PR-Autopsy / ToxiLLM 等下游消费）",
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
    staged: bool = typer.Option(
        False,
        "--staged",
        help="Git pre-commit 暂存区模式（全仓建图，仅保留触达 `git diff --cached` 暂存文件的冲突）",
    ),
    blame: bool = typer.Option(
        False,
        "--blame",
        help="启用 Git Blame 漂移归因（自动标出冲突两侧最后修改人、日期与滞后天数）",
    ),
    cache: bool = typer.Option(
        False,
        "--cache",
        help="启用 WAL 增量文件哈希缓存（.driftradar/cache.db），大幅加速大仓二次扫描",
    ),
    cache_dir: Optional[Path] = typer.Option(
        None,
        "--cache-dir",
        help="指定外部缓存目录（只读扫描目标仓时不会向目标仓写入 .driftradar）",
    ),
    no_gitignore: bool = typer.Option(
        False,
        "--no-gitignore",
        help="忽略目标仓库的 `.gitignore` 规则，强制遍历被忽略目录",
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
        help="将自动对齐补丁通过 2PC 原子事务写回漂移文件（配合 --dry-run 仅预演不写盘）",
    ),
    select: Optional[list[str]] = typer.Option(
        None,
        "--select",
        help="仅对指定 Finding ID 或指纹应用补丁（可重复传入多次）",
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
    ratchet: Optional[Path] = typer.Option(
        None,
        "--ratchet",
        help="Drift Ratchet 基线 JSON 路径（存在新增或严重度升级冲突时默认返回非零退出码；可配合 --fail-on 调整阈值）",
        exists=True,
    ),
    fail_on: str = typer.Option(
        "none",
        "--fail-on",
        help="CI 门禁退出级别：none | low | medium | high | critical",
    ),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="静默终端输出，仅写出文件或退出码"),
) -> None:
    """扫描目录中的多语种代码、SQL、OpenAPI/.env、TOML/Properties、制度文档、Prompt 与表格，检出跨介质矛盾。"""
    from drift_radar.engine import DriftCompiler
    from drift_radar.git_diff import (
        enrich_report_with_git_blame,
        filter_report_by_changed_files,
        list_git_changed_files,
        list_git_staged_files,
    )
    from drift_radar.models import Severity, SEVERITY_RANK

    discoverer = None
    if discover_llm:
        from drift_radar.llm_discovery import OpenAISemanticDiscoverer

        discoverer = OpenAISemanticDiscoverer()

    compiler = DriftCompiler(
        discoverer=discoverer,
        open_discovery=open_discovery,
        use_cache=cache,
        respect_gitignore=not no_gitignore,
        cache_dir=cache_dir,
    )
    report = compiler.scan(target)
    repo_dir = target if target.is_dir() else target.parent

    if diff or staged:
        changed: set[str] = set()
        try:
            if diff:
                changed |= list_git_changed_files(repo_dir, diff)
            if staged:
                changed |= list_git_staged_files(repo_dir)
        except RuntimeError as exc:
            typer.echo(f"Git diff 失败: {exc}", err=True)
            raise typer.Exit(code=2) from exc
        report = filter_report_by_changed_files(report, changed)

    if blame and report.findings:
        enrich_report_with_git_blame(report, repo_root=repo_dir)

    ratchet_regressions = None
    if ratchet is not None:
        from drift_radar.history import evaluate_ratchet, load_ratchet_baseline

        try:
            base_data = load_ratchet_baseline(ratchet)
        except Exception as exc:
            typer.echo(f"加载 Ratchet 基线失败: {exc}", err=True)
            raise typer.Exit(code=2) from exc
        ratchet_summary, ratchet_regressions = evaluate_ratchet(
            report,
            base_data,
            baseline_path=ratchet.as_posix(),
        )
        report.ratchet_summary = ratchet_summary

    console = Console()

    if not quiet:
        from drift_radar.reporter import render_rich_terminal

        render_rich_terminal(report, console=console)
        if report.ratchet_summary is not None:
            rs = report.ratchet_summary
            badge = "[green]PASS[/green]" if rs["ratchet_passed"] else "[red]REGRESSION[/red]"
            console.print(
                f"[bold]Drift Ratchet[/bold] ({badge}): "
                f"新增 {rs['new_count']} / 升级 {rs['upgraded_count']} / 已修复 {rs['resolved_count']} / 存量 {rs['unchanged_count']}"
            )

    if json_out is not None:
        from drift_radar.reporter import write_json_report

        saved = write_json_report(report, json_out)
        if not quiet:
            console.print(f"[dim]JSON 报告已写入: {saved.as_posix()}[/dim]")

    if html_out is not None:
        from drift_radar.reporter import write_html_report

        saved = write_html_report(report, html_out)
        if not quiet:
            console.print(f"[dim]HTML 报告已写入: {saved.as_posix()}[/dim]")

    if sarif_out is not None:
        from drift_radar.sarif import write_sarif_report

        saved = write_sarif_report(report, sarif_out)
        if not quiet:
            console.print(f"[dim]SARIF 2.1.0 已写入: {saved.as_posix()}[/dim]")

    if invariants_out is not None:
        from drift_radar.interop import write_invariants_manifest

        saved = write_invariants_manifest(report, invariants_out)
        if not quiet:
            console.print(f"[dim]invariants.v1 契约已写入: {saved.as_posix()}[/dim]")

    if patch_out is not None:
        from drift_radar.patcher import write_patch_file

        saved, diff_txt = write_patch_file(report, patch_out, select_ids=select)
        if not quiet:
            note = "（无自动补丁）" if not diff_txt.strip() else ""
            console.print(f"[dim]Unified Diff 补丁已写入: {saved.as_posix()} {note}[/dim]")

    if pr_comment_out is not None:
        from drift_radar.pr_comment import write_pr_comment

        saved = write_pr_comment(report, pr_comment_out)
        if not quiet:
            console.print(f"[dim]PR Comment Markdown 已写入: {saved.as_posix()}[/dim]")

    if record:
        from drift_radar.history import record_scan_run

        run_id = record_scan_run(report)
        if not quiet:
            console.print(f"[dim]已写入 SQLite 历史快照: Run #{run_id}[/dim]")

    if apply_patch:
        from drift_radar.patcher import apply_report_patches

        res = apply_report_patches(report, dry_run=dry_run, select_ids=select)
        if not quiet:
            if res.rolled_back:
                console.print(
                    f"[bold red]补丁 2PC 原子写回失败并已全量回滚 (tx={res.tx_id or '-'}):[/bold red] "
                    "已恢复全部文件至写前字节状态"
                )
                for err in (res.errors or res.verification_errors):
                    console.print(f"  [red]- {err}[/red]")
            else:
                mode = "预演 (dry-run)" if res.dry_run else f"2PC 原子写回 (tx={res.tx_id or '-'})"
                console.print(
                    f"[bold cyan]补丁{mode}:[/bold cyan] "
                    f"涉及文件 {len(res.files_modified)} 个，生效编辑 {res.edits_applied} 处，跳过 {res.edits_skipped} 处"
                )
                if res.skipped_reasons:
                    for reason in res.skipped_reasons:
                        console.print(f"  [yellow]- {reason}[/yellow]")
        if res.rolled_back:
            raise typer.Exit(code=1)

    threshold_key = fail_on.strip().lower()
    if threshold_key != "none":
        try:
            threshold = Severity(threshold_key)
        except ValueError as exc:
            raise typer.BadParameter(
                f"无效 --fail-on 值: {fail_on}，可选 none|low|medium|high|critical"
            ) from exc
        gate_findings = ratchet_regressions if ratchet_regressions is not None else report.findings
        if any(SEVERITY_RANK[f.severity] >= SEVERITY_RANK[threshold] for f in gate_findings):
            raise typer.Exit(code=1)
    elif report.ratchet_summary is not None and not report.ratchet_summary.get("ratchet_passed", True):
        raise typer.Exit(code=1)


@baseline_app.command("snapshot")
def baseline_snapshot(
    target: Path = typer.Argument(..., help="待生成棘轮基线的项目目录", exists=True),
    out: Path = typer.Option(..., "--out", "-o", help="输出基线快照 JSON 路径"),
    open_discovery: bool = typer.Option(False, "--open-discovery", help="启用零配置开放域聚类"),
    cache: bool = typer.Option(False, "--cache", help="启用增量文件缓存"),
    cache_dir: Optional[Path] = typer.Option(None, "--cache-dir", help="指定外部缓存目录"),
) -> None:
    """扫描目标目录并原子导出 Drift Ratchet 只缩不增基线快照（`ratchet.v1`）。"""
    from drift_radar.engine import DriftCompiler
    from drift_radar.history import write_ratchet_baseline

    compiler = DriftCompiler(open_discovery=open_discovery, use_cache=cache, cache_dir=cache_dir)
    report = compiler.scan(target)
    saved = write_ratchet_baseline(report, out)
    Console().print(
        f"[green]已导出 Drift Ratchet 基线快照:[/green] {saved.as_posix()} "
        f"（共记录 {len(report.findings)} 处存量冲突指纹）"
    )


@patch_app.command("rollback")
def patch_rollback(
    tx_id: Optional[str] = typer.Argument(None, help="待回滚的事务编号（省略则回滚最近一次已提交事务）"),
    target: Path = typer.Option(Path("."), "--target", help="目标项目根目录", exists=True),
) -> None:
    """按 `.driftradar/tx/<tx_id>/` 快照逐字节原子回滚 2PC 补丁写回。"""
    from drift_radar.patcher import rollback_transaction

    root_dir = target.resolve() if target.is_dir() else target.resolve().parent
    try:
        res = rollback_transaction(root_dir, tx_id=tx_id)
    except Exception as exc:
        Console().print(f"[red]回滚失败:[/red] {exc}")
        raise typer.Exit(code=1) from exc
    Console().print(
        f"[green]已回滚事务 {res['tx_id']}:[/green] 恢复 {len(res['restored_files'])} 个文件 "
        f"({', '.join(res['restored_files'])})"
    )


@patch_app.command("list")
def patch_list(
    target: Path = typer.Argument(Path("."), help="目标项目根目录", exists=True),
) -> None:
    """列出 `.driftradar/tx/` 中的 2PC 原子补丁事务记录。"""
    from rich.table import Table

    from drift_radar.patcher import list_transactions

    root_dir = target.resolve() if target.is_dir() else target.resolve().parent
    txs = list_transactions(root_dir)
    console = Console()
    if not txs:
        console.print("[dim]当前目录尚无 2PC 补丁事务记录。[/dim]")
        return
    tbl = Table(title="DriftRadar 2PC 补丁事务台账", show_header=True)
    tbl.add_column("TX ID", style="cyan")
    tbl.add_column("时间")
    tbl.add_column("状态")
    tbl.add_column("文件数", justify="right")
    for tx in txs:
        tbl.add_row(
            str(tx.get("tx_id", "")),
            str(tx.get("created_at", "")),
            str(tx.get("status", "")),
            str(len(tx.get("files") or [])),
        )
    console.print(tbl)


@app.command("watch")
def watch_command(
    target: Path = typer.Argument(Path("."), help="待持续监听的项目目录", exists=True),
    interval: float = typer.Option(1.0, "--interval", help="轮询检查间隔（秒）"),
    open_discovery: bool = typer.Option(False, "--open-discovery", help="启用零配置开放域聚类"),
    blame: bool = typer.Option(False, "--blame", help="附带 Git Blame 归因"),
    cache: bool = typer.Option(True, "--cache/--no-cache", help="启用增量文件缓存（默认开启）"),
    max_cycles: int = typer.Option(0, "--max-cycles", help="最大监听轮次（0 表示持续运行，>0 用于脚本/测试）"),
) -> None:
    """实时监听目录文件改动，保存即刻增量重编译并高亮新增/已修复矛盾（按 Ctrl+C 退出）。"""
    from drift_radar.engine import DriftCompiler
    from drift_radar.git_diff import enrich_report_with_git_blame

    target_dir = target.resolve() if target.is_dir() else target.resolve().parent
    compiler = DriftCompiler(open_discovery=open_discovery, use_cache=cache)
    console = Console()

    def _snapshot_mtimes() -> dict[str, tuple[int, int]]:
        snap: dict[str, tuple[int, int]] = {}
        for fp in compiler.discover_files(target_dir):
            try:
                st = fp.stat()
                snap[fp.as_posix()] = (st.st_mtime_ns, st.st_size)
            except OSError:
                continue
        return snap

    def _finding_sigs(rep) -> dict[str, str]:
        return {
            (f.fingerprint or f"{f.concept_key}|{f.conflict_type.value}|{f.left.source.path}|{f.right.source.path}"): f.title
            for f in rep.findings
        }

    prev_snap: dict[str, tuple[int, int]] = {}
    prev_sigs: dict[str, str] = {}
    cycles = 0

    console.print(f"[bold cyan]DriftRadar watch 已启动:[/bold cyan] {target_dir.as_posix()} (每 {interval:g}s 检查改动)")
    try:
        while True:
            cur_snap = _snapshot_mtimes()
            if cycles == 0 or cur_snap != prev_snap:
                t0 = time.perf_counter()
                report = compiler.scan(target_dir)
                if blame and report.findings:
                    enrich_report_with_git_blame(report, repo_root=target_dir)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                cur_sigs = _finding_sigs(report)
                now_str = time.strftime("%H:%M:%S")
                cache_note = f" | cache hit {report.stats.get('cache_hits', 0)}" if cache else ""

                if cycles == 0:
                    console.print(
                        f"[{now_str}] 初始编译完成（{elapsed_ms:.0f} ms{cache_note}）："
                        f"扫描 {report.stats.get('artifacts_scanned', 0)} 个文件，"
                        f"检出 {report.stats.get('findings_total', 0)} 处矛盾"
                        f"（CRITICAL {report.stats.get('critical', 0)} / HIGH {report.stats.get('high', 0)}）"
                    )
                else:
                    added = [cur_sigs[k] for k in cur_sigs if k not in prev_sigs]
                    resolved = [prev_sigs[k] for k in prev_sigs if k not in cur_sigs]
                    console.print(
                        f"[{now_str}] 检测到改动重编译（{elapsed_ms:.0f} ms{cache_note}）："
                        f"当前矛盾 {len(cur_sigs)} 处（[red]+{len(added)} 新增[/red] / [green]-{len(resolved)} 已修复[/green]）"
                    )
                    for title in added[:5]:
                        console.print(f"  [red]+ {title}[/red]")
                    for title in resolved[:5]:
                        console.print(f"  [green]- {title}[/green]")

                prev_snap = cur_snap
                prev_sigs = cur_sigs

            cycles += 1
            if max_cycles > 0 and cycles >= max_cycles:
                break
            time.sleep(max(0.1, interval))
    except KeyboardInterrupt:
        console.print("\n[dim]已退出 DriftRadar watch。[/dim]")


@app.command("init")
def init_command(
    target: Path = typer.Argument(Path("."), help="待初始化的目标项目目录", exists=True),
    out: Optional[Path] = typer.Option(None, "--out", help="输出配置路径（默认 <target>/.driftradar.yaml）"),
    dry_run: bool = typer.Option(False, "--dry-run", help="仅打印生成结果，不写入磁盘"),
    force: bool = typer.Option(False, "--force", help="若目标配置已存在则允许覆盖"),
) -> None:
    """零配置扫描仓库并自动生成可提交入仓的 `.driftradar.yaml` 业务概念映射。"""
    from drift_radar.open_discovery import generate_driftradar_config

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
    from drift_radar.engine import DriftCompiler
    from drift_radar.interop import write_invariants_manifest
    from drift_radar.patcher import write_patch_file
    from drift_radar.pr_comment import write_pr_comment
    from drift_radar.reporter import render_rich_terminal, write_html_report, write_json_report
    from drift_radar.sarif import write_sarif_report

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
    """运行 15 场景企业级 Benchmark 套件并输出精确率 / 召回率 / F1 / 耗时实测报告。"""
    from drift_radar.benchmark import run_benchmark_cli

    run_benchmark_cli(json_out=json_out, md_out=md_out)


@app.command("trend")
def trend_command(
    target: Path = typer.Argument(Path("."), help="目标项目目录", exists=True),
    limit: int = typer.Option(15, "--limit", help="展示最近 N 次扫描记录"),
) -> None:
    """查看 `.driftradar/history.db` 中的跨次扫描漂移趋势与新增/已修复明细。"""
    from rich.table import Table

    from drift_radar.history import default_history_db, get_drift_trend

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

    from drift_radar.suppressions import load_ledger_suppressions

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
    from drift_radar.suppressions import add_ledger_suppression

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
    from drift_radar.suppressions import remove_ledger_suppression

    root_dir = target.resolve() if target.is_dir() else target.resolve().parent
    ok = remove_ledger_suppression(root_dir, sup_id)
    if not ok:
        Console().print(f"[red]未找到豁免编号: {sup_id}[/red]")
        raise typer.Exit(code=1)
    Console().print(f"[green]已撤销豁免 {sup_id}[/green]")


@app.command("serve")
def serve_command(
    target: Optional[Path] = typer.Argument(None, help="启动时默认预加载的目录（默认内置 Acme 样例，并锁定沙箱根目录）"),
    host: str = typer.Option("127.0.0.1", "--host", help="监听地址"),
    port: int = typer.Option(8785, "--port", help="监听端口"),
) -> None:
    """启动本地交互式 Web 工作台（沙箱隔离 / 冲突拓扑图 / Z3 反例沙盒 / 2PC 补丁 / 豁免签收 / 漂移趋势）。"""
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


@app.command("doctor")
def doctor_command(
    target: Path = typer.Argument(Path("."), help="待体检的项目目录", exists=True),
    json_output: bool = typer.Option(False, "--json", help="以 JSON 格式输出体检结果"),
) -> None:
    """检查本地解析器/Z3 能力、.driftradar.yaml 策略语法、豁免台账与历史库健康状态。"""
    import ast as _ast
    import importlib.util
    import json as _json
    import re as _re
    import sys as _sys

    import yaml as _yaml
    from rich.table import Table

    from drift_radar import __version__
    from drift_radar.concepts import ConceptRegistry
    from drift_radar.history import default_history_db, get_drift_trend
    from drift_radar.suppressions import load_ledger_suppressions

    root_dir = target.resolve() if target.is_dir() else target.resolve().parent
    caps = {
        "python": f"{_sys.version_info.major}.{_sys.version_info.minor}.{_sys.version_info.micro}",
        "tomllib": True,
        "z3_smt": importlib.util.find_spec("z3") is not None,
        "tree_sitter": importlib.util.find_spec("tree_sitter") is not None,
        "sqlglot": importlib.util.find_spec("sqlglot") is not None,
        "excel": importlib.util.find_spec("openpyxl") is not None,
        "word": importlib.util.find_spec("docx") is not None,
        "pdf": importlib.util.find_spec("pymupdf") is not None or importlib.util.find_spec("fitz") is not None,
        "web_workbench": importlib.util.find_spec("fastapi") is not None and importlib.util.find_spec("uvicorn") is not None,
    }

    issues: list[str] = []
    cfg_path = ConceptRegistry._find_config_path(root_dir)
    cfg_summary: dict[str, object] = {"present": cfg_path is not None, "path": cfg_path.as_posix() if cfg_path else None}
    if cfg_path is not None:
        try:
            raw_cfg = _yaml.safe_load(cfg_path.read_text(encoding="utf-8-sig"))
            if raw_cfg is not None and not isinstance(raw_cfg, dict):
                issues.append(f"{cfg_path.name} 顶层必须是 YAML Mapping 对象")
        except Exception as exc:
            issues.append(f"{cfg_path.name} YAML 语法错误: {exc}")

        policy = ConceptRegistry.load_project_policy(root_dir)
        reg = ConceptRegistry.for_project(root_dir)
        invalid_asserts: list[str] = []
        for a in policy.assertions:
            rewritten = _re.sub(r"\b[a-z][a-z0-9_]*\.[a-z][a-z0-9_.]*\b", "__x__", a.expr)
            try:
                _ast.parse(rewritten, mode="eval")
            except SyntaxError as exc:
                invalid_asserts.append(f"{a.id}: {a.expr} ({exc.msg})")
        if invalid_asserts:
            issues.extend(f"断言语法无效 -> {msg}" for msg in invalid_asserts)

        cfg_summary.update(
            {
                "concepts_total": len(reg.all_specs()),
                "authority_paths": list(policy.authority.paths),
                "medium_order": list(policy.authority.medium_order),
                "assertions_count": len(policy.assertions),
                "exclude_globs": list(policy.exclude),
                "check_tier_monotonicity": policy.check_tier_monotonicity,
            }
        )

    ledger_rules = load_ledger_suppressions(root_dir)
    expired_rules = [r for r in ledger_rules if r.is_expired()]
    if expired_rules:
        issues.append(f".driftradar-ignore.yaml 中存在 {len(expired_rules)} 条已过期豁免（已自动恢复告警）")

    trend = get_drift_trend(default_history_db(root_dir), limit=5)

    payload = {
        "version": __version__,
        "target": root_dir.as_posix(),
        "capabilities": caps,
        "config": cfg_summary,
        "suppressions": {
            "total": len(ledger_rules),
            "active": len(ledger_rules) - len(expired_rules),
            "expired": len(expired_rules),
        },
        "history": {
            "exists": trend["exists"],
            "run_count": trend["run_count"],
        },
        "issues": issues,
        "healthy": len(issues) == 0,
    }

    if json_output:
        typer.echo(_json.dumps(payload, ensure_ascii=False, indent=2))
        if issues:
            raise typer.Exit(code=1)
        return

    console = Console()
    tbl = Table(title=f"DriftRadar v{__version__} 环境与项目体检", show_header=True)
    tbl.add_column("检查项", style="cyan")
    tbl.add_column("状态")
    tbl.add_column("详情")
    for k, v in caps.items():
        if isinstance(v, bool):
            tbl.add_row(f"capability.{k}", "[green]READY[/green]" if v else "[yellow]FALLBACK[/yellow]", "已启用" if v else "可选扩展未安装")
        else:
            tbl.add_row(f"capability.{k}", "[green]READY[/green]", str(v))
    tbl.add_row(
        "project.config",
        "[green]LOADED[/green]" if cfg_summary["present"] else "[dim]DEFAULT[/dim]",
        (
            f"concepts={cfg_summary.get('concepts_total')} | authority_paths={len(cfg_summary.get('authority_paths', []))} | assertions={cfg_summary.get('assertions_count')}"
            if cfg_summary["present"]
            else "未发现 .driftradar.yaml（使用内置概念与默认权威顺序）"
        ),
    )
    tbl.add_row(
        "project.suppressions",
        "[yellow]EXPIRED[/yellow]" if expired_rules else "[green]OK[/green]",
        f"共 {len(ledger_rules)} 条（生效 {len(ledger_rules) - len(expired_rules)} / 过期 {len(expired_rules)}）",
    )
    tbl.add_row(
        "project.history_db",
        "[green]ACTIVE[/green]" if trend["exists"] else "[dim]EMPTY[/dim]",
        f"历史快照 {trend['run_count']} 次" if trend["exists"] else "尚未启用 --record",
    )
    console.print(tbl)

    if issues:
        console.print("\n[bold red]发现需关注问题:[/bold red]")
        for item in issues:
            console.print(f"  - {item}")
        raise typer.Exit(code=1)
    console.print("\n[bold green]体检通过：引擎与项目策略配置健康。[/bold green]")


@app.command("mcp")
def mcp_command() -> None:
    """启动零依赖沙箱只读 JSON-RPC 2.0 stdio MCP Server，供 Claude Code / Cursor / Codex 直接调用。"""
    from drift_radar.mcp_server import serve_stdio

    serve_stdio()


def main() -> None:
    app()


if __name__ == "__main__":
    main()

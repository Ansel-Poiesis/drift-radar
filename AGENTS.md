# DriftRadar · 独立研发入口

**DriftRadar** 是独立开源级的跨介质企业业务不变量与“自相矛盾”编译器（Cross-Medium Enterprise Business Invariant & Contradiction Compiler），现役真源位于 `C:/Ansel_Work/05-自研工具/DriftRadar/`，并通过目录联接保持 `C:/Ansel_Work/06-找工作/04-作品集与外发/micro_cases/drift-radar` 与企业 AI 可靠性四件套（`PR-Autopsy` / `ChaosLLM` / `ContextMRI`）零断链互通。

## 核心定位与设计边界

1. **Neuro-Symbolic 确定性核心**：LLM（如开启 `--discover-llm`）只做语义概念候选与开放域聚类；所有单位/税基/极性换算、区间与多维条件 SMT/Z3 求解、反例见证合成及冲突裁决必须 100% 确定性离线可复现。
2. **可选重依赖 + 零依赖优雅回退**：Tree-sitter 真 AST、Z3 SMT、`pymupdf`、`openpyxl`、`python-docx` 作为可选或标准增强层，环境缺省时仍能明确降级并保证核心确定性测试全绿。
3. **安全修改边界**：任何 `--apply` 自动对齐补丁必须默认走 `--dry-run` 预览或生成标准 Unified Diff，实写落盘走同目录原子写替换并保留精确范围校验，严禁盲改未确认文件。
4. **跨项目契约兼容**：`invariants.v1.json` 字段与 `python -B -X utf8 -m drift_radar mcp` 只读 `stdio` MCP 工具契约对外保持向后兼容，改动后须同时回归兄弟仓互连测试。

## 常用开发与验证命令

```powershell
# 运行全量单测
python -B -X utf8 -m unittest discover -s tests -v

# 运行内置 6+ 介质样例（产出 JSON / HTML / SARIF / invariants.v1.json）
python -B -X utf8 -m drift_radar demo

# 零配置扫描、生成配置与补丁预览
python -B -X utf8 -m drift_radar init examples/acme_refund_case
python -B -X utf8 -m drift_radar scan examples/acme_refund_case --patch-out .runtime/fix.diff

# 启动本地交互式 Web 工作台（扫仓 / 拖拽体检 / Z3 试算沙盒 / 豁免签收 / 漂移趋势）
python -B -X utf8 -m drift_radar serve examples/acme_refund_case --port 8785

# 记录 SQLite 漂移趋势与管理带到期日豁免
python -B -X utf8 -m drift_radar scan examples/acme_refund_case --record
python -B -X utf8 -m drift_radar trend examples/acme_refund_case
python -B -X utf8 -m drift_radar suppress list examples/acme_refund_case

# 运行企业 Benchmark 评测
python -B -X utf8 -m drift_radar.benchmark

# 启动只读 stdio MCP Server
python -B -X utf8 -m drift_radar mcp

# 校验 PyPI 打包（sdist + wheel）
python -B -X utf8 -m build --no-isolation
```

## 发版与协作红线

- 遵守 `C:/Ansel_Work/05-自研工具/AGENTS.md` 与 `dev-craft` 规范。
- 推送 GitHub 公开仓、打 Tag、发布 PyPI / GitHub Release 前必须经先生当轮明确授权，并先做白名单敏感词与临时产物检查（`.runtime/`、`.references/` 不入仓）。

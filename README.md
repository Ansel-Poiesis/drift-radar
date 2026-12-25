# DriftRadar v1.0 — 跨介质企业业务不变量与“自相矛盾”编译器

企业上线 AI Agent 后，最隐蔽的生产事故往往不是模型笨，而是**公司内部本来就写了三四套互相打架的规矩**：法务制度写“7 个工作日内全额退款、0.2 万元自动审批、含税 5% 违约金”，后端 Python 写 `14 天 / 5000 元 / 不含税`，前端 TypeScript/Zod 写 `10 天 / 3000 元`，数据库 SQL `CHECK` 写 `30 天`，客服 Agent Prompt 却对客户承诺 `30 天 / 允许定制单退款`。

**DriftRadar** 不做问答机器人，也不只做单语言 Lint，而是把企业 **6 类异构介质**（Python AST、TypeScript/JS & Zod、SQL DDL `CHECK`、Markdown/PDF 制度、YAML/JSON Prompt & Tool Schema、CSV 报价表）统一编译为强类型 `AtomicInvariant` IR，通过确定性单位/税基/极性归一化与数学区间求解器，自动揪出跨介质自相矛盾并给出**具体反例见证值（Counterexample Witness）**与对齐补丁建议。

## 核心能力（v1.0）

- **多语种多介质提取**：Python `ast`（常量 / Pydantic `Field` / 比较守卫）、TypeScript/JS（`const` / 对象字面量 / Zod `.max/.min` / 条件守卫）、SQL DDL（`CHECK` 约束 / `DEFAULT`）、Markdown & PDF（`pymupdf`）、YAML/JSON Agent Prompt & Tool Schema（`yaml.compose()` 真实行号）、CSV 配置表。
- **确定性单位、口径与区间求解器**：
  - 统一换算 `万元/千元/元/分`、`自然日/工作日/周/月`、`小数/百分比`、`含税/不含税`、`提前/延后`、`允许/禁止`、`v2.4 vs v1.8`；
  - 数学区间求解（`solver.py`）：直接给出**反例见证输入**（如 `见证输入 3,500 元：制度拒绝 / 代码放行`）与**空交集 UNSAT 告警**。
- **神经符号零配置发现（`--discover-llm`）**：LLM 仅负责从未知条款中发现新业务概念候选；所有数值换算、区间交集与矛盾裁决仍由确定性引擎 100% 离线算清，杜绝大模型算术幻觉。
- **企业 CI 与跨项目互连**：
  - `--sarif-out`：导出 **OASIS SARIF 2.1.0**（含 `locations` + `relatedLocations` 双文件定位，直挂 GitHub Code Scanning）；
  - `--diff HEAD~1..HEAD`：全仓建图保上下文，按 Git Diff 仅报触达本次 PR 改动文件的冲突；
  - `--invariants-out`：导出 `invariants.v1.json` 跨项目契约，直接喂给 **PR-Autopsy**（`PA007` 策略漂移审讯）和 **ChaosLLM**（自动编译企业混沌剧本）；
  - `--fail-on critical|high|medium|low`：CI 阻断退出码。
- **零依赖只读 `stdio` MCP Server**：`python -B -X utf8 -m drift_radar mcp` 暴露 4 个紧凑工具（`drift_scan_directory`、`drift_list_invariants`、`drift_export_invariants`、`drift_check_clause`），支持在改 Prompt/代码前预检冲突。

## 快速开始

```powershell
# 1. 运行内置 Acme Cloud 6 介质多语种样例（生成 JSON / HTML / SARIF / invariants.v1.json）
python -B -X utf8 -m drift_radar demo

# 2. 扫描任意目录并输出全部产物与 CI 门禁
python -B -X utf8 -m drift_radar scan examples/acme_refund_case `
  --html-out .runtime/report.html `
  --sarif-out .runtime/report.sarif `
  --invariants-out .runtime/invariants.v1.json `
  --fail-on critical

# 3. PR 增量扫描（仅报告触达本次改动文件的跨介质冲突）
python -B -X utf8 -m drift_radar scan . --diff HEAD~1..HEAD --fail-on high

# 4. 启动零依赖只读 stdio MCP Server
python -B -X utf8 -m drift_radar mcp

# 5. 运行全量自动化单测（25 项）
python -B -X utf8 -m unittest discover -s tests -v
```

## 文档索引

- 行业调研、开源对标与 `.references/` 源码级拆解：[docs/RESEARCH_AND_BENCHMARKS.md](docs/RESEARCH_AND_BENCHMARKS.md)
- 系统架构与模块设计：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 四件套跨项目互连契约：[../AI-SUITE-INTEROP.md](../AI-SUITE-INTEROP.md)

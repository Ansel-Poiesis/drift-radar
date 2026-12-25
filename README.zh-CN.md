<div align="center">

# DriftRadar v2.2

**跨介质企业业务不变量与“自相矛盾”编译器**

*把企业代码、SQL、OpenAPI、`.env`、TOML、Spring `.properties`、K8s ConfigMap、制度文档（Markdown / PDF / Word）、Agent 提示词与报价表格（CSV / Excel）统一编译为形式化中间表示 IR —— 用 Tree-sitter 真 AST 精确提取，用 Z3 SMT 证明多维反例见证、跨概念断言、层级权益倒挂与逻辑死锁，并输出可直接 `git apply` 的对齐补丁。*

[English](README.md) · [简体中文](README.zh-CN.md) · [系统架构](docs/ARCHITECTURE.md) · [行业调研与对标](docs/RESEARCH_AND_BENCHMARKS.md)

</div>

---

## 为什么需要 DriftRadar？

企业上线 AI Agent 后，最隐蔽、最致命的生产事故往往不是模型笨，而是**公司内部早已存在三四套互相打架的规矩**：

- **法务制度**（`refund_policy.md` / `.docx` / `.pdf`）写：`7 个工作日`内全额退款、`0.2 万元`自动审批、提前解约收 `5%（含税）` 违约金、私有化定制单**严禁退款**；
- **后端服务**（Python / Go / Java）写：`14 天`、`5000 元`、`0.05（不含税）`、`ALLOW_CUSTOM = True`；
- **前端 / API 契约**（TypeScript Zod / OpenAPI）写：`10 天`、`3000 元`；
- **数据库 DDL**（SQL `CHECK`）写：`30 天`、`DEFAULT TRUE`；
- **客服 Agent Prompt**（YAML / JSON）对客户承诺：`30 天无理由退款`、`允许定制单退款`；
- **财务报价表**（CSV / `.xlsx`）写：`8% 含税`违约金。

单元测试全绿、类型检查全绿、Linter 零告警，但一上线就是资损、客诉和审计雷区。**DriftRadar 在本地毫秒级离线编完所有介质，用形式化证明直接拍出反例与补丁。**

![DriftRadar v2.0 跨介质矛盾证据报告实机渲染](docs/assets/report-preview.png)

---

## 核心能力（v2.2）

- **13 类企业异构介质真 AST + 多语种跨文件符号与环境变量解析（保留优雅降级）**
  - **代码与运行配置**：Python `ast`（含 `os.getenv` 默认回退与跨文件 `import` 传播）、TypeScript / TSX / JS（`tree-sitter` 真 AST + Zod + `process.env`）、Go（`tree-sitter`）、Java（`tree-sitter` + `@Max/@DecimalMax`）、SQL DDL（`sqlglot` AST + 复合 `CHECK`）、OpenAPI 3.x / Swagger、`.env`、TOML（Python 标准库 `tomllib`）、Java Spring `.properties`、以及 K8s `ConfigMap` / `application.yml`（智能区分为运行配置 `CODE`，不再误判为 Agent Prompt）。
  - **制度、提示词与表格**：Markdown / 纯文本、PDF（`pymupdf`）、Word（`.docx`）、Agent YAML/JSON Prompt & Tool Schema（精确物理行号）、CSV/TSV 与多 Sheet Excel（`.xlsx`）。
- **确定性多币种与精细时长归一化**
  - 支持 `CNY/元/万元`、`USD/$`、`EUR/€`、`GBP/£`、`HKD/HK$`、`JPY` 多币种解析，直接检出 `USD vs CNY` 跨币种量级错配（`CRITICAL` `UNIT_BASIS_CONFLICT`）；
  - 支持 `年/月/周/自然日/工作日/小时/分钟/秒/毫秒` 精细换算（`30 分钟 == 1800 秒` 零误报），以及 `小数/百分比`、`含税/不含税`、`提前/延后`、`允许/禁止`、`v2.4 vs v1.8` —— **零大模型算术幻觉**。
- **多维条件 Z3 SMT 求解、跨概念断言与层级倒挂检测**
  - 自动从外层 `if` 分支、SQL `CHECK`、条款前提、TOML/Properties 节名前缀与表格 `scope/condition` 列抽取客户层级、合同阶段、订单类型、地区与数值门槛谓词，互斥人群 `UNSAT` 零误报；
  - **声明式跨概念 Z3 断言**（`.driftradar.yaml` `assertions:`）：形式化核验跨概念全局逻辑公式（如 `refund.auto_approve_limit <= refund.max_single_amount`、`sla.uptime_target >= 99.9`），导出 SARIF `DRIFT005`；
  - **客户层级权益单调性检测**：自动捕获“高阶 VIP 客户反而不如普通客户”的隐蔽定价/退款倒挂；
  - **声明式权威真源策略**（`authority.paths` 与 `medium_order`）：支持将 `openapi.yaml`、`config/policy.toml` 或 `contracts/**` 指定为最高权威，同步支配冲突对照方向与 `git apply` 补丁改写方向；
  - **形式化死锁（UNSAT Core）**：多文件联合约束无任何可行解时由 Z3 输出最小冲突核。
- **零配置开放域发现、`init`、`doctor` 与 `pre-commit` 原生支持**
  - `--open-discovery` 零配置离线聚类未知跨文件业务阈值；`drift-radar init .` 一键生成 `.driftradar.yaml`；`drift-radar doctor .` 一键体检解析器/Z3 能力、断言语法、豁免过期状态与历史库健康；
  - 新增 `--staged`（只检 `git diff --cached` 暂存区改动）与仓根 `.pre-commit-hooks.yaml`，本地提交前毫秒拦截。
- **本地交互式 Web 工作台、豁免台账、趋势库与 MCP**
  - `drift-radar serve` 启动零构建 FastAPI 工作台，支持扫仓/拖拽上传、**Z3 反例试算沙盒**、一键签收带到期日豁免、补丁预演与原子写回，以及一键导出离线 HTML / SARIF / JSON 报告（`/api/export`）；
  - 完整支持 WAL 模式 SQLite 漂移趋势（`--record` / `drift-radar trend`）、OASIS SARIF 2.1.0（`DRIFT001`–`DRIFT005`）与零依赖只读 `stdio` MCP Server（5 个工具）。

---

## 企业 7 场景 Benchmark 实测（v2.2）

运行 `python -B -X utf8 -m drift_radar benchmark` 一键复现：

| 评测场景 | 介质数 | 期望冲突 | 检出冲突 | Precision | Recall | F1 | Z3 证实 | 耗时 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `saas_refund_polyglot`（多介质四类冲突） | 5 | 13 | 13 | 100.0% | 100.0% | 100.0% | 9 | 142.7 ms |
| `fintech_lending_smt`（多维互斥 + UNSAT 死锁） | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 84.2 ms |
| `ecommerce_open_discovery`（零配置开放域） | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 30.8 ms |
| `clean_aligned_negative`（单位等价 + 互斥负样本） | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0 | 48.0 ms |
| `pr_incremental_diff`（真实 Git PR 增量） | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 72.9 ms |
| `spring_cloud_config_polyglot`（TOML/Properties/K8s + 币种/秒分） | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 19.1 ms |
| `cross_concept_assertions_tiers`（Z3 跨概念断言 + 层级倒挂） | 2 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 22.2 ms |
| **汇总（Micro Aggregate）** | — | **25** | **25** | **100.0%** | **100.0%** | **100.0%** | **21** | **419.8 ms** |

---

## 快速开始

```powershell
# 安装完整 AST / Z3 SMT / Office / PDF 能力栈
pip install -e ".[ast,smt,office,pdf]"

# 1. 运行内置 6 介质样例（导出 HTML / JSON / SARIF / invariants.v1 / alignment.diff / PR Comment）
python -B -X utf8 -m drift_radar demo

# 2. 零配置扫描任意企业仓库并输出补丁与门禁
python -B -X utf8 -m drift_radar scan ./my-repo `
  --open-discovery `
  --html-out .runtime/report.html `
  --sarif-out .runtime/report.sarif `
  --patch-out .runtime/alignment.diff `
  --pr-comment-out .runtime/pr-comment.md `
  --fail-on high

# 3. 自动生成可提交入仓的 .driftradar.yaml
python -B -X utf8 -m drift_radar init ./my-repo

# 4. 仅检测本次 PR 改动触达的跨介质冲突
python -B -X utf8 -m drift_radar scan . --diff HEAD~1..HEAD --fail-on high

# 5. 预演或安全应用自动对齐补丁
python -B -X utf8 -m drift_radar scan ./my-repo --apply --dry-run
git apply .runtime/alignment.diff

# 6. 启动本地交互式 Web 工作台与 Z3 反例试算沙盒
python -B -X utf8 -m drift_radar serve examples/acme_refund_case --port 8785

# 7. 记录 SQLite 漂移历史并管理带到期日的豁免台账
python -B -X utf8 -m drift_radar scan ./my-repo --record
python -B -X utf8 -m drift_radar trend ./my-repo
python -B -X utf8 -m drift_radar suppress add refund.window_days --target ./my-repo --expires 2027-03-31 --reason "老客迁移期特批"

# 8. 体检运行环境、断言语法、豁免状态与历史库，及本地 pre-commit 暂存区门禁
python -B -X utf8 -m drift_radar doctor ./my-repo
python -B -X utf8 -m drift_radar scan . --staged --fail-on high

# 9. 运行 7 场景企业 Benchmark 与全量自动化单测
python -B -X utf8 -m drift_radar benchmark
python -B -X utf8 -m unittest discover -s tests -v
```

### Z3 反例交互试算沙盒实机界面

![DriftRadar v2.2 Z3 反例交互试算沙盒](docs/assets/workbench-sandbox.png)

---

## 文档导航

- 英文主说明：[README.md](README.md)
- 系统架构与编译管线：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 行业调研与开源仓拆解：[docs/RESEARCH_AND_BENCHMARKS.md](docs/RESEARCH_AND_BENCHMARKS.md)
- 独立工程开发约定：[AGENTS.md](AGENTS.md)

<div align="center">

# DriftRadar v2.1

**跨介质企业业务不变量与“自相矛盾”编译器**

*把企业代码、SQL、OpenAPI、`.env`、制度文档（Markdown / PDF / Word）、Agent 提示词与报价表格（CSV / Excel）统一编译为形式化中间表示 IR —— 用 Tree-sitter 真 AST 精确提取，用 Z3 SMT 证明多维反例见证与逻辑死锁，并输出可直接 `git apply` 的对齐补丁。*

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

## 核心能力（v2.1）

- **11 类企业异构介质真 AST + 跨文件符号与环境变量解析（保留优雅降级）**
  - **代码与契约**：Python `ast`（含 `os.getenv` / `os.environ.get` 默认回退与跨文件 `import` 常量传播）、TypeScript / TSX / JS（`tree-sitter` 真 AST + Zod + `process.env` 默认回退与跨文件导入）、Go（`tree-sitter`）、Java（`tree-sitter` + `@Max/@DecimalMax` 注解）、SQL DDL（`sqlglot` AST + 复合 `CHECK`）、OpenAPI 3.x / Swagger、`.env` 运行配置。
  - **制度、提示词与表格**：Markdown / 纯文本、PDF（`pymupdf`）、Word（`.docx` 段落与表格）、Agent YAML/JSON Prompt & Tool Schema（`yaml.compose` 精确物理行号）、CSV/TSV 与多 Sheet Excel（`.xlsx`）。
- **确定性中英双语单位、口径与极性归一化**
  - 统一换算 `万元/千元/元/分`、`自然日/工作日/周/月/小时/分钟`、`小数/百分比`、`含税/不含税`、`提前/延后`、`允许/禁止`、`v2.4 vs v1.8` —— **零大模型算术幻觉**。
- **多维条件 Z3 SMT 求解与死锁证明**
  - 自动从外层 `if` 分支、SQL `CHECK`、条款前提和表格 `scope/condition` 列抽取客户层级、合同阶段、订单类型、金额/信用分等结构化谓词；
  - **互斥人群零误报**：Z3 证明 `customer_tier=vip` 与 `customer_tier=standard` 交集为 `UNSAT`，自动抑制伪冲突；
  - **多维反例见证合成**：直接给出触发冲突的具体业务场景与输入值（如 `场景 {customer_tier=vip} 下，见证输入 20 自然日：左端放行 / 右端拒绝`）；
  - **形式化逻辑死锁（UNSAT Core）**：多文件联合约束无任何可行解时，直接由 Z3 输出最小冲突核。
- **零配置离线开放域发现与一键 `init`**
  - `--open-discovery` 无需预写 `.driftradar.yaml` 也无需付费 API，自动跨文件聚类未知业务阈值（免运费门槛、积分抵扣比例、登录失败次数、接口限流等）；
  - `drift-radar init .` 一键扫描仓库生成可提交入仓的 `.driftradar.yaml`；
  - 同时保留神经符号模式 `--discover-llm`：LLM 只提概念候选，数值换算与冲突证明仍 100% 由 Z3 确定性完成。
- **可直接 `git apply` 的自动对齐补丁**
  - `--patch-out alignment.diff` 按权威基线锚点自动生成聚合 Unified Diff，实测通过 `git apply --check`；
  - 支持 `--apply --dry-run` 预演与 `--apply` 同目录原子写回（`tmp + fsync + os.replace` + 源行指纹防误改）。
- **本地交互式 Web 工作台与 Z3 反例试算沙盒（`drift-radar serve`）**
  - 零前端构建 FastAPI 工作台，支持扫仓或直接拖拽上传法务 PDF/Word + 财务 Excel/CSV + 代码/Prompt 即时体检；内置 **Z3 反例试算沙盒**，实时输入客户层级与数值当场展示各介质放行/拒绝分裂矩阵。
- **带到期日豁免台账与 SQLite 漂移趋势**
  - 支持行内注释豁免（`# driftradar: ignore ... expires=2027-03-31`）与 `.driftradar-ignore.yaml`，到期后 CI 自动恢复告警杜绝永久静默；
  - 支持 `--record` 写入 WAL 模式 `.driftradar/history.db` 并通过 `drift-radar trend` 追踪新增、已修复与持续存量漂移。
- **企业 CI 与 Agent 原生 MCP**
  - 导出 **OASIS SARIF 2.1.0**（双文件 `locations` + `relatedLocations` 直挂 GitHub Code Scanning）、PR 增量扫描 `--diff HEAD~1..HEAD`、PR 评审 Markdown 评论 `--pr-comment-out`、以及 `invariants.v1.json` 跨项目契约；
  - 零依赖只读 `stdio` MCP Server（`drift-radar mcp`），暴露 5 个紧凑工具（含只读 `drift_generate_patch`）。

---

## 企业 5 场景 Benchmark 实测（v2.0）

运行 `python -B -X utf8 -m drift_radar benchmark` 一键复现：

| 评测场景 | 介质数 | 期望冲突 | 检出冲突 | Precision | Recall | F1 | Z3 证实 | 耗时 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `saas_refund_polyglot`（多介质四类冲突） | 5 | 13 | 13 | 100.0% | 100.0% | 100.0% | 9 | 185.1 ms |
| `fintech_lending_smt`（多维互斥 + UNSAT 死锁） | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 67.9 ms |
| `ecommerce_open_discovery`（零配置开放域） | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 37.3 ms |
| `clean_aligned_negative`（单位等价 + 互斥负样本） | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0 | 25.5 ms |
| `pr_incremental_diff`（真实 Git PR 增量） | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 3 | 137.5 ms |
| **汇总（Micro Aggregate）** | — | **21** | **21** | **100.0%** | **100.0%** | **100.0%** | **18** | **453.3 ms** |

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

# 8. 运行 5 场景企业 Benchmark 与全量自动化单测
python -B -X utf8 -m drift_radar benchmark
python -B -X utf8 -m unittest discover -s tests -v
```

### Z3 反例交互试算沙盒实机界面

![DriftRadar v2.1 Z3 反例交互试算沙盒](docs/assets/workbench-sandbox.png)

---

## 文档导航

- 英文主说明：[README.md](README.md)
- 系统架构与编译管线：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 行业调研与开源仓拆解：[docs/RESEARCH_AND_BENCHMARKS.md](docs/RESEARCH_AND_BENCHMARKS.md)
- 独立工程开发约定：[AGENTS.md](AGENTS.md)

<div align="center">

# DriftRadar v2.3

**跨介质企业业务不变量与“自相矛盾”编译器**

*把企业代码、SQL、OpenAPI、`.env`、TOML、Spring `.properties`、K8s ConfigMap、制度文档（Markdown / PDF / Word 多列表格）、Agent 提示词与报价表格（CSV / Excel）统一编译为形式化中间表示 IR —— 用 Tree-sitter 真 AST 精确提取，用 Z3 SMT 证明多维反例见证、闭区间范围、跨概念断言、层级权益倒挂与逻辑死锁，并输出可直接 `git apply` 的对齐补丁。*

[English](README.md) · [简体中文](README.zh-CN.md) · [配置手册](docs/CONFIG_AND_RULES_GUIDE.md) · [工作台手册](docs/WORKBENCH_USER_GUIDE.md) · [后端开发手册](docs/BACKEND_DEV_GUIDE.md) · [CI/CD 手册](docs/CI_AND_PRECOMMIT_GUIDE.md)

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

## 核心能力（v2.3）

- **13 类企业异构介质 + Markdown/Word 多列表格表头交叉解析**
  - **代码与运行配置**：Python `ast`（含 `os.getenv` 默认回退与跨文件 `import` 传播）、TS/JS（`tree-sitter` + Zod + `process.env`）、Go/Java（`tree-sitter`）、SQL DDL（`sqlglot`）、OpenAPI 3.x、`.env`、TOML（`tomllib`）、Java Spring `.properties`、K8s `ConfigMap` / `application.yml` 智能分流。
  - **制度、多列表格、提示词与电子表格**：Markdown / 纯文本 / PDF / Word（`.docx`）原生支持**多列人群矩阵表**与**两列键值规则表**表头交叉映射；Agent YAML/JSON Prompt & Tool Schema；CSV/TSV 与多 Sheet Excel（`.xlsx`）。
- **确定性多币种、精细时长与闭区间（`a~b`）归一化**
  - 支持 `CNY / USD / EUR / GBP / HKD / JPY` 跨币种检测与 `年/月/周/自然日/工作日/小时/分/秒/毫秒` 等价换算；
  - 支持闭区间范围（`7~14 个工作日`、`between $500 and $2,000`、`5%~10%`），由 Z3 直接执行双边区间交集与反例见证合成。
- **多维条件 Z3 SMT、跨概念断言、层级倒挂与声明式权威策略**
  - 互斥人群 `UNSAT` 零误报；`.driftradar.yaml` 支持 `authority.paths` 权威真源覆盖、`assertions:` 跨概念 Z3 关系断言（SARIF `DRIFT005`）与客户层级单调性倒挂检测。
- **大仓性能、Git Blame 归因、`watch` 监听与轻量容器分发**
  - 默认尊重 `.gitignore` 并原地剪枝；支持 `--cache` WAL SQLite 增量哈希缓存（改配置或符号表自动失效）与 PEP 562 懒加载 CLI；
  - 新增 `--blame` 冲突行级作者/日期/滞后天数归因、`drift-radar watch` 热监听、`--staged` + `.pre-commit-hooks.yaml`、轻量 `[ci]` extra 与多阶段 `Dockerfile`。
- **本地交互式 Web 工作台（`drift-radar serve`）**
  - 集成**冲突证据台**、**SVG 跨介质冲突拓扑图**、**Z3 反例试算沙盒**、带到期日豁免签收、补丁预演写回、漂移趋势图与 HTML/SARIF/JSON 一键导出（`/api/export`）。

---

## 企业 8 场景 Benchmark 实测（v2.3）

运行 `python -B -X utf8 -m drift_radar benchmark` 一键复现：

| 评测场景 | 介质数 | 期望冲突 | 检出冲突 | Precision | Recall | F1 | Z3 证实 | 耗时 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `saas_refund_polyglot`（多介质四类冲突） | 5 | 13 | 13 | 100.0% | 100.0% | 100.0% | 9 | 65.3 ms |
| `fintech_lending_smt`（多维互斥 + UNSAT 死锁） | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 60.7 ms |
| `ecommerce_open_discovery`（零配置开放域） | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 25.4 ms |
| `clean_aligned_negative`（单位等价 + 互斥负样本） | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0 | 33.8 ms |
| `pr_incremental_diff`（真实 Git PR 增量） | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 54.2 ms |
| `spring_cloud_config_polyglot`（TOML/Properties/K8s + 币种/秒分） | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 17.8 ms |
| `cross_concept_assertions_tiers`（Z3 跨概念断言 + 层级倒挂） | 2 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 20.7 ms |
| `markdown_table_and_ranges`（多列表格交叉解析 + 闭区间 Z3） | 2 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 75.0 ms |
| **汇总（Micro Aggregate）** | — | **27** | **27** | **100.0%** | **100.0%** | **100.0%** | **23** | **352.8 ms** |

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

## 文档与全套手册导航

- 英文主说明：[README.md](README.md)
- 配置与规则治理手册：[docs/CONFIG_AND_RULES_GUIDE.md](docs/CONFIG_AND_RULES_GUIDE.md)
- 前端工作台与 REST API 手册：[docs/WORKBENCH_USER_GUIDE.md](docs/WORKBENCH_USER_GUIDE.md)
- 后端引擎与二次开发手册：[docs/BACKEND_DEV_GUIDE.md](docs/BACKEND_DEV_GUIDE.md)
- CI/CD、Pre-commit 与 Docker 运维手册：[docs/CI_AND_PRECOMMIT_GUIDE.md](docs/CI_AND_PRECOMMIT_GUIDE.md)
- 系统架构与编译管线：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 行业调研与开源仓拆解：[docs/RESEARCH_AND_BENCHMARKS.md](docs/RESEARCH_AND_BENCHMARKS.md)
- 独立工程开发约定：[AGENTS.md](AGENTS.md)

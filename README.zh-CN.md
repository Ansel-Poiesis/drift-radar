<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg" />
  <img alt="DriftRadar — 跨介质企业业务不变量与自相矛盾编译器" src="docs/assets/hero-light.svg" width="100%" />
</picture>

<br /><br />

[![CI](https://github.com/Ansel-Poiesis/drift-radar/actions/workflows/ci.yml/badge.svg)](https://github.com/Ansel-Poiesis/drift-radar/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Ansel-Poiesis/drift-radar?color=1d4ed8&label=release)](https://github.com/Ansel-Poiesis/drift-radar/releases)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-3776ab)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-16a34a)](LICENSE)
[![Benchmark F1](https://img.shields.io/badge/8%E5%9C%BA%E6%99%AF%20F1-100.0%25%20(27%2F27)-15803d)](#企业-8-场景-benchmark-实测)
[![Offline](https://img.shields.io/badge/100%25%20%E6%9C%AC%E5%9C%B0%E7%A6%BB%E7%BA%BF-Z3%20SMT-0f172a)](#工作原理)

[**English**](README.md) · [**简体中文**](README.zh-CN.md) · [**配置手册**](docs/CONFIG_AND_RULES_GUIDE.md) · [**工作台与 API 手册**](docs/WORKBENCH_USER_GUIDE.md) · [**后端开发手册**](docs/BACKEND_DEV_GUIDE.md) · [**CI/CD 与 Docker 手册**](docs/CI_AND_PRECOMMIT_GUIDE.md)

</div>

---

## 为什么需要 DriftRadar？

企业研发系统与 AI Agent 上线后，最隐蔽也最致命的生产事故往往不是“模型笨”或“代码报错”，而是**公司内部不同部门、不同文件里的业务规矩早已互相打架**：

| 企业介质 | 文件里静默写着什么 | 线上真实后果 |
| --- | --- | --- |
| **法务与产品制度**（`refund_policy.md` / `.docx` / `.pdf`） | `<= 7 个工作日`、`<= 0.2 万元` 自动审批、`5% 含税`、定制单**严禁退款** | 对外合同与合规权威基线 |
| **后端业务代码**（`billing.py` / `.go` / `.java`） | `<= 14 自然日`、`<= 5000 元`、`0.05 不含税`、定制单 `True` | 系统性税差、越权自动出款与资损 |
| **前端与 API 契约**（`rules.ts` Zod / `openapi.yaml`） | `<= 10 天`、`<= 3000 元` | 前后端校验割裂，误拦正常用户 |
| **配置与数据库 DDL**（`policy.toml` / `.properties` / `schema.sql`） | `CHECK (refund_days <= 30)`、`DEFAULT TRUE`、`USD` 与 `CNY` 混用 | 存储与部署层放行非法交易 |
| **客服 AI Agent Prompt**（`support_agent_prompt.yaml`） | 承诺客户 `30 天全额退款`、允许定制单退款 | AI 满口答应，后端直接拒绝引发客诉 |
| **财务报价表与分层矩阵**（`.csv` / `.xlsx` / Markdown 表格） | `8% 含税` 违约金，或 VIP 权益反而不如普通客户 | 账单对不上合同、会员层级倒挂 |

DriftRadar 将制度、代码、提示词和表格中的规则统一为结构化表示。默认离线比较，在可形式化的条件下用 Z3 验证分歧。可选的大模型发现只提供候选概念。

### 如何复核一对冲突

运行 `python -m drift_radar demo`，在源码目录打开 `.runtime/demo_report.html`。已安装的命令会将内置演练报告写入当前目录下的 `.driftradar-demo`。离线页先按业务概念分组，再按编号核对两侧来源。Acme 样例的 31 对冲突涉及 6 个概念，其中退款窗口期占 13 对。同一条规则可以出现在多对结果中。

选择 `DRF-001`，试算 3,000、4,000 和 5,001 元。试算仅比较该对同口径阈值，制度参考值另列。含适用条件或工作日换算的案例须复核原文。筛选只影响阅读，导出保留整次扫描的规则和合并补丁。

补丁是候选修改。请先用 `scan <目录> --apply --dry-run` 在副本上预演。核对权限、生效日期、含税基数和实际调用路径。旧报告若缺失原文校验信息需要重扫。工作台写回时会核对预览目录和完整差异，按文件独立写入。内置基准按来源、业务概念、类别和适用条件逐项匹配，分数只代表固定样例。

---

## 与现有工具的本质差异

| 能力维度 | 传统 Linter / Semgrep | Policy 引擎（OPA / Conftest） | 纯大模型审阅（LLM-as-a-Judge） | **DriftRadar v2.3** |
| --- | :---: | :---: | :---: | :---: |
| 跨介质统一检查（代码 + 制度 + 表格 + Prompt + 配置） | 仅代码 | 仅结构化 JSON/YAML | 仅非结构化文本 | **13 类异构介质统一 IR** |
| 精确数值、多币种（USD/CNY/EUR）与细粒度单位换算 | 无 | 需手写 Rego | 算术与换算易幻觉 | **确定性归一化 + Z3 SMT** |
| 多维人群条件去误报（VIP vs 普通客户） | 无 | 手工编码 | 误报率高 | **Z3 检查适用条件是否互斥** |
| 跨概念关系断言与层级倒挂检测（`VIP < 普通`） | 无 | 部分支持 | 不可靠 | **Z3 实数求解（`DRIFT005`）** |
| 权威锚点锁定的一键 `git apply` 补丁 | 仅单文件 | 仅裁决 | 改写脆弱 | **逐文件核验与写回** |
| 100% 本地离线、零 API 费用与隐私外泄 | 是 | 是 | 否 | **是（核心包仅 189 KB）** |

---

## 工作原理

```mermaid
flowchart LR
    A["13 类企业异构介质<br/>Py · TS · Go · Java · SQL<br/>OpenAPI · .env · TOML · .properties<br/>MD/Word 多列表格 · PDF · YAML · Excel"] --> B["AST 与表格提取器<br/>+ 多语种跨文件符号表<br/>+ WAL 增量哈希缓存"]
    B --> C["确定性归一化层<br/>多币种 · 秒分/工作日<br/>闭区间 [a~b] · 多维人群谓词"]
    C --> D["Z3 SMT 形式化求解核<br/>互斥人群 UNSAT 去误报<br/>反例合成 · 死锁核 · 跨概念断言"]
    D --> E["可审计可落地交付件<br/>离线 HTML · SVG 冲突拓扑图<br/>SARIF 2.1.0 · git-apply 补丁<br/>PR 评论 · 只读 stdio MCP"]
```

---

## 实机视觉展示

### 1. 并排矛盾证据报告（`drift-radar demo` / `serve`）

![DriftRadar 跨介质矛盾证据报告](docs/assets/report-preview.png)

### 2. 交互式跨介质冲突拓扑图（`drift-radar serve`）

点击任意文件节点或红色连线，即可一键跳转筛选该文件的全部矛盾：

![DriftRadar 跨介质冲突拓扑图](docs/assets/workbench-topology.png)

### 3. 实时 Z3 反例试算沙盒（`drift-radar serve`）

实时拖动金额/天数滑块并切换客户层级与合同阶段，当场查看同一业务输入在全仓各介质中如何分裂为 `放行 ALLOW` 与 `拒绝 REJECT`：

![DriftRadar Z3 反例试算沙盒](docs/assets/workbench-sandbox.png)

<details>
<summary><strong>展开查看 Acme 样例实测 Z3 反例见证与自动生成的 <code>git apply</code> 补丁</strong></summary>

```text
DRF-001 [CRITICAL] refund.auto_approve_limit — 客服自动退款审批上限数值阈值冲突 (<= 3,000 元 vs <= 5,000 元)
  Z3 SMT 反例见证：输入 4,000 元 -> frontend_rules.ts 拒绝 / support_agent_prompt.yaml 放行
  权威基线锚点：refund_policy.md:13 (<= 2,000 元)
```

```diff
--- a/billing_service.py
+++ b/billing_service.py
@@ -13,2 +13,2 @@
 MAX_REFUND_WINDOW_DAYS = 14
-AUTO_APPROVE_REFUND_LIMIT_CNY = 5000
+AUTO_APPROVE_REFUND_LIMIT_CNY = 2000
```

</details>

---

## 企业 8 场景 Benchmark 实测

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

```bash
# 安装轻量 CI 组合（AST + Z3）或全量能力栈（含 Office / PDF / Web 工作台）
pip install -e ".[ci]"
# pip install -e ".[all]"

# 1. 运行内置 6 介质样例（自动产出 HTML / JSON / SARIF / git-apply 补丁 / PR 评论）
drift-radar demo

# 2. 扫描任意业务仓库（开放域聚类 + Git Blame 归因 + 增量缓存）
drift-radar scan ./my-repo --open-discovery --blame --cache \
  --html-out report.html --sarif-out report.sarif --patch-out alignment.diff --fail-on high

# 3. 启动本地交互式 Web 工作台（冲突拓扑图 + Z3 反例沙盒 + 拖拽体检 + 豁免签收）
drift-radar serve ./my-repo --port 8785

# 4. 自动生成 .driftradar.yaml 并体检环境与断言语法
drift-radar init ./my-repo
drift-radar doctor ./my-repo

# 5. 本地 pre-commit 暂存区拦截与开发热监听
drift-radar scan . --staged --cache --fail-on high
drift-radar watch ./my-repo --open-discovery --blame
```

---

## 全套前后端文档中心

| 手册名称 | 适用角色 | 核心内容 |
| --- | --- | --- |
| [**配置与规则治理手册**](docs/CONFIG_AND_RULES_GUIDE.md) | 架构师 · 业务负责人 | `.driftradar.yaml` 全字段、`authority.paths`、Z3 断言、多列表格、闭区间与到期豁免 |
| [**前端工作台与 REST API 手册**](docs/WORKBENCH_USER_GUIDE.md) | 产品 · 法务 · 财务 · 研发 | 5 大视图指南、SVG 拓扑图、Z3 试算沙盒、拖拽体检、完整 `/api/*` 接口参考 |
| [**后端引擎与二次开发手册**](docs/BACKEND_DEV_GUIDE.md) | 贡献者 · 平台研发 | 6 阶段编译管线、手把手新增 `BaseExtractor`、`invariants.v1` 与 `stdio` MCP |
| [**CI/CD、Pre-commit 与 Docker 手册**](docs/CI_AND_PRECOMMIT_GUIDE.md) | DevOps · 研发团队 | GitHub Actions + SARIF、GitLab CI、`.pre-commit-hooks.yaml`、Docker 与三周落地法 |
| [**系统架构设计**](docs/ARCHITECTURE.md) | 架构师 | 形式化 IR、多维 Z3 求解层与跨项目互连契约 |
| [**行业调研与对标报告**](docs/RESEARCH_AND_BENCHMARKS.md) | 研究者 | 与静态分析、Policy-as-Code、LLM 评测工具的深度对比 |

---

## 社区与协议

- [更新日志 (CHANGELOG)](CHANGELOG.md) · [贡献指南 (CONTRIBUTING)](CONTRIBUTING.md) · [安全与离线隐私声明 (SECURITY)](SECURITY.md)
- 基于 **MIT License** 开源 — 详见 [LICENSE](LICENSE)。

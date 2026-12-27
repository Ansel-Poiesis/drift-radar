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
[![Benchmark F1](https://img.shields.io/badge/15%E5%9C%BA%E6%99%AF%20F1-100.0%25%20(36%2F36)-15803d)](#企业-15-场景-benchmark-实测)
[![Offline](https://img.shields.io/badge/100%25%20%E6%9C%AC%E5%9C%B0%E7%A6%BB%E7%BA%BF-Z3%20SMT%202.0-0f172a)](#工作原理)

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

DriftRadar v3.0.0 将制度文档、多语种代码、配置、数据库 DDL、提示词与电子表格编译为统一的强类型中间表示（IR）。默认 100% 本地离线运行、零数据外传；安装 Z3 后执行形式化证明（仅装核心包时自动走确定性求解回退），可选大模型发现仅提出候选概念。

---

## v3.0.0 四大本地确定性跃迁支柱

1. **语义编译提取器 2.0**：
   - **多语言常量折叠与跨文件传播**：静态折叠 `60 * 60 * 24`、`1024 * 1024`、`10 * time.Second`、`Duration.ofMinutes(30)` 等表达式；自动归并 Pydantic `Field(ge=..., le=...)` 与 Zod `.min()/.max()` 双边区间；解引用 OpenAPI 本地 `$ref`；折叠 SQL `CREATE TABLE` + `ALTER TABLE` 迁移演进；完整支持 Excel 合并单元格及 Markdown/Word 多列表格。
   - **高信噪比开放发现去噪**：拦截 HTML/版本号/增量/计数噪声，消除无量纲阈值误推 CNY 与非业务时间变量误报。
2. **线程局部隔离 Z3 SMT 求解 2.0**：
   - **线程隔离 `z3.Context()`**（绝不触碰全局 `main_ctx`，每 512 次自动回收），8 线程并发冷热扫描与 FastAPI 并发请求零崩溃、零异常。
   - **复合布尔条件 AST（`And`/`Or`/`Not`）**、**广义开闭/半开区间（`[a, b]`、`(a, b]`、`!=`、负数域）**，新增 **`throughput`（`qps/rpm/rph/rpd` 与 `B/s..GiB/s`）**、**`data_size`（SI `KB..TB` 与 IEC `KiB..TiB`）** 及 **`bps` / `‰` 费率归一化**。
   - **方向性包含证明（`refinement_policy`）**：精确区分防御性收紧（`strict_refinement` 按策略降级）与越界放宽矛盾；叠加按币种分桶的 `unsat_core` 死锁隔离、链式跨概念断言（`0 < a <= b` + 除零拦截）与 **概念星型归约（`concept_clusters`）**。
3. **2PC 原子补丁引擎 2.0 与零信任安全加固**：
   - **Span 逆序精确定位改写 + Gate A 语法门禁自证**（`ast.parse` / `json.loads` / `yaml.safe_load` / `tomllib.loads` / `sqlglot`）+ **跨文件两阶段提交（2PC）原子写盘**，任何文件失败全量回滚，支持 `drift-radar patch rollback [tx_id]` 逐字节恢复。
   - **Drift Ratchet 棘轮治理（`baseline snapshot` + `--ratchet`）**：固化存量技术债指纹基线（`ratchet.v1`），CI 只拦截新增或严重度升级的漂移回归。
   - **9 渠道全链路凭据脱敏**（摘要、JSON、HTML、SARIF、Unified Diff、PR 评论、`invariants.v1`、Web API、MCP 零凭据泄露）、**Web / 7 工具只读 MCP 严格 403 根目录沙箱（`DRIFTRADAR_ALLOWED_ROOT`）**，以及 **PR 评论动态围栏与 HTML/表格注入防护**。
4. **统一双主题审阅工作台 2.0**：
   - 离线单文件 HTML 报告与在线 FastAPI Web 工作台共用 `drift_radar/report_ui/*` 的 `oklch` 浅/深双主题设计令牌（零外部 CDN）。
   - **交互式有向 SVG 冲突拓扑图 2.0**（权威星标锚点 `★ → 漂移节点`、缩放复位、点击直达筛选）、**概念全介质标尺（Concept Star Ruler）**、**离线三态审阅（确认修复/申请豁免/已知接受）+ 50 步 `Ctrl+Z` 撤销**、**细粒度补丁 Cherry-Pick + 2PC 事务回滚**，以及 **动态全维 Z3 反例试算沙盒 2.0**。

---

## 与现有工具的本质差异

| 能力维度 | 传统 Linter / Semgrep | Policy 引擎（OPA / Conftest） | 纯大模型审阅（LLM-as-a-Judge） | **DriftRadar v3.0.0** |
| --- | :---: | :---: | :---: | :---: |
| 跨介质统一检查（代码 + 制度 + 表格 + Prompt + 配置） | 仅代码 | 仅结构化 JSON/YAML | 仅非结构化文本 | **13 类异构介质统一 IR** |
| 精确数值、多币种、`bps`、速率（`throughput`）与存储（`data_size`） | 无 | 需手写 Rego | 算术与换算易幻觉 | **确定性归一化 + Z3 SMT 2.0** |
| 复合布尔 `And/Or/Not` 人群去误报与方向性包含证明 | 无 | 手工编码 | 误报率高 | **线程隔离 Z3 `UNSAT` 求证（0 FP）** |
| 跨概念链式断言与层级倒挂检测（`VIP < 普通`） | 无 | 部分支持 | 不可靠 | **Z3 实数求解（`DRIFT005`）** |
| 权威锚点锁定的跨文件安全补丁（`git apply` / `--apply`） | 仅单文件 | 仅裁决 | 改写脆弱 | **Gate A 语法自证 + 2PC 原子回滚** |
| 企业级零信任与 100% 离线隐私 | 是 | 是 | 否（费用与外泄风险） | **零外传 · 9 渠道脱敏 · 403 根目录沙箱** |

---

## 工作原理

```mermaid
flowchart LR
    A["13 类企业异构介质<br/>Py · TS/Zod · Go · Java · SQL<br/>OpenAPI $ref · .env · TOML · .properties<br/>MD/Word/Excel 表格 · PDF · Prompt"] --> B["语义编译提取器 2.0<br/>多语言常量折叠 · 跨文件符号表<br/>SHA-256 WAL 增量缓存"]
    B --> C["确定性归一化层<br/>多币种 · 精细时长 · bps<br/>速率 throughput · 存储 data_size<br/>开闭区间 · 复合布尔 AST"]
    C --> D["线程隔离 Z3 SMT 2.0<br/>复合人群 UNSAT 去误报<br/>方向性包含 · 概念星型归约<br/>死锁核 · 链式跨概念断言"]
    D --> E["全链路脱敏交付件<br/>双主题离线 HTML · 拓扑图 2.0<br/>SARIF 2.1.0 · 2PC 原子补丁<br/>Ratchet 棘轮 · PR 评论 · 7 工具 MCP"]
```

---

## 实机视觉展示（v3.0.0）

### 1. 离线审阅报告 2.0（`drift-radar demo` / `--html-out`）

单文件零 CDN，集成全介质概念标尺、三态审阅与 50 步撤销、交互式反例试算器，以及一键导出 PR 评论、豁免草稿与合并补丁：

![DriftRadar v3.0.0 离线审阅报告](docs/assets/report-preview.png)

### 2. 交互式有向 SVG 冲突拓扑图 2.0 — 深色主题（`drift-radar serve`）

以有向边直观展现「权威星标锚点 `★` → 漂移节点」的跨介质冲突链路，支持缩放、按概念过滤及点击直达证据卡片：

![DriftRadar v3.0.0 交互式有向 SVG 冲突拓扑图（深色主题）](docs/assets/workbench-topology.png)

### 3. 动态全维 Z3 反例试算沙盒 2.0（`drift-radar serve`）

一键由 Z3 求解触发分裂的反例值，或点击边界快捷标签与动态维度实时查看全仓各介质的 `放行` / `拒绝` 分裂现场：

![DriftRadar v3.0.0 动态 Z3 反例试算沙盒](docs/assets/workbench-sandbox.png)

### 4. 细粒度补丁 Cherry-Pick 与 2PC 原子事务回滚（`drift-radar serve`）

按冲突项勾选补丁，直观核验 Gate A 语法门禁通过状态与行级 Diff，支持预演、2PC 原子写回与一键逐字节回滚：

![DriftRadar v3.0.0 细粒度补丁 Cherry-Pick 与 2PC 面板](docs/assets/workbench-patches.png)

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

## 企业 15 场景 Benchmark 实测

运行 `python -B -X utf8 -m drift_radar benchmark` 一键复现（8 项经典基线 + 7 项 v3.0 Gen-3 旗舰场景）：

| 评测场景 | 介质数 | 期望冲突 | 检出冲突 | Precision | Recall | F1 | Z3 证实 | 耗时 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `saas_refund_polyglot`（多介质四类冲突） | 5 | 13 | 13 | 100.0% | 100.0% | 100.0% | 9 | 166.8 ms |
| `fintech_lending_smt`（多维互斥 + UNSAT 死锁） | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 55.4 ms |
| `ecommerce_open_discovery`（零配置开放域） | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 38.7 ms |
| `clean_aligned_negative`（单位等价 + 互斥负样本） | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0 | 23.3 ms |
| `pr_incremental_diff`（真实 Git PR 增量） | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 73.1 ms |
| `spring_cloud_config_polyglot`（TOML/Properties/K8s + 币种/秒分） | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 22.9 ms |
| `cross_concept_assertions_tiers`（Z3 跨概念断言 + 层级倒挂） | 2 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 17.5 ms |
| `markdown_table_and_ranges`（多列表格交叉解析 + 闭区间 Z3） | 2 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 25.6 ms |
| `eq_vs_neq_contradiction`（`==` vs `!=` / `<=` 完备比较） | 2 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 22.6 ms |
| `bilateral_interval_zero_fp`（Pydantic `Field(ge, le)` 双边区间归并） | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0 | 12.4 ms |
| `throughput_qps_vs_rpm`（`次/秒` vs `次/分钟` + `1 qps == 60 rpm`） | 2 | 1 | 1 | 100.0% | 100.0% | 100.0% | 1 | 9.8 ms |
| `compound_bool_or_else_zero_fp`（`OR` 与 `else` 德摩根补集 Z3 证明） | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0 | 19.8 ms |
| `cross_currency_deadlock_iso`（跨币种分桶 0 假死锁） | 2 | 1 | 1 | 100.0% | 100.0% | 100.0% | 1 | 5.9 ms |
| `chained_cross_concept_assertion`（链式 `0 < a <= b` + 除零安全拦截） | 1 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 30.1 ms |
| `directional_strict_refinement`（防御性收紧降级 vs 越界放宽阻断） | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 14.5 ms |
| **汇总（Micro Aggregate）** | — | **36** | **36** | **100.0%** | **100.0%** | **100.0%** | **32** | **538.2 ms** |

> 以上指标仅针对上述 15 项固定基准场景（按来源、概念、冲突类别与适用条件逐项匹配）。仅装纯 Python 核心包（无 `z3-solver` / `tree-sitter`）时，确定性求解回退同样可达到 **36/36（100.0% P/R/F1）**。

---

## 快速开始

```bash
# 安装轻量 CI 组合（AST + Z3）或全量能力栈（含 Office / PDF / Web 工作台）
pip install -e ".[ci]"
# pip install -e ".[all]"

# 0. 查看版本与环境/策略体检
drift-radar --version
drift-radar doctor .

# 1. 运行内置 6 介质样例（自动产出 HTML / JSON / SARIF / git-apply 补丁 / PR 评论）
drift-radar demo

# 2. 扫描任意业务仓库（开放域聚类 + Git Blame 归因 + 只读外部增量缓存）
drift-radar scan ./my-repo --open-discovery --blame --cache --cache-dir /tmp/dr-cache \
  --html-out report.html --sarif-out report.sarif --patch-out alignment.diff --fail-on high

# 3. Drift Ratchet 棘轮治理：固化存量快照，只拦截新增或升级回归
drift-radar baseline snapshot ./my-repo --out .driftradar-baseline.json
drift-radar scan ./my-repo --ratchet .driftradar-baseline.json --fail-on high

# 4. 2PC 原子补丁预演、定向应用与逐字节回滚
drift-radar scan ./my-repo --apply --dry-run
drift-radar scan ./my-repo --apply --select DRF-001
drift-radar patch list ./my-repo
drift-radar patch rollback --target ./my-repo

# 5. 启动沙箱隔离 Web 工作台 2.0（双主题 / 有向拓扑图 / Z3 试算沙盒 / 2PC 补丁与回滚）
drift-radar serve ./my-repo --port 8785

# 6. 自动生成 .driftradar.yaml、本地 pre-commit 拦截与开发热监听
drift-radar init ./my-repo
drift-radar scan . --staged --cache --fail-on high
drift-radar watch ./my-repo --open-discovery --blame
```

### 只读沙箱 MCP Server（7 工具）

通过环境变量 `DRIFTRADAR_ALLOWED_ROOT` 锁定允许访问的根目录（默认锁定当前工作目录，越界返回 403）：

```json
{
  "mcpServers": {
    "drift-radar": {
      "command": "python",
      "args": ["-B", "-X", "utf8", "-m", "drift_radar", "mcp"],
      "env": {
        "DRIFTRADAR_ALLOWED_ROOT": "/path/to/your/workspace"
      }
    }
  }
}
```

内置 7 个只读工具：`drift_scan_directory`、`drift_list_invariants`、`drift_export_invariants`、`drift_check_clause`、`drift_generate_patch`、`drift_explain_unsat` 与 `drift_verify_patch`。

---

## 全套前后端文档中心

| 手册名称 | 适用角色 | 核心内容 |
| --- | --- | --- |
| [**配置与规则治理手册**](docs/CONFIG_AND_RULES_GUIDE.md) | 架构师 · 业务负责人 | `.driftradar.yaml` 全字段、`data_size`/`throughput` 量纲、`refinement_policy`、Ratchet 棘轮、2PC 回滚与到期豁免 |
| [**前端工作台与 REST API 手册**](docs/WORKBENCH_USER_GUIDE.md) | 产品 · 法务 · 财务 · 研发 | 双主题工作台 2.0、有向 SVG 拓扑图 2.0、动态 Z3 沙盒、补丁 Cherry-Pick 与 2PC 回滚、403 沙箱及 `/api/*` 契约 |
| [**后端引擎与二次开发手册**](docs/BACKEND_DEV_GUIDE.md) | 贡献者 · 平台研发 | 6 阶段编译管线 2.0、线程隔离 Z3、9 渠道脱敏、自定义 `BaseExtractor`、`invariants.v1` 增量字段与 7 工具 MCP |
| [**CI/CD、Pre-commit 与 Docker 手册**](docs/CI_AND_PRECOMMIT_GUIDE.md) | DevOps · 研发团队 | GitHub Actions + SARIF、GitLab CI、`.pre-commit-hooks.yaml`、Docker 与 Drift Ratchet 三周落地法 |
| [**系统架构设计**](docs/ARCHITECTURE.md) | 架构师 | 形式化 IR、Z3 SMT 2.0 架构、2PC 原子补丁与跨项目互连契约 |
| [**行业调研与对标报告**](docs/RESEARCH_AND_BENCHMARKS.md) | 研究者 | 与静态分析、Policy-as-Code、LLM 评测工具的深度对比 |

---

## 社区与协议

- [更新日志 (CHANGELOG)](CHANGELOG.md) · [贡献指南 (CONTRIBUTING)](CONTRIBUTING.md) · [安全与离线隐私声明 (SECURITY)](SECURITY.md)
- 基于 **MIT License** 开源 — 详见 [LICENSE](LICENSE)。

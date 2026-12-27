# DriftRadar v3.0 系统架构设计

## 一、六阶段形式化编译管线

DriftRadar v3.0 将企业跨介质业务规则一致性检验建模为一条**100% 离线确定性、线程安全、可增量缓存、可证明、全链路脱敏、可 2PC 原子回滚的六阶段编译管线**：

```text
[13 类异构企业介质]                 [统一中间表示 IR]                   [线程隔离 Z3 SMT 2.0]            [全链路脱敏可审计交付件]
 Py / TS(Zod) / Go / Java  ──┐                                     ┌─ 复合布尔 And/Or/Not 去误报  ┌─ 双主题离线 HTML + 拓扑图 2.0
 SQL(ALTER) / OpenAPI $ref ──┤─> Extractors 2.0 + Normalizer ─> IR ┼─ 开闭区间/方向性包含/星型归约 ─┼─ OASIS SARIF 2.1.0 (DRIFT001-005)
 TOML / Properties / K8s   ──┤   8 大标准量纲(含 throughput/size)   ├─ 分桶 UNSAT 死锁 & 链式断言   ├─ 2PC 原子补丁 & patch rollback
 MD/PDF/DOCX/Excel/Prompt  ──┘   常量折叠 + SHA-256 WAL 缓存        └─ 声明式 authority 权威锚点    └─ Ratchet / PR 评论 / 7 工具 MCP
```

核心工程设计原则：
1. **IR-First 与可配置权威真源**：所有介质统一编译为携带 `ConditionPredicate` 与复合 `condition_expr` AST 的 `AtomicInvariant`，消除 $O(M^2)$ 介质组合爆炸；权威锚点支持 `.driftradar.yaml` 的 `authority.paths` 优先覆盖，再按 `effective_date → doc_version → medium_order` 裁决，并支持 `refinement_policy` 区分防御性收紧与越界放宽。
2. **语义编译提取 2.0 + 零崩溃降级**：TS/JS/Go/Java 优先走 Tree-sitter 真 AST（含常量折叠、Zod/Pydantic 双边区间归并、OpenAPI `$ref` 解引用、SQL `ALTER TABLE` 迁移折叠、Excel 合并单元格），环境缺省可选依赖时自动平滑降级，纯核心包仍保持 15 场景 Benchmark 36/36（100% F1）。
3. **线程局部 Z3 隔离**：每次求解均使用线程局部独立 `z3.Context()`（永不触碰全局 `main_ctx`，每 512 次自动回收），在高并发多线程扫描与 FastAPI Web 工作台下保持零崩溃与确定性输出。
4. **2PC 原子补丁与零信任边界**：Span 逆序精准改写叠加 Gate A 语法门禁自证与 `.driftradar/tx/` 两阶段提交原子回滚；9 渠道全链路凭据脱敏、Web/MCP 严格 403 根目录沙箱及 PR 评论防注入共同守住企业安全红线。

## 二、核心模块分工

| 模块 | 职责 |
| --- | --- |
| `drift_radar/models.py` | Pydantic v2 强类型 IR：`ConditionPredicate`、`ArtifactSource`（含 `span` / `canonical_coord`）、`NormalizedQuantity`（含开闭区间与 `upper_value`）、`AtomicInvariant`（含 `condition_expr`）、`ContradictionFinding`（含 `refinement_relation` / `fingerprint`）、`PatchSuggestion`、`ScanReport`（含 `concept_clusters` / `ratchet_summary`） |
| `drift_radar/concepts.py` | 可扩展业务概念注册表、8 大标准量纲与别名归一化（`data_size`、`throughput` 等）及项目策略加载器（`AuthorityPolicy`、`CrossConceptAssertion`、`tier_monotonicity`、`exclude`） |
| `drift_radar/conditions.py` | 中英自然语言条款、代码复合 `if/or/else` 分支、SQL `CHECK`、TOML/Properties 前缀与表格条件列的多维条件谓词与布尔 AST 抽取 |
| `drift_radar/normalizer.py` | 确定性 8 量纲归一化：多币种（CNY/USD/EUR/GBP/HKD/JPY + 周期换算）、精细时长、费率（`%`/`‰`/`bps`）、请求速率与带宽（`throughput`）、SI/IEC 存储（`data_size`）、布尔极性与语义版本 |
| `drift_radar/extractors/` | 13 类语义提取器 2.0：`code_ast.py`、`ts_js.py`、`polyglot_ast.py`、`sql_schema.py`、`openapi_env.py`、`config_files.py`、`doc_policy.py`、`prompt_rules.py`、`table_csv.py`、`table_excel.py` |
| `drift_radar/smt_solver.py` | 线程局部隔离 Z3 SMT 2.0：复合布尔条件重叠证明、开闭区间/负数/`!=` 见证合成、方向性 `strict_refinement` 证明、分桶 `unsat_core` 死锁检测、链式跨概念断言（含除零保护）与客户层级单调性倒挂检测 |
| `drift_radar/engine.py` | 跨介质冲突编译器：代表元归约、调用 Z3 2.0 与 `refinement_policy`、概念星型归约（`concept_clusters`）、运行时 `CODE ↔ PROMPT` 补盲与坏文件异常隔离 |
| `drift_radar/open_discovery.py` | 零配置高信噪比开放域候选抽取与去噪聚类（过滤 HTML/semver/delta/count 与无量纲误推 CNY）、`drift-radar init` 自动生成 |
| `drift_radar/symbol_table.py` | 多语种跨文件项目符号表与常量折叠引擎，支撑 `import` 传播与环境变量默认回退解析 |
| `drift_radar/patcher.py` | 权威锁定 Patcher 2.0：Span 逆序精准替换、Gate A 语法门禁自证（Py/JSON/YAML/TOML/SQL）、2PC 原子写盘事务台账与 `patch rollback` 逐字节恢复 |
| `drift_radar/redaction.py` | 零依赖 9 渠道全链路凭据脱敏引擎（API Key、Token、密码、PEM 私钥、URL 凭据与敏感赋值统一替换为 `[REDACTED]`） |
| `drift_radar/suppressions.py` | 带到期日的行内注释抑制与 `.driftradar-ignore.yaml` 豁免台账（过期自动失效并明文恢复告警） |
| `drift_radar/history.py` | WAL 模式 SQLite 漂移快照台账（`.driftradar/history.db`）、趋势差分与 `ratchet.v1` Drift Ratchet 棘轮基线比对 |
| `drift_radar/report_ui/` | 统一双主题零构建前端资产（6 文件）：`tokens.css`（`oklch` 浅/深主题）、`topology.js`（有向 SVG 拓扑图 2.0 + 结构化 Diff + 概念星型标尺）、`review.css`/`review.js`（离线三态审阅与 50 步撤销）、`workbench.css`/`workbench.js`（动态 Z3 沙盒与 Cherry-Pick 2PC 面板） |
| `drift_radar/web.py` & `web_ui.py` | 403 根目录沙箱隔离的 FastAPI 工作台 2.0（`drift-radar serve`）：目录扫描、多文件上传、动态 Z3 反例沙盒、Cherry-Pick 预审令牌写盘、2PC 回滚与脱敏导出 |
| `drift_radar/sarif.py` & `pr_comment.py` & `reporter.py` | 脱敏 OASIS SARIF 2.1.0（`DRIFT001`–`DRIFT005`）、防注入动态围栏 GitHub PR 评论、Rich 终端、JSON 与单文件离线 HTML 证据报告 2.0 |
| `drift_radar/mcp_server.py` | 零依赖、403 沙箱隔离（`DRIFTRADAR_ALLOWED_ROOT`）、脱敏只读 JSON-RPC 2.0 `stdio` MCP Server（7 工具，含 `drift_explain_unsat` 与 `drift_verify_patch`） |
| `drift_radar/cache.py` | `.gitignore` 规则解析器与并发安全 SHA-256 WAL SQLite 增量缓存（支持 `--cache-dir` 只读目标仓扫描） |
| `drift_radar/git_diff.py` | Git 增量 PR 过滤（`--diff`）、暂存区过滤（`--staged`）与行级 Git Blame 漂移归因（`--blame`） |
| `drift_radar/benchmark.py` | 15 场景可复现企业 Benchmark 套件（36/36 · 100.0% P/R/F1） |

## 三、跨项目互连契约

DriftRadar 保持与企业 AI 可靠性生态的零耦合 JSON 契约兼容：
- `invariants.v1.json`（`drift_radar/interop.py`）：导出脱敏权威业务不变量、开闭区间、复合布尔条件、代码别名与反例见证，直接供 `CiteFlow`、`PR-Autopsy` 与 `ToxiLLM` 消费；
- `drift-radar mcp`：7 工具沙箱只读 `stdio` MCP 协议供 IDE Coding Agent 及 `ContextMRI` 上下文体检直接调用。

# DriftRadar v2.3 系统架构设计

## 一、六阶段形式化编译管线

DriftRadar v2.3 将企业跨介质业务规则一致性检验建模为一条**确定性、可增量缓存、可证明、可归因、可自动出补丁的六阶段编译管线**：

```text
[13 类异构企业介质]                 [统一中间表示 IR]                   [Z3 SMT 形式化求解]              [可审计可应用交付件]
 Py / TS / Go / Java (AST) ──┐                                     ┌─ 互斥人群 UNSAT 去误报       ┌─ 离线 HTML 并排证据台
 SQL / OpenAPI / .env      ──┤─> Normalizer + Conditions ─> IR ────┼─ 多维反例与跨概念断言证明    ─┼─ OASIS SARIF 2.1.0 (DRIFT001-005)
 TOML / Properties / K8s   ──┤   多币种/秒分/税基/极性/条件谓词      ├─ 客户层级单调性 & UNSAT 死锁  ├─ git-apply Unified Diff & --staged
 MD / PDF / DOCX / Prompt / 表┘  + 离线开放域聚类 / 可选 LLM        └─ 声明式 authority 权威锚点    └─ PR Comment / Web 工作台 / MCP
```

核心工程设计原则：
1. **IR-First 与可配置权威真源**：所有介质统一编译为携带 `ConditionPredicate` 作用域谓词的 `AtomicInvariant`，消除 $O(M^2)$ 介质组合爆炸；权威锚点支持 `.driftradar.yaml` 的 `authority.paths` 优先覆盖，再按 `effective_date → doc_version → medium_order` 裁决。
2. **真语法树优先 + 零崩溃降级**：TS/JS/Go/Java 优先走 Tree-sitter 真 AST（屏蔽注释/字符串干扰、支持跨语句常量传播与外层 `if` 条件收集），SQL 优先走 `sqlglot` AST，环境缺省可选依赖时自动平滑降级。
3. **Neuro-Symbolic 严格隔离**：LLM（`--discover-llm`）与离线开放域聚类（`--open-discovery`）仅负责发现语义概念候选；所有数值换算、多维条件交集、反例见证与冲突判定 100% 由确定性引擎与 Z3 SMT 离线算清。
4. **可校验安全补丁**：自动补丁严格锁定全局权威锚点，永不把权威制度改向漂移代码；实写走源行指纹校验 + 同目录 `tmp + fsync + os.replace` 原子替换。

## 二、核心模块分工

| 模块 | 职责 |
| --- | --- |
| `drift_radar/models.py` | Pydantic v2 强类型 IR：`ConditionPredicate`、`ArtifactSource`、`NormalizedQuantity`、`AtomicInvariant`、`ContradictionFinding`、`PatchSuggestion`、`ScanReport` |
| `drift_radar/concepts.py` | 可扩展业务概念注册表与项目策略加载器（`AuthorityPolicy`、`CrossConceptAssertion`、`tier_monotonicity`、`exclude`） |
| `drift_radar/conditions.py` | 中英自然语言条款、代码 `if` 分支、SQL `CHECK`、TOML/Properties 前缀与表格 `scope/condition` 列的多维条件谓词抽取与归一化 |
| `drift_radar/normalizer.py` | 确定性多币种（CNY/USD/EUR/GBP/HKD/JPY）、精细时长（年/日/工作日/小时/分/秒/毫秒）、费率/计数/布尔/语义版本归一化 |
| `drift_radar/extractors/` | 13 类异构介质提取器：`code_ast.py`、`ts_js.py`、`polyglot_ast.py`、`sql_schema.py`、`openapi_env.py`、`config_files.py`（TOML + Spring `.properties`）、`doc_policy.py`、`prompt_rules.py`（智能区分 K8s/Spring 配置与 Agent Prompt）、`table_csv.py`、`table_excel.py` |
| `drift_radar/smt_solver.py` | Z3 SMT 求解层：多维作用域重叠证明、异或反例与跨币种见证合成、多规则 `unsat_core` 死锁证明、声明式跨概念关系断言求解（`evaluate_cross_concept_assertions`）与客户层级单调性倒挂检测（`detect_tier_inversions`） |
| `drift_radar/engine.py` | 跨介质冲突编译器：按 `(file, condition_signature)` 归约代表元、调用 Z3 去重/求证、跨币种口径冲突检测、运行时 `CODE ↔ PROMPT` 补盲与坏文件异常隔离 |
| `drift_radar/open_discovery.py` | 零配置离线开放域候选抽取（含 TOML/Properties）、中英词干 Token 聚类与 `drift-radar init` `.driftradar.yaml` 自动生成 |
| `drift_radar/symbol_table.py` | 多语种跨文件项目符号表：索引 Python/TS/JS/Go/Java/TOML/Properties/`.env` 常量，支撑 `import` 传播与环境变量默认回退值解析 |
| `drift_radar/suppressions.py` | 带到期日的行内注释抑制与 `.driftradar-ignore.yaml` 豁免台账（过期自动失效重告警、原子增删） |
| `drift_radar/history.py` | WAL 模式 SQLite 漂移快照台账（`.driftradar/history.db`）与跨次扫描新增/已修复/存量差分计算 |
| `drift_radar/web.py` & `web_ui.py` | 本地 FastAPI 交互式工作台（`drift-radar serve`）：目录扫描、拖拽多文件体检、Z3 反例交互试算沙盒、一键签收豁免、补丁预演、解析告警提示与 HTML/SARIF/JSON 一键导出 |
| `drift_radar/patcher.py` | 权威策略锁定的单行定向改写（含同文件佐证行与税基伴生开关）、聚合 `git apply` Unified Diff 合成及安全原子落盘 |
| `drift_radar/sarif.py` & `pr_comment.py` & `reporter.py` | OASIS SARIF 2.1.0（`DRIFT001`–`DRIFT005`）、GitHub PR Comment Markdown、Rich 终端、JSON 与单文件离线 HTML 证据报告 |
| `drift_radar/mcp_server.py` | 零依赖只读 JSON-RPC 2.0 `stdio` MCP Server（5 个紧凑工具） |
| `drift_radar/cache.py` | `.gitignore` 规则解析器与 WAL SQLite 增量文件哈希 IR 缓存（`.driftradar/cache.db`，配置/符号表变动自动失效） |
| `drift_radar/git_diff.py` | Git 增量 PR 过滤（`--diff`）、暂存区过滤（`--staged`）与行级 Git Blame 漂移归因（`--blame`） |
| `drift_radar/benchmark.py` | 8 场景可复现企业 Benchmark 套件与 Precision/Recall/F1/延迟评测器 |

## 三、跨项目互连契约

DriftRadar 保持与企业 AI 可靠性生态的零耦合 JSON 契约兼容：
- `invariants.v1.json`（`drift_radar/interop.py`）：导出权威业务不变量、代码别名与反例见证，直接供 `PR-Autopsy` 与 `ToxiLLM` 消费；
- `drift-radar mcp`：只读 `stdio` MCP 协议供 IDE Coding Agent 及 `ContextMRI` 上下文体检直接调用。

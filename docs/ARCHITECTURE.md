# DriftRadar 系统架构设计

## 一、设计目标与核心抽象

DriftRadar 将企业内跨介质业务规则一致性检查建模为一个**确定性四阶段编译管线**：

```text
[异构企业介质]                    [统一中间表示 IR]                  [跨介质冲突图谱]               [可审计交付件]
  billing_service.py  ──(AST)──┐                                  ┌─ Value Conflict        ┌─ Rich 终端报告
  refund_policy.md    ──(Doc)──┼─> Normalizer ─> AtomicInvariant ─┼─ Polarity Conflict  ───┼─ JSON 机读账本
  agent_prompt.yaml   ──(YAML)─┤   单位/极性/口径   (概念+范围+量纲) ├─ Unit/Basis Conflict   └─ 单文件 HTML 并排报告
  pricing_table.csv   ──(CSV)──┘                                  └─ Version Drift            + 对齐补丁建议
```

核心设计原则：
1. **统一中间表示（IR-First）**：所有提取器不直接做两两文件比对，而是将各介质内的业务规则编译为标准 `AtomicInvariant`，彻底避免 $O(M^2)$ 种介质组合的硬编码爆炸。
2. **对称建模 + 权威锚点归约**：不假设“代码永远是对的”或“文档永远是对的”。引擎先将所有介质的断言平等投入跨介质图谱，再依据 `effective_date` → `doc_version` → 介质业务权威序（`doc > table > code > prompt`）推导参考锚点，同时强制检查高危运行时配对（`code ↔ prompt`）。
3. **精确溯源（Compiler-Grade Provenance）**：每条不变量强制绑定 `ArtifactSource(path, medium, line_start, line_end, symbol, excerpt)`，任何冲突都能落到精确源码行、条款号、YAML 键路径或 CSV 行号。
4. **Local-First & Zero-Hallucination**：核心抽取、归一化与冲突编译 100% 确定性离线运行，可在 CI/CD 中秒级复现，无外部 API 依赖。

## 二、核心数据结构（`drift_radar/models.py`）

系统采用 Pydantic v2 强类型建模，确保内部管线、JSON 导出与未来 Web/API 契约完全一致：

| 模型 | 职责 | 关键字段 |
| --- | --- | --- |
| `ArtifactSource` | 物理与逻辑溯源坐标 | `path`, `medium (code/doc/prompt/table)`, `line_start`, `line_end`, `symbol`, `excerpt`, `doc_version`, `effective_date` |
| `NormalizedQuantity` | 归一化后的量纲、量值、口径与极性 | `raw_value`, `value`, `canonical_unit`, `dimension`, `comparable_value`, `basis`, `operator`, `polarity`, `version_tuple` |
| `AtomicInvariant` | 跨介质统一业务不变量 IR | `id`, `concept_key`, `concept_label`, `scope`, `quantity`, `source`, `confidence`, `extraction_method` |
| `PatchSuggestion` | 可执行的对齐修改建议 | `target_path`, `line_start`, `medium`, `current_excerpt`, `proposed_action`, `suggested_value` |
| `ContradictionFinding` | 跨介质矛盾编译结果 | `id`, `conflict_type`, `severity`, `concept_key`, `title`, `summary`, `impact`, `left`, `right`, `canonical_reference`, `patch_suggestions` |
| `ScanReport` | 完整扫描报告与聚合统计 | `project_root`, `generated_at`, `artifacts`, `invariants`, `findings`, `stats` |

## 三、模块分层与职责

### 1. 概念注册表（`drift_radar/concepts.py`）
维护可扩展的企业业务概念本体（`ConceptSpec`），定义每个业务不变量的：
- `concept_key`（如 `refund.window_days`、`refund.auto_approve_limit`、`refund.cancellation_fee_rate`、`refund.custom_deployment_eligible`、`subscription.renewal_notice_days`、`policy.version`）；
- `dimension`（`duration` / `currency` / `rate` / `boolean` / `version`）；
- 代码标识符别名、中英文文档/Prompt 关键词、YAML Tool Schema 参数名、CSV 指标名；
- 支持加载项目根目录可选配置文件 `.driftradar.yaml` 扩展自定义业务概念，无需改框架代码。

### 2. 确定性单位与极性归一化引擎（`drift_radar/normalizer.py`）
解决跨介质比对最大的“伪一致/伪冲突”陷阱：
- **时长量纲（`duration`）**：统一识别 `天`/`自然日`/`days`（`calendar_day`）、`工作日`/`business_days`（`business_day`，并计算可比换算值 `val × 7/5`）、`周`（`×7`）、`月`（`×30`）、`小时`（`/24`）。保留 `basis`（`calendar` vs `business_day`）以识别口径差异。
- **金额量纲（`currency`）**：统一换算为 `cny`——`元`/`CNY`（`×1`）、`千元`/`k`（`×1,000`）、`万元`/`万`（`×10,000`）、`分`（`/100`），避免 `0.2 万元` 与 `2000 元` 误报、同时精准揪出 `0.2 万元` 与 `5000 元` 冲突。
- **比率/费率量纲（`rate`）**：自动统一小数比率（`0.05`）与百分数（`5%`）至 `percent`（`5.0`），同时优先检测否定词抽取税基 `basis`（`tax_exclusive` 不含税 vs `tax_inclusive` 含税）。
- **极性与方向（`polarity` & `operator`）**：
  - 布尔/道义极性：`严禁`/`禁止`/`不支持`/`False` → `FORBID`；`允许`/`支持`/`可承诺`/`True` → `ALLOW`（严格先匹配否定词，杜绝子串误判）。
  - 时间偏移极性：`提前`/`之前`/`到期前`/`before` → `before`；`延后`/`之后`/`扣款后`/`after` → `after`。
  - 比较算子：`不超过`/`以内`/`le`/`maximum` → `<=`；`不少于`/`至少`/`ge`/`minimum` → `>=`；支持 `<`/`>`/`==`。
- **语义版本（`version`）**：将 `v2.4`、`2.1.0`、`1.8` 归一为整数元组 `(2, 4)`、`(2, 1, 0)`、`(1, 8)` 进行可比较排序。

### 3. 四类异构提取器（`drift_radar/extractors/`）
借鉴 `conftest` 的 `Parser` 注册表模式，由 `ExtractorRegistry` 按文件扩展名分发：
- **`code_ast.py`（Python AST 提取器）**：
  - 基于标准库 `ast` 解析模块/类常量赋值（`Assign`/`AnnAssign`）、Pydantic `Field(le=..., ge=..., lt=..., gt=...)` 约束、函数内 `if` 比较条件（`ast.Compare`）；
  - 结合同文件伴生标志（如 `*_TAX_INCLUSIVE = False`）与行尾注释（`# 不含税`）补全口径元信息，精准记录 `lineno` 与符号路径。
- **`doc_policy.py`（制度文档提取器）**：
  - 支持 `.md`/`.txt`，并可选借助 `pymupdf`（`fitz`）解析 `.pdf`；
  - 抽取文档头部版本与生效日期，维护 Markdown 章节标题栈作为 `symbol`，逐条款匹配概念并做归一化，输出带精确行号的 `AtomicInvariant`。
- **`prompt_rules.py`（Prompt 与 Tool Schema 提取器）**：
  - 支持 `.yaml`/`.yml`/`.json`；
  - 使用 `yaml.compose()` 解析 YAML 节点树，获取每一个键、Tool Schema 数值约束（`maximum`/`minimum`）与多行 `system_prompt` 文本内具体子句的**真实物理行号**。
- **`table_csv.py`（CSV 报价/配置表提取器）**：
  - 自适应表头映射（识别 `metric/key`、`operator/rule_operator`、`value`、`unit`、`basis/tax_basis`、`effective_date`、`notes`），逐行编译为带 `row:N` 定位的不变量。

### 4. 跨介质冲突编译器（`drift_radar/engine.py`）
冲突编译分三步执行：
1. **单文件内自检与代表元归约**：同一文件内若对同一 `(concept_key, scope)` 出现冲突直接记为内部自相矛盾；若多处一致（如模块常量与 Pydantic `Field` 一致），保留最高优先级定义作为该文件的代表元，并将佐证行号记入 `notes`，防止组合爆炸。
2. **跨介质锚点配对策略**：
   - 按 `(concept_key, scope)` 聚合跨文件代表元；
   - 选择权威锚点（排序键：`effective_date` 降序 → `doc_version` 降序 → 介质业务权威度 `doc > table > code > prompt`）；
   - 将每个其他介质的代表元与锚点逐一比对；
   - **运行时高危补盲**：若 `code` 与 `prompt` 均非锚点且二者本身也互相打架（例如 Agent 承诺 30 天而后端 14 天拒绝），额外强制发射一条 `CRITICAL` 运行时冲突，确保生产事故零漏报。
3. **四类矛盾判定优先级**：
   - `VERSION_DRIFT`：版本量纲元组不等；
   - `POLARITY_CONFLICT`：`ALLOW` vs `FORBID`、时间极性 `before` vs `after`、或数值区间无交集的反向约束（如 `<= 7` vs `>= 15`）；
   - `UNIT_BASIS_CONFLICT`：同量纲下 `basis` 不同（如 `business_day` vs `calendar`、`tax_inclusive` vs `tax_exclusive`），即便表面数字相同（`5%` vs `5%`）也能捕获；
   - `VALUE_CONFLICT`：量纲、口径、极性兼容但归一化数值不等（差值 `> 1e-6`）或边界开闭符号不一致。

### 5. 报告与证据交付（`drift_radar/reporter.py`）
- **Rich 终端视图**：清晰汇总卡片、文件清单、按严重度排序的冲突表与精简补丁指引；
- **JSON 账本**：完整序列化 `ScanReport`，供 CI 门禁、Webhook、仪表盘二次消费；
- **单文件离线 HTML 并排证据报告**：零外部 CDN，按“左侧证据 vs 右侧证据”直观并排展示源码摘录、归一化量值对比、冲突定性、业务影响与对齐修改建议，支持按严重度/冲突类型即时筛选。

## 四、MVP → v1 演进路线

| 阶段 | 目标范围 | 核心增量 |
| --- | --- | --- |
| **MVP（当前 v0.1）** | 四介质确定性离线编译器 | Python AST + Markdown/PDF + YAML Prompt/Tool Schema + CSV 提取；中英文单位/税基/极性归一化；4 类矛盾判定；Rich/JSON/单文件 HTML 报告与完整 `unittest` 覆盖 |
| **v0.5（多语言 + CI 门禁）** | 工程化接入研发流 | 集成 Tree-sitter 支持 TypeScript / Java / Go 业务代码；支持 SARIF 导出接入 GitHub Code Scanning；Git Diff 增量扫描与 PR Comment 自动回帖 |
| **v1.0（神经符号融合）** | 开放域企业规则治理 | 1) 可选 LLM 语义概念自动发现与映射（将未知制度条款自动聚类到概念图谱，仍由确定性引擎算数值/口径冲突，杜绝大模型算术幻觉）；2) 引入 Z3 SMT 求解器验证多条件嵌套规则（如 `VIP ∧ 首年 ∧ 定制版`）的可满足性与隐性逻辑死锁；3) FastAPI + DuckDB 本地历史漂移趋势看板 |

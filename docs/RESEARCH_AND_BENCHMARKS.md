# DriftRadar 行业调研与开源对标分析

> 调研日期：2026-12-25 · 覆盖方向：Spec/Doc-Code Drift、Policy-as-Code（OPA/Conftest/Cedar）、Agent 运行时治理与不变量、AST 规则抽取、跨文档自相矛盾检测。

## 一、核心痛点与行业空白

企业级 AI 应用与传统业务系统并存时，同一条业务规则往往分散在至少四类异构介质中：

1. **业务代码（Code）**：Python/Java/TS 里的硬编码常量、`if` 条件分支、Pydantic/Schema 字段边界；
2. **制度与合规文档（Policy Doc）**：法务、财务、运营维护的 Markdown / PDF / Word 规章条款；
3. **Agent 系统提示词与工具协议（Prompt & Tool Schema）**：YAML/JSON 配置中的自然语言指令与 Function Calling 参数上下限；
4. **报价与参数配置表（Pricing / Config Table）**：财务与运营维护的 CSV / Excel 费率表、审批阈值表。

当业务迭代时，四类介质由不同团队、按不同节奏修改，极易出现**静默自相矛盾**：例如法务制度改为「7 个工作日内退款、超过 0.2 万元需 CFO 审批」，财务表格把违约金改成「8% 含税」，后端代码仍写死 `14 天 / 5000 元 / 5% 不含税`，而客服 Agent 的 Prompt 还停留在去年版本，继续向客户承诺「30 天无理由全额退款」。这类跨介质漂移不会触发单元测试失败，也不会引发语法报错，却会在生产环境中直接导致资损、客诉和合规事故。

## 二、主流开源与前沿项目对标矩阵

以下 5 个代表性项目（含 1 组前沿学术/云厂商对照）均通过 GitHub API 与源码实地核验（数据采集于 2026-12-25）：

| 项目 / 仓库 | 领域定位 | Stars | License | 主要语言 / 活跃度 | 核心机制 | 针对跨介质矛盾的局限性 |
| --- | --- | ---: | --- | --- | --- | --- |
| **[open-policy-agent/conftest](https://github.com/open-policy-agent/conftest)**（OPA 生态，主仓 [opa](https://github.com/open-policy-agent/opa) `12,635★`） | Policy-as-Code / 多格式配置校验 | 3,324 | Apache-2.0 | Go · 2026-12-21 | 通过统一 `Parser` 注册表将 20+ 种结构化配置（YAML/JSON/HCL/INI/Dockerfile 等）反序列化为统一数据对象，用 Rego 策略引擎执行 `deny`/`warn` 断言，支持 `combine` 跨文件聚合校验 | 强依赖人工预先编写 Rego 规则；无法解析非结构化自然语言制度文档或命令式 Python 代码 AST，也无法自动发现未预先编码的“规则互相打架” |
| **[invariantlabs-ai/invariant](https://github.com/invariantlabs-ai/invariant)** | Agent 策略语言与 Trace 不变量检查 | 481 | Apache-2.0 | Python · 2026-01-12 | 自研 Python 风格声明式策略 DSL（`policy.iv`），编译为 AST 与 `RuleSet`，在 Agent 多轮消息与工具调用 Trace 上进行模式匹配并输出带精确 `Range/json_path` 溯源的违规报告 | 面向**运行时 Trace 拦截**，而非静态编译期“代码 × 制度 × 提示词 × 表格”四端对齐；默认 `RemotePolicy` 需依赖远端服务，企业离线合规落地门槛高 |
| **[FlorianBruniaux/ctxharness](https://github.com/FlorianBruniaux/ctxharness)**（同类参考 [codument](https://github.com/jakubsuplicki/codument) `48★`） | AI 指令与文档漂移检测 | 32 | MIT | TypeScript · 2026-12-01 | 拆分 `Extractor`（从 `package.json`/`.nvmrc` 等取真值）与 `Scanner`（在 `CLAUDE.md`/`AGENTS.md` 中启发式扫描版本、路径、脚本声明），内置误报过滤与生成文件识别 | 仅校验工程元信息（版本号、文件路径、npm 脚本），不支持业务数值、单位换算、含税/极性等业务不变量；假设“单向真值”（配置文件永远对、文档错），无法处理企业内任意一端都可能过期的对称漂移 |
| **[microsoft/agent-governance-toolkit](https://github.com/microsoft/agent-governance-toolkit)** | 企业级 Agent 治理与零信任安全 | 6,859 | MIT | Python · 2026-12-23 | 覆盖 OWASP Agentic Top 10 的综合治理套件，提供策略执行、零信任身份、沙箱隔离与可靠性护栏 | 侧重安全边界与运行时执行管控，缺乏对企业内部制度文档、财务 CSV 表格与业务代码之间业务语义一致性的静态对账能力 |
| **[semgrep/semgrep](https://github.com/semgrep/semgrep)** & **[cedar-policy/cedar](https://github.com/cedar-policy/cedar)** / **AWS Bedrock ARc** / **[MINE-USTC/RRC-DSCD](https://github.com/MINE-USTC/RRC-DSCD)** | AST 静态分析 / 形式化 SMT 策略验证 / 文档自相矛盾 NLP | 18,488 / 1,983 / 7 | LGPL-2.1 / Apache-2.0 / MIT | OCaml+Py / Rust / Python · 2026-12 | Semgrep 擅长单介质代码 AST 模式扫描；Cedar 与 AWS Bedrock Automated Reasoning Checks 用神经符号 + SMT 求解器验证策略无逻辑死锁；RRC-DSCD（EMNLP 2025）用增强引用覆盖做纯文本长文档自相矛盾检测 | Semgrep 不跨文档/表格；Bedrock ARc 绑定闭源云服务且聚焦纯文本策略到回答的校验；学术 NLP 方案全依赖大模型推理，无确定性单位归一化与代码 AST 溯源，误报率与算力成本高 |

## 三、本地 `.references/` 精选开源仓源码级拆解

已将 3 个许可清晰、体积精干、架构极具参考价值的代表仓库通过 `git clone --depth 1 --single-branch` 克隆至本地 `drift-radar/.references/`（已列入 `.gitignore`），并逐一阅读其核心源码：

### 1. `open-policy-agent/conftest`（`.references/conftest`，Apache-2.0，Go）

- **实读源码**：`parser/parser.go`、`parser/format.go`、`policy/engine.go`
- **可借鉴架构设计**：
  - **统一解析器接口与路径分发注册表**（`parser/parser.go` L68-L200）：定义极简 `Parser` 接口与可选 `PathAwareParser`，通过 `NewFromPath(path)` 按扩展名与文件名自动路由到 20+ 解析器，全部映射到统一内部数据结构。DriftRadar 的 `ExtractorRegistry` 直接吸收这一模式，将 `.py` / `.md` / `.yaml` / `.csv` 收敛为统一的 `AtomicInvariant` IR。
  - **跨文件组合与多文档拆分**（`parser/format.go` `CombineConfigurations`、`policy/engine.go` L180-L198）：单个文件可能包含多条独立规则（如多段 YAML 或多条函数条件），引擎需支持单文件产出多个独立断言并统一归档到原文件路径下。
  - **明确的分级输出契约**（`policy/engine.go` L46-L48）：将 `warn` 与 `deny/violation` 清晰分离，便于接入 CI 门禁按严重度决定是否阻断构建。
- **我们要避开的坑**：
  - 不要求用户先学一门专有 DSL（如 Rego）才开始扫描；DriftRadar 必须支持**零规则文件开箱即扫**，自动抽取并发现跨介质冲突。

### 2. `invariantlabs-ai/invariant`（`.references/invariant`，Apache-2.0，Python）

- **实读源码**：`invariant/analyzer/policy.py`、`invariant/analyzer/language/ast.py`、`invariant/analyzer/runtime/range.py`、`invariant/analyzer/runtime/rule.py`
- **可借鉴架构设计**：
  - **编译器级源码定位抽象**（`language/ast.py` `Location` 与 `SourceCode`）：每个 AST 节点携带精确的 `(path, line, column)` 与原文窗口，出错时可打印带上下文的定位片段。DriftRadar 将其抽象为 `ArtifactSource(path, medium, line_start, line_end, symbol, excerpt)`，确保每条冲突都能直指具体代码行、文档条款、YAML 键路径或 CSV 行号。
  - **结构化 + 子串双模寻址**（`runtime/range.py` `Range`）：同时兼容 `json_path`（结构化对象路径）与 `start/end` 偏移量。DriftRadar 在 YAML/CSV 中记录 `symbol` 逻辑路径（如 `tools.issue_refund.amount_cny`、`row:4 (auto_approve_limit)`），同时保留物理行号。
  - **规则求值与去重键设计**（`runtime/rule.py` `RuleApplication` 与 `exc.key`）：将条件匹配与告警构造解耦，并为每条违规生成稳定去重键，避免同一根因反复刷屏。
- **我们要避开的坑**：
  - `policy.py` L188 默认 `RemotePolicy` 需连云端，对企业敏感业务代码与财务表格不友好。DriftRadar 坚持 **Local-First + 确定性编译核心**，无需外传任何企业源码或制度文本即可离线运行。

### 3. `FlorianBruniaux/ctxharness`（`.references/ctxharness`，MIT，TypeScript）

- **实读源码**：`packages/core/src/scan.ts`、`packages/core/src/runner.ts`、`packages/core/src/extractors/index.ts`、`packages/core/src/reporter.ts`
- **可借鉴架构设计**：
  - **启发式抽取中的显式误报抑制清单**（`scan.ts` L88-L162）：在提取版本号与路径前，显式剔除 URL、模板占位符 `{slug}`、路由路径和范围运算符，极大降低静态扫描噪声。DriftRadar 在文档与 Prompt 抽取器中借鉴此思路，在归一化前区分否定词（`不含税` 优先于 `含税`、`不支持` 优先于 `支持`）并忽略示例代码块干扰。
  - **Extractor / Scanner 职责解耦与生成文件感知**（`runner.ts` `detectGeneratedFile`、`AssertionResult` 多状态机）：扫描引擎对单文件异常做隔离容错，不因一个损坏文件导致全局崩溃，并区分真实违规与允许忽略项。
  - **高信噪比 CLI 报告排版**（`reporter.ts`）：定宽对齐摘要表 + 明细区 + 机器可读 JSON，兼顾人类审阅与 CI 自动化消费。
- **我们要避开的坑**：
  - `ctxharness` 假定代码/配置文件是绝对真值（只做“单向核对”），且仅停留在技术元数据层。在真实企业中，往往是**法务文档或财务表先更新，代码和 Prompt 还没来得及改**。DriftRadar 采用**对称不变量图谱 + 权威锚点推导（按生效日期/版本号/介质权重）**，显式展示两端证据并生成由人拍板的双向/定向对齐补丁建议。

## 四、DriftRadar 的差异化护城河

综合上述对标，DriftRadar 切中了一个尚未被现有工具覆盖的高价值交叉地带——**“跨介质业务不变量编译器”**：

1. **四介质统一编译（Code × Doc × Prompt × Table）**：打破“代码静态分析只看代码、文档查重只看文本、Guardrail 只拦运行时”的孤岛，首次将 Python AST、Markdown/PDF 规章、Agent Prompt/Tool Schema、CSV 报价表编译到同一 `AtomicInvariant` 中间表示（IR）。
2. **确定性中文/双语业务单位与口径归一化**：内置天数/工作日/月、元/万元、小数比率/百分比、含税/不含税、提前/延后、允许/禁止等确定性归一化引擎——零幻觉、毫秒级运行，直接揪出“数字一样但含税口径不同（`5% 含税` vs `5% 不含税`）”或“单位不同（`7 工作日` vs `14 自然日`）”这类纯文本比对和普通大模型极易漏掉的暗坑。
3. **四类矛盾精确分类 + 并排溯源补丁**：不仅报错，还将冲突结构化为 `value_conflict`（数值阈值）、`polarity_conflict`（极性/方向）、`unit_basis_conflict`（单位/口径）、`version_drift`（版本滞后），自动定位权威基线并输出带精确行号的并排证据报告与修改建议。
4. **Local-First 可演进为神经符号架构**：MVP 阶段 100% 离线确定性编译（可在企业内网和 CI 中零 API 成本稳定回归）；v1 阶段可无缝叠加 LLM 语义概念对齐与 Z3/SMT 复合条件求解器，形成“确定性编译器底座 + 可选神经符号增强”的双层护城河。

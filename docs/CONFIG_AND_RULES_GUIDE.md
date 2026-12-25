# DriftRadar 配置与规则治理手册（v2.3）

本手册完整说明 `.driftradar.yaml` 策略声明、`.driftradar-ignore.yaml` 到期豁免台账、行内豁免注释、Markdown/Word 多列表格写法以及闭区间/多币种规则规范。

---

## 一、`.driftradar.yaml` 全字段参考

将 `.driftradar.yaml`（或 `.driftradar.yml`）放在项目根目录并提交入 Git。可使用 `drift-radar init .` 自动生成初稿，使用 `drift-radar doctor .` 校验配置语法。

```yaml
version: 2

# 1. 声明式权威真源（SSOT）策略：同时决定冲突对比锚点与 `git apply` 补丁对齐方向
authority:
  # 路径优先级从高到低，支持 fnmatch 与 `dir/**`
  paths:
    - "contracts/**"
    - "docs/policies/refund_policy.md"
    - "openapi.yaml"
  # 介质默认权威序（未命中 paths 时生效）
  medium_order:
    - doc
    - table
    - code
    - prompt

# 2. 排除扫描路径（默认已自动尊重项目 `.gitignore` 与常见构建目录）
exclude:
  - "archive/**"
  - "docs/drafts/*.md"
  - "**/fixtures/**"

# 3. 客户层级权益单调性检测开关（默认 true：自动捕获 VIP 权益劣于普通用户的倒挂）
check_tier_monotonicity: true

# 4. 自定义业务概念注册表（会与内置概念合并，同名 key 覆盖内置定义）
concepts:
  - key: refund.max_single_amount
    label: 单笔退款最高限额
    dimension: currency          # duration | currency | rate | boolean | version | count
    default_operator: "<="       # <= | < | >= | > | == | != | allow | forbid
    tier_monotonicity: higher_is_better  # higher_is_better | lower_is_better | none
    code_aliases:
      - max_single_refund_amount
      - single_refund_cap
    yaml_keys:
      - max_single_refund_amount
    csv_keys:
      - max_single_amount
      - 单笔退款最高限额
    text_keywords:
      - 单笔退款最高限额
      - 单笔最高退款
    business_impact: "单笔退款限额漂移可能导致资金风控闸门失效。"

  - key: session.timeout
    label: 会话超时时间
    dimension: duration
    default_operator: "<="
    code_aliases:
      - session_timeout_minutes
      - session_timeout_seconds
    text_keywords:
      - 会话超时
      - 登录有效期

# 5. 声明式跨概念 Z3 关系断言（违背时触发 INVARIANT_VIOLATION / SARIF DRIFT005）
assertions:
  - id: auto-within-single-cap
    expr: "refund.auto_approve_limit <= refund.max_single_amount"
    severity: critical           # critical | high | medium | low
    message: "自动审批退款上限不得超过单笔退款最高限额"

  - id: renewal-covers-refund
    expr: "subscription.renewal_notice_days >= refund.window_days"
    severity: high
    message: "取消续费提前通知期应不短于全额退款窗口"

  - id: sla-minimum-floor
    expr: "sla.uptime_target >= 99.5"
    severity: high
    message: "对外承诺的服务可用性 SLA 不得低于 99.5%"
```

### 权威裁决顺序说明

DriftRadar 对同一业务概念下的多份声明按以下元组降序选择权威基线：
1. `authority.paths` 命中顺序（靠前最高）；
2. 文档/配置显式声明的 `effective_date`（`YYYY-MM-DD`，越新越高）；
3. `doc_version` / `policy_version` 语义版本号（越高越权威）；
4. `authority.medium_order`（默认 `doc > table > code > prompt`）。

---

## 二、内置业务概念与维度规范

### 1. 内置 7 个开箱即用核心概念

| Concept Key | 名称 | 维度 | 默认操作符 | 层级单调性 |
| --- | --- | --- | --- | --- |
| `refund.window_days` | 全额退款申请窗口期 | `duration` | `<=` | `higher_is_better` |
| `refund.auto_approve_limit` | 客服自动退款审批上限 | `currency` | `<=` | `none` |
| `refund.cancellation_fee_rate` | 提前解约违约金费率 | `rate` | `==` | `lower_is_better` |
| `refund.custom_deployment_eligible` | 私有化定制部署退款资格 | `boolean` | `forbid` | `none` |
| `subscription.renewal_notice_days` | 年度订阅取消续费通知期 | `duration` | `>=` | `none` |
| `sla.uptime_target` | 服务可用性 SLA 目标 | `rate` | `>=` | `higher_is_better` |
| `policy.version` | 业务策略基线版本 | `version` | `==` | `none` |

### 2. 多币种、精细时长与闭区间写法

- **多币种**：自动识别 `CNY`（`元 / 万元 / 千元 / ¥ / RMB`）、`USD`（`$ / US$ / USD / 美元`）、`EUR`（`€ / EUR / 欧元`）、`GBP`（`£ / GBP / 英镑`）、`HKD`（`HK$ / HKD / 港币`）、`JPY`（`JPY / 日元`），以及代码/配置键后缀 `_usd / _eur / _gbp / _hkd / _jpy`。不同币种比较（如 `USD` vs `CNY`）会直接报 `CRITICAL` 币种口径冲突。
- **精细时长**：统一折算 `年 / 月 / 周 / 自然日 / 工作日 / 小时 / 分钟 / 秒 / 毫秒`（`30 minutes == 1800 seconds == 1800000 ms` 视为等价，0 误报；`工作日` 与 `自然日` 严格区分并报口径冲突）。
- **闭区间范围**：支持 `7~14 个工作日`、`7-14 天`、`7 至 14 天`、`between 7 and 14 days`、`1000~5000 元`、`5%~10%`，由 Z3 直接进行双边闭区间 `[low, high]` 交集与反例求解。

### 3. Markdown 与 Word（`.docx`）表格编写建议

DriftRadar 原生解析两类表格结构：

**类型 A：多列人群矩阵表**（自动用表头绑定概念，用首列绑定人群条件）

```markdown
| 客户层级 | 退款窗口期（工作日） | 自动审批上限 | 违约金费率（含税） |
| --- | --- | --- | --- |
| VIP 客户 | 30 | 5000 元 | 3% |
| 普通客户 | 7 | 2000 元 | 5% |
```

**类型 B：两列键值规则表**

```markdown
| 规则项 | 阈值规定 | 适用范围 |
| --- | --- | --- |
| 全额退款窗口期 | 7~14 个工作日 | 普通客户 |
| 自动审批上限 | 2000 元 | 全部 |
```

---

## 三、带到期日的豁免治理（Suppressions）

DriftRadar 禁止“永久静默技术债”。所有豁免均建议绑定 `expires` 到期日期，到期后 CI 自动恢复告警。

### 1. 台账文件 `.driftradar-ignore.yaml`

推荐使用 CLI 原子操作（也可直接在 Web 工作台点击「签收临时豁免」）：

```bash
drift-radar suppress add refund.window_days \
  --target . \
  --path "legacy/billing_v1.py" \
  --expires 2027-03-31 \
  --approved-by "legal-team" \
  --reason "老客合同迁移过渡期特批"

drift-radar suppress list .
drift-radar suppress remove SUP-001 --target .
```

### 2. 行内注释豁免

在漂移代码、YAML、SQL 或 Markdown 中写一行带到期日的注释，对下一行生效：

```python
# driftradar: ignore refund.window_days expires=2027-03-31 reason="历史老客宽限期"
MAX_REFUND_WINDOW_DAYS = 14
```

---

## 四、常见配置排错

运行 `drift-radar doctor .`（或 `drift-radar doctor . --json`）可一次性核查：
1. 当前 Python 环境中 `z3-solver`、`tree-sitter`、`sqlglot`、`openpyxl`、`python-docx`、`pymupdf`、`fastapi` 是否就绪；
2. `.driftradar.yaml` 是否存在 YAML 语法错误或无效的 `assertions` 表达式；
3. `.driftradar-ignore.yaml` 中是否存在已过期但未清理的豁免项；
4. `.driftradar/history.db` 历史库快照状态。

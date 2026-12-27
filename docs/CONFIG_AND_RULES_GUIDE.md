# DriftRadar 配置与规则治理手册（v3.0）

本手册完整说明 `.driftradar.yaml` 策略声明（含 `data_size` / `throughput` 量纲与 `refinement_policy`）、Drift Ratchet 棘轮治理、2PC 原子补丁与回滚、`.driftradar-ignore.yaml` 到期豁免台账、Markdown/Word/Excel 表格写法，以及 `invariants.v1` 增量字段与 7 工具只读 MCP 规范。

---

## 一、`.driftradar.yaml` 全字段参考

将 `.driftradar.yaml`（或 `.driftradar.yml`）放在项目根目录并提交入 Git。可使用 `drift-radar init .` 自动生成初稿，使用 `drift-radar doctor .` 校验配置语法。

```yaml
version: 3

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

# 4. 方向性包含策略（v3.0 新增）：区分防御性收紧（strict_refinement）与越界放宽（contradiction）
refinement_policy:
  allow_stricter_edge: true      # 允许非权威边缘侧比权威基线更严格（不触发高危阻断）
  stricter_edge_severity: low    # 防御性收紧降级目标级别：low | medium

# 5. 自定义业务概念注册表（会与内置概念合并，同名 key 覆盖内置定义）
concepts:
  - key: refund.max_single_amount
    label: 单笔退款最高限额
    # 全部 8 种标准量纲：duration | currency | rate | boolean | version | count | throughput | data_size
    dimension: currency
    default_operator: "<="       # <= | < | >= | > | == | != | allow | forbid | between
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

  - key: api.rate_limit
    label: 接口限流速率
    dimension: throughput        # 支持 qps/rps/rpm/rph/rpd/次每分 与 B/s..GiB/s 带宽
    default_operator: "<="
    code_aliases:
      - api_rate_limit_qps
      - gateway_rpm_limit
    text_keywords:
      - 接口限流
      - 限流速率

  - key: upload.max_file_size
    label: 单文件上传大小上限
    dimension: data_size         # 支持 SI（B/KB/MB/GB/TB）与 IEC（KiB/MiB/GiB/TiB）自动折算为字节
    default_operator: "<="
    code_aliases:
      - max_upload_size_mb
      - max_payload_bytes
    text_keywords:
      - 单文件上传上限
      - 文件大小限制

# 6. 声明式跨概念 Z3 关系断言（支持链式比较 `0 < a <= b` 与除零安全拦截，违背触发 DRIFT005）
assertions:
  - id: auto-within-single-cap
    expr: "0 < refund.auto_approve_limit <= refund.max_single_amount"
    severity: critical           # critical | high | medium | low
    message: "自动审批退款上限必须大于 0 且不得超过单笔退款最高限额"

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

### `refinement_policy` 方向性包含语义

当边缘介质（如前端校验、API 网关）声明的规则**严格收紧**了权威基线（例如制度规定 `<= 30 天`，前端收紧为 `<= 14 天`），Z3 SMT 求解器会证明其满足 `strict_refinement`（边缘允许集合 $\subset$ 权威允许集合）；若反向放宽（如 `<= 60 天`）则判定为 `contradiction`。启用 `allow_stricter_edge: true` 后：
- `strict_refinement` 且区间非空交集的发现会自动降级至 `stricter_edge_severity`（默认 `low`），不阻断高危 CI 门禁；
- 越界放宽（`contradiction`）或完全不相交（`UNSAT`）仍保持 `HIGH` / `CRITICAL` 阻断。

---

## 二、内置业务概念与 8 大标准量纲规范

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

### 2. 8 大标准量纲与自动别名归一化

DriftRadar v3.0 支持以下 8 种规范量纲（配置中误写常见别名如 `storage` / `bytes` / `qps` / `money` 时会自动归一化并记录提示日志）：

| 标准 `dimension` | 统一基准单位 | 支持输入写法与等价换算 | 自动识别的别名 |
| --- | --- | --- | --- |
| `duration` | `calendar_day` / `business_day` | `年 / 月 / 周 / 自然日 / 工作日 / 小时 / 分钟 / 秒 / 毫秒`（`30m == 1800s == 1800000ms` 零误报；工作日与自然日严格报口径冲突） | `time` |
| `currency` | ISO 币种（`cny` / `usd` / `eur` / `gbp` / `hkd` / `jpy`） | `元 / 千元 / 万元 / 分 / k / million`、周期换算（`/month ↔ /year`）及 `_usd` 等后缀；跨币种比较直报 `CRITICAL` | `money`, `amount`, `price` |
| `rate` | `percent` | 百分比 `%`、小数比率 `0.05`、千分比 `‰`、**基点 `bps` / `基点`**（`50 bps == 5‰ == 0.5% == 0.005` 零误报），并区分含税/不含税口径 | `percentage`, `percent`, `ratio` |
| `throughput` *(v3.0)* | `req_per_sec` / `byte_per_sec` | **请求速率**：`qps / rps / req/s / 次/秒`、`rpm / req/min / 次/分钟`、`rph / 次/小时`、`rpd / 次/天`（`1 qps == 60 rpm` 零误报）；**字节带宽**：`B/s / KB/s / MB/s / GB/s` 与 `KiB/s / MiB/s / GiB/s`；支持 `_qps / _rpm / _bps` 标识符后缀 | `qps`, `rpm`, `bandwidth`, `rate_limit` |
| `data_size` *(v3.0)* | `byte` | **SI 十进制（$10^3$）**：`B / KB / MB / GB / TB`；**IEC 二进制（$2^{10}$）**：`KiB / MiB / GiB / TiB`；自动识别 `1024 * 1024` 常量折叠与 `_bytes / _kb / _mb / _gb / _kib / _mib / _gib` 标识符后缀 | `storage`, `bytes`, `byte`, `size`, `file_size`, `memory` |
| `boolean` | `boolean` | `allow / forbid`、`true / false`、`允许 / 严禁 / 禁止 / 不支持` | `bool`, `flag` |
| `version` | `semver` | `v2.4`、`2.4.1`、`3.0.0` 语义版本元组比较 | — |
| `count` | `count` | 无量纲计数、次数、重试上限与积分阈值 | `integer`, `number` |

- **广义开闭区间与双边归并**：支持闭区间 `7~14 个工作日` / `between $500 and $2,000`、半开/开区间 `(0, 30]`、Pydantic `Field(ge=1, le=30)` 与 Zod `.min(1).max(30)` 自动归并，由 Z3 直接进行区间交集、不等式 `!=` 与负数域反例求解。

### 3. Markdown、Word（`.docx`）与 Excel（`.xlsx`）表格编写建议

DriftRadar 原生解析多列人群矩阵表、两列键值规则表（支持中英文表头）及 Excel 合并单元格：

**类型 A：多列人群矩阵表**（自动用表头绑定概念与默认单位，用首列绑定人群条件）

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

## 三、Drift Ratchet 只缩不增棘轮治理（v3.0）

对于历史存量漂移较多的老仓，可用 `baseline snapshot` 固化一份 `ratchet.v1` 冲突指纹快照并提交入仓，再在 CI 中启用 `--ratchet` 实现“存量不阻断、新增/升级零容忍”：

```bash
# 1. 生成当前存量基线快照（原子写盘）
drift-radar baseline snapshot . --out .driftradar-baseline.json

# 2. CI 扫描比对基线：存在新增冲突或既有冲突严重度升级时自动返回退出码 1
drift-radar scan . --ratchet .driftradar-baseline.json --fail-on high
```

> 当 `--fail-on none` 且传入 `--ratchet` 时，只要存在任意新增或升级回归即返回非零退出码；若同时指定 `--fail-on high`，则仅对达到 `high` 及以上的回归项触发门禁阻断。

---

## 四、2PC 原子补丁与逐字节回滚（v3.0）

所有自动写回均经过 **Span 逆序精准改写 → Gate A 语法门禁自证（Python/JSON/YAML/TOML/SQL）→ 跨文件两阶段提交（2PC）**，并在 `.driftradar/tx/<tx_id>/` 保存写前原文快照：

```bash
# 1. 预演补丁效果（不改盘）
drift-radar scan . --apply --dry-run

# 2. 仅应用指定冲突编号（Cherry-Pick）
drift-radar scan . --apply --select DRF-001 --select DRF-002

# 3. 查看历史 2PC 事务台账
drift-radar patch list .

# 4. 逐字节回滚最近一次（或指定 tx_id）已提交的 2PC 补丁事务
drift-radar patch rollback --target .
drift-radar patch rollback TX-20261227-001 --target .
```

> 若多文件写回过程中任意文件触发权限异常、源行指纹漂移或 Gate A 语法门禁失败，2PC 引擎会**自动全量回滚**所有文件至写前字节状态，绝不留下半成品脏文件。

---

## 五、带到期日的豁免治理（Suppressions）

DriftRadar 禁止“永久静默技术债”。所有豁免均建议绑定 `expires` 到期日期，到期后 CI 与离线/在线报告均会自动恢复告警。

### 1. 台账文件 `.driftradar-ignore.yaml`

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

```python
# driftradar: ignore refund.window_days expires=2027-03-31 reason="历史老客宽限期"
MAX_REFUND_WINDOW_DAYS = 14
```

---

## 六、7 工具只读 MCP 与 `invariants.v1` 增量字段

### 1. 沙箱只读 MCP Server（7 工具）

通过 `drift-radar mcp` 启动零依赖 JSON-RPC 2.0 `stdio` 服务，由 `DRIFTRADAR_ALLOWED_ROOT` 锁定访问根目录（默认锁定 `cwd`，越界返回 403），全部输出强制脱敏：

- `drift_scan_directory` · `drift_list_invariants` · `drift_export_invariants` · `drift_check_clause` · `drift_generate_patch`
- **`drift_explain_unsat`** *(v3.0)*：只读输出全仓或指定概念的 Z3 `unsat_core` 最小不可满足核与冲突形式化解释；
- **`drift_verify_patch`** *(v3.0)*：只读预提交验真（Verify-Before-Commit）——在内存隔离副本执行 Gate A 语法校验与 Gate B 重编译，验证补丁能否消除目标冲突且无新增回归。

### 2. `invariants.v1` 向后兼容增量字段（v3.0）

`--invariants-out invariants.v1.json` 严格保持 `schema_version: "invariants.v1"` 兼容，同时新增以下结构化字段供下游引擎精准消费：
- **条件与作用域**：`scope`、`condition_signature`、`conditions`、`condition_expr`（复合布尔 `And/Or/Not` AST）；
- **广义开闭区间**：`upper_value`、`comparable_upper`、`lower_inclusive`、`upper_inclusive`；
- **精确定位与归约**：`canonical_coord`、`authoritative_source.span`（字节/字符跨度），以及冲突列表中的 `refinement_relation` 与稳定 `fingerprint`。

---

## 七、常见配置排错

运行 `drift-radar doctor .`（或 `drift-radar doctor . --json`）可一次性核查：
1. 当前 Python 环境中 `z3-solver`、`tree-sitter`、`sqlglot`、`openpyxl`、`python-docx`、`pymupdf`、`fastapi` 是否就绪；
2. `.driftradar.yaml` 是否存在 YAML 语法错误或无效的 `assertions` 表达式；
3. `.driftradar-ignore.yaml` 中是否存在已过期但未清理的豁免项；
4. `.driftradar/history.db` 历史库快照状态。

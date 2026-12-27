# DriftRadar 前端工作台与用户使用手册（v3.0）

本手册面向 **产品、法务、财务及研发工程师**，说明如何使用统一双主题审阅工作台 2.0（离线 HTML 报告与在线 `drift-radar serve`），并附完整后端 REST API 与 403 沙箱契约。

---

## 一、安装与启动

```bash
# 安装完整能力栈（含 Web 工作台 + Z3 SMT + AST + Office/PDF）
pip install -e ".[all]"

# 默认加载内置 Acme 样例启动（监听 127.0.0.1:8785，并将沙箱根目录锁定至目标目录）
drift-radar serve

# 指定业务仓库目录与端口（所有 API 请求均严格限定在该目录沙箱内）
drift-radar serve ./my-company-repo --host 127.0.0.1 --port 8785
```

> **零信任与离线隐私**：工作台与离线报告共用 `drift_radar/report_ui/*` 资产，100% 本地运行、零外部 CDN 请求、零原生 `window.confirm` 弹窗；所有 API 返回、Diff 与导出文件均经过 9 渠道凭据脱敏；越界路径访问一律返回 `HTTP 403`。

---

## 二、离线 HTML 审阅报告 2.0（`--html-out` / `drift-radar demo`）

离线单文件报告无需启动任何服务，直接发给法务、财务或研发浏览器打开即可审阅：
- **双主题切换**：支持松青纸墨浅色与深色模式无缝切换；
- **全介质概念标尺（Concept Star Ruler）**：在每个业务概念顶部直观标出权威锚点、已对齐介质、漂移介质以及收敛所需最少修改数；
- **三态离线审阅与 50 步撤销**：每条冲突可标记「确认修复 / 申请豁免 / 已知接受」，自动持久化于本地浏览器 `localStorage`，支持 `Ctrl+Z` 50 步撤销；
- **交互反例试算与多格式导出**：内置边界输入试算器（支持区间与布尔极性）、离线有向拓扑图视图，以及一键导出 **PR 评论 Markdown**、**`.driftradar-ignore.yaml` 豁免草稿**、**全部规则 `invariants.v1.json`** 与 **合并 `alignment.diff`**。

![DriftRadar v3.0 离线审阅报告](assets/report-preview.png)

---

## 三、在线 Web 工作台 2.0 五大工作区指南

### 1. 顶部控制栏、环境探针与多文件拖拽体检
- **版本与能力探针**：点击顶部 `v3.0.0` 徽章可展开查看 `Z3 SMT`、`Tree-sitter`、`SQL AST`、`Excel`、`Word`、`PDF` 本地就绪状态；
- **扫描选项与文件上传抽屉**：支持勾选 `开放域聚类（--open-discovery）` 与 `Git 归因（--blame）`，也可直接将电脑里的 `.docx` / `.pdf` / `.xlsx` / `.csv` / `.py` / `.yaml` 拖入窗口任意位置进行临时隔离体检（扫完自动清理，不污染仓库）；
- **浅色 / 深色主题切换**：点击右上角 `深色` / `浅色` 按钮即时切换整套 `oklch` 主题（含拓扑图与代码 Diff）。

### 2. 冲突对照（Findings）
- 顶部紧凑 KPI 条汇总文件数、规则数、冲突对、严重阻塞、Z3 验证数与已豁免数；若存在损坏文件告警、Z3 形式化死锁（`无解 N`）或过期豁免，点击红色提示徽章即可展开明细；
- 支持按严重度（全部/严重/高/中/低）、业务概念下拉框及全文关键字实时过滤；单张证据卡并排呈现权威左端与漂移右端、Z3 反例见证、红绿行号结构化 Diff，以及一键跳转 **「在 Z3 沙盒中试算」** 与 **「签收临时豁免」**。

![DriftRadar v3.0 工作台冲突对照](assets/workbench-findings.png)

### 3. 来源关系 — 交互式有向 SVG 冲突拓扑图 2.0（Topology Graph）
- 按 `制度文档 → 规则表格 → 代码配置 → 提示词` 四列展开全仓文件，用绿星 `★` 标出权威锚点，以有向边（`权威锚点 → 漂移节点`）和严重度颜色/数量徽章（`×N`）清晰展现传播链路；
- 支持按单一业务概念筛选拓扑、画布缩放（`-` / `+` / `重置视图`），**点击任意文件节点或冲突连线**会直接跳回「冲突对照」并锁定该文件的全部冲突。

![DriftRadar v3.0 有向 SVG 冲突拓扑图（深色主题）](assets/workbench-topology.png)

### 4. 反例试算 — 动态全维 Z3 反例试算沙盒 2.0（Counterexample Sandbox）
- 自动根据当前概念的实际条件维度动态生成参数控件（如 `customer_tier`、`contract_phase`、`region`）以及关键阈值快捷按钮；
- 点击 **「一键 Z3 求证分裂反例」** 由后端 Z3 SMT 求解器实时合成最清晰的分歧输入值，右侧立即以红色横幅高亮分裂统计，并逐行列出全仓每处规则的 `放行` / `拒绝` 裁决结果。

![DriftRadar v3.0 动态 Z3 反例试算沙盒](assets/workbench-sandbox.png)

### 5. 补丁与事务（Cherry-Pick + 2PC Rollback）与趋势豁免
- **细粒度补丁 Cherry-Pick**：可按冲突项独立勾选需要对齐的补丁（全选/全不选），每项直接展示 **Gate A `语法门禁通过`** 徽章与受影响文件/行号；支持一键导出 HTML / SARIF、复制/下载 `alignment.diff`、无副作用预演以及内联二次确认的 **2PC 原子写盘**（强制校验 `reviewed_root` 与 `reviewed_diff` 预审令牌）；
- **近期 2PC 原子写回事务**：列出 `.driftradar/tx/` 中的提交记录，支持一键 **逐字节回滚最近事务**；
- **趋势与豁免**：绘制 `.driftradar/history.db` 历史总矛盾与严重度趋势，并可管理与撤销 `.driftradar-ignore.yaml` 到期豁免。

![DriftRadar v3.0 细粒度补丁 Cherry-Pick 与 2PC 面板](assets/workbench-patches.png)

---

## 四、本地 Workbench HTTP REST API 参考（v3.0）

所有接口均由 [drift_radar/web.py](../drift_radar/web.py) 提供，默认监听 `http://127.0.0.1:8785`，所有路径参数均受 `allowed_root` 403 沙箱约束，所有响应均经过凭据脱敏。

| 方法 | 路径 | 用途 | 请求体 / 查询参数 |
| --- | --- | --- | --- |
| `GET` | `/` | 渲染双主题零构建单页 HTML 工作台 | — |
| `GET` | `/api/health` | 健康检查、版本号、沙箱根目录与能力探针 | 返回 `version`, `api_version`, `default_target`, `allowed_root`, `capabilities` |
| `POST` | `/api/scan` | 扫描沙箱内本地目录并建立扫描会话 | JSON: `{target, open_discovery, record_history, include_blame, use_cache}` |
| `POST` | `/api/upload-scan` | 拖拽多文件临时隔离编译（扫描后自动销毁临时目录） | `multipart/form-data`: `files[]`, `open_discovery` |
| `GET` | `/api/sandbox/schema` | *(v3.0)* 获取指定会话各概念的动态条件维度与边界值元信息 | Query: `scan_id`（可选） |
| `POST` | `/api/sandbox/evaluate` | 动态全维 Z3/规则沙盒实时裁决与分裂反例合成 | JSON: `{concept_key, input_value, input_boolean, context, synthesize_witness, scan_id, target}` |
| `POST` | `/api/suppressions/add` | 原子写入 `.driftradar-ignore.yaml` 并重扫 | JSON: `{target, reviewed_root, concept_key, path, reason, approved_by, expires}` |
| `DELETE` | `/api/suppressions/{sup_id}` | 撤销指定豁免并重扫 | Query: `target`, `open_discovery` |
| `POST` | `/api/patch/apply` | 预演或带预审令牌的 2PC 原子写回（支持 `finding_ids` Cherry-Pick） | JSON: `{target, dry_run, finding_ids, reviewed_root, reviewed_diff, open_discovery}` |
| `POST` | `/api/patch/rollback` | *(v3.0)* 按 `.driftradar/tx/` 快照逐字节回滚指定或最近 2PC 事务 | JSON: `{target, tx_id, open_discovery}` |
| `GET` | `/api/patch/transactions` | *(v3.0)* 列出目标仓近期 2PC 补丁事务记录 | Query: `target` |
| `GET` | `/api/trend` | 读取 SQLite 漂移历史趋势与差分 | Query: `target` |
| `GET` | `/api/export` | 导出指定会话的脱敏交付件 | Query: `format=html\|sarif\|json`, `scan_id`（可选） |

### 示例：`curl` 调用沙盒一键反例求证接口

```bash
curl -X POST http://127.0.0.1:8785/api/scan \
  -H "Content-Type: application/json" \
  -d '{"target":"./examples/acme_refund_case","record_history":false,"include_blame":false}'

curl -X POST http://127.0.0.1:8785/api/sandbox/evaluate \
  -H "Content-Type: application/json" \
  -d '{"concept_key":"refund.auto_approve_limit","synthesize_witness":true,"context":{}}'
```

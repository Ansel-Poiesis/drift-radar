# DriftRadar 前端工作台与用户使用手册（v2.3）

本手册面向 **产品、法务、财务及研发工程师**，说明如何启动并使用本地零构建交互式 Web 工作台（`drift-radar serve`），并附完整后端 REST API 契约供二次集成。

---

## 一、安装与启动

```bash
# 安装完整能力栈（含 Web 工作台 + Z3 SMT + AST + Office/PDF）
pip install -e ".[all]"

# 默认加载内置 Acme 样例启动（监听 127.0.0.1:8785）
drift-radar serve

# 指定业务仓库目录与端口
drift-radar serve ./my-company-repo --host 127.0.0.1 --port 8785
```

> 工作台 100% 本地运行，无任何外部 CDN 请求，不上传任何源码、文档或配置至第三方服务器。

---

## 二、五大工作区视图操作指南

### 1. 顶部控制栏与多文件拖拽体检区
- **本地目录扫描**：输入任意本地仓库目录路径，勾选按需开关：
  - `开放域聚类`（对应 `--open-discovery`）：无需预写 `.driftradar.yaml`，自动跨文件聚类未知业务阈值；
  - `Git 归因`（对应 `--blame`）：对每处冲突的左右源码行自动附带最后修改人、日期与滞后天数。
- **拖拽多文件即时体检**：适合法务/财务/PM 非研发场景——直接把电脑里的 `退款制度.docx` / `SLA.pdf`、`报价表.xlsx` / `.csv` 与研发发来的 `billing.py` / `agent.yaml` 一并拖进虚线框即可出报告（临时沙箱扫描，自动清理，不污染任何目录）。

### 2. 冲突证据台（Findings）
- 顶部自动汇总 6 项核心 KPI（扫描介质、抽取不变量、活跃矛盾、严重阻塞、Z3 SMT 证实、已签收豁免）。
- 若存在 **损坏文件容错跳过**、**Z3 形式化死锁（UNSAT Core）** 或 **已过期豁免恢复告警**，页面顶部会第一时间弹出专属警示条。
- 支持按 `Critical / High / Medium` 严重度与关键字实时过滤；每张证据卡并排展示左端权威基线与右端漂移代码、Z3 反例见证、Git 归因标签、可折叠 Unified Diff，以及一键跳转 **「在 Z3 沙盒中试算」** 与 **「签收临时豁免」**。

### 3. 跨介质冲突拓扑图（Topology Graph）
- 将仓库中所有介质自动按 `制度文档 Doc → 报价表格 Table → 代码与配置 Code → Agent 提示词 Prompt` 四列展开，用红/橙/黄连线标出所有互相冲突的文件对及冲突数量（`×N`）。
- **交互联动**：悬停查看冲突涉及的具体概念键，**点击任意文件节点或冲突连线**会立刻跳转回「冲突证据台」并过滤出该文件的全部矛盾。

![DriftRadar v2.3 跨介质冲突拓扑图](assets/workbench-topology.png)

### 4. Z3 反例试算沙盒（Counterexample Sandbox）
- 从下拉框选择任意业务概念（或从冲突卡片点击「在 Z3 沙盒中试算」自动带入 Z3 反例值）。
- 拖动数值滑块或切换 `customer_tier`（VIP / 企业版 / 专业版 / 普通）与 `contract_phase`（首年 / 续约），右侧表格实时列出该概念在全仓所有介质中的裁决结果（`放行 ALLOW` / `拒绝 REJECT` / `条件不适用`）。
- 当同一输入在部分介质放行、部分介质拒绝时，顶部横幅会以红色高亮「触发跨介质裁决分裂」，直观复现线上客诉或资损现场。

### 5. 对齐补丁与写回 / 漂移趋势与豁免台账
- **对齐补丁与写回**：支持一键 **导出 HTML 报告**、**导出 SARIF**、**复制补丁**、**下载 `alignment.diff`**、**预演应用（Dry Run）** 以及带源行指纹校验的 **原子写回对齐**。
- **漂移趋势与豁免台账**：绘制 `.driftradar/history.db` 历史总矛盾与 Critical 折线图，展示最近两次扫描的新增/已修复/存量变化；下方列表支持一键撤销已签收的 `.driftradar-ignore.yaml` 豁免。

---

## 三、本地 Workbench HTTP REST API 参考

所有接口均由 [drift_radar/web.py](../drift_radar/web.py) 提供，默认监听 `http://127.0.0.1:8785`。

| 方法 | 路径 | 用途 | 请求体 / 查询参数 |
| --- | --- | --- | --- |
| `GET` | `/` | 渲染零构建单页 HTML 工作台 | — |
| `GET` | `/api/health` | 健康检查与引擎能力探针 | 返回 `version`, `default_target`, `capabilities` |
| `POST` | `/api/scan` | 扫描本地目录或文件并刷新工作台态 | JSON: `{target, open_discovery, record_history, include_blame, use_cache}` |
| `POST` | `/api/upload-scan` | 拖拽多文件临时隔离编译 | `multipart/form-data`: `files[]`, `open_discovery` |
| `POST` | `/api/sandbox/evaluate` | Z3/规则沙盒实时裁决试算 | JSON: `{concept_key, input_value, input_boolean, context, target}` |
| `POST` | `/api/suppressions/add` | 原子写入 `.driftradar-ignore.yaml` 并重扫 | JSON: `{target, concept_key, path, reason, approved_by, expires}` |
| `DELETE` | `/api/suppressions/{sup_id}` | 撤销指定豁免并重扫 | Query: `target`, `open_discovery` |
| `POST` | `/api/patch/apply` | 预演或原子写回对齐补丁 | JSON: `{target, dry_run, open_discovery}` |
| `GET` | `/api/trend` | 读取 SQLite 漂移历史趋势与差分 | Query: `target` |
| `GET` | `/api/export` | 导出最近一次扫描的交付件 | Query: `format=html\|sarif\|json` |

### 示例：`curl` 调用沙盒试算接口

```bash
curl -X POST http://127.0.0.1:8785/api/scan \
  -H "Content-Type: application/json" \
  -d '{"target":"./examples/acme_refund_case","record_history":false,"include_blame":false}'

curl -X POST http://127.0.0.1:8785/api/sandbox/evaluate \
  -H "Content-Type: application/json" \
  -d '{"concept_key":"refund.auto_approve_limit","input_value":4000,"context":{}}'
```

# DriftRadar 后端引擎与二次开发手册（v3.0）

本手册面向希望深入理解 DriftRadar v3.0 编译管线、扩展新语言/新格式提取器、接入自定义 Z3 约束，或消费 `invariants.v1.json` 与 7 工具沙箱只读 MCP 协议的后端开发者。

---

## 一、核心编译管线与模块地图（v3.0）

一次完整的 `DriftCompiler.scan(target)` 严格按 6 个阶段执行：

1. **文件发现与剪枝**（`engine.py` + `cache.py`）
   - 使用 `os.walk` 原地剪枝 `IGNORED_DIRS` 与项目 `.gitignore` 规则（`load_gitignore_matcher`），叠加 `.driftradar.yaml` 的 `exclude` glob。
2. **多语种符号表预索引**（`symbol_table.py`）
   - 在单文件提取前扫描 `.env`、Python、TS/JS、Go、Java、TOML、`.properties`，支持常量表达式静态折叠并构建确定性指纹 `symbol_table.fingerprint()`。
3. **13 类语义提取 2.0 与 SHA-256 并发增量缓存**（`extractors/*` + `cache.py`）
   - 涵盖多语言常量折叠、Pydantic `Field(ge, le)` 与 Zod `.min()/.max()` 双边区间归并、OpenAPI 本地 `$ref` 展开、SQL `CREATE TABLE` + `ALTER TABLE` 迁移折叠、Excel 合并单元格与中英文 KV 表头解析。
   - 当 `use_cache=True` 时，以 `(rel_path, size, mtime_ns, sha256, context_fingerprint)` 命中 WAL SQLite 缓存（支持 `--cache-dir` 只读外部缓存与 8 线程冷启动零锁竞争，且同尺寸同 `mtime` 改动也会因 `sha256` 校验立即失效）。
   - 单文件解析异常被隔离写入 `ScanReport.warnings`，永不中断全仓扫描；`open_discovery=True` 时启用高信噪比去噪聚类（过滤 HTML/semver/增量/计数噪声与无量纲误推 CNY）。
4. **代表元归约、线程隔离 Z3 SMT 2.0 与星型概念归约**（`engine.py` + `smt_solver.py` + `solver.py`）
   - 每次 Z3 调用均使用线程局部独立 `z3.Context()`（永不触碰全局 `main_ctx`，每 512 次自动回收）配合有界线程安全条件重叠缓存。
   - 支持复合布尔 `condition_expr` AST（`And`/`Or`/`Not`）、广义开闭/半开区间（`[a, b]`、`(a, b]`、`!=`、负数域）、8 大标准量纲（新增 `throughput`、`data_size` 及 `bps`/`‰` 费率）。
   - 执行方向性包含证明（`refinement_policy` 区分 `strict_refinement` 与 `contradiction`）、按币种/量纲分桶的 `unsat_core` 死锁隔离、客户层级单调性倒挂检测、链式跨概念断言（`0 < a <= b` + 除零拦截），并产出 `concept_clusters` 星型收敛视图。
5. **豁免过滤、权威锁定与 2PC 原子补丁引擎 2.0**（`suppressions.py` + `patcher.py`）
   - 应用 `.driftradar-ignore.yaml` 与行内注释豁免，自动分离过期豁免并带明文恢复告警；
   - `patcher.py` 采用 Span 逆序精准替换 + Gate A 语法自证（Python/JSON/YAML/TOML/SQL）+ 跨文件两阶段提交（2PC，`.driftradar/tx/<tx_id>/`）与逐字节回滚。
6. **归因、棘轮基线、9 渠道脱敏与多形态导出**（`git_diff.py` + `history.py` + `redaction.py` + `reporter.py` + `sarif.py` + `interop.py`）
   - 可选叠加 `--diff` / `--staged`、`--blame`、`--record` 与 `--ratchet`；
   - `drift_radar/redaction.py` 统一覆盖摘录、JSON、HTML、SARIF、Unified Diff、PR 评论、`invariants.v1`、Web API 与 MCP 共 9 条输出通道，确保零凭据泄露。

---

## 二、实战教程：新增一种介质 Extractor

假设你想新增对 Rust（`.rs`）或 Terraform（`.tf`）的提取支持，只需 3 步：

### 第 1 步：继承 `BaseExtractor`

在 `drift_radar/extractors/` 下新建模块（如 `terraform_hcl.py`）：

```python
from pathlib import Path
from typing import Optional

from drift_radar.concepts import ConceptRegistry
from drift_radar.extractors.base import BaseExtractor, rel_posix_path
from drift_radar.extractors.ts_js import _build_quantity
from drift_radar.models import ArtifactSource, AtomicInvariant, MediumType, Operator
from drift_radar.symbol_table import ProjectSymbolTable


class TerraformExtractor(BaseExtractor):
    medium = MediumType.CODE
    supported_extensions = (".tf",)

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
        symbol_table: Optional[ProjectSymbolTable] = None,
    ) -> list[AtomicInvariant]:
        rel_path = rel_posix_path(path, root_dir)
        invariants: list[AtomicInvariant] = []
        # 1. 解析变量/资源属性 -> 匹配 registry.match_code_identifier(...)
        # 2. 用 _build_quantity(...) 复用多币种、精细时长、throughput/data_size 与税基归一化
        # 3. 封装为 AtomicInvariant 并携带精确 line_start / span / symbol / excerpt
        return invariants
```

### 第 2 步：注册至 `ExtractorRegistry` 与 `METHOD_PRIORITY`

1. 在 `drift_radar/extractors/base.py` 的 `ExtractorRegistry.default()` 中加入 `TerraformExtractor()`；
2. 在 `drift_radar/engine.py` 的 `METHOD_PRIORITY` 中为你的 `extraction_method` 指定优先级（显式常量/配置项设为 `1`，Schema/检查约束设为 `2`）。

### 第 3 步：补齐测试与降级验证

- 所有可选第三方依赖（如 `tree_sitter_*`、`z3`、`openpyxl`）必须在函数内或 `try/except ImportError` 中按需导入，确保核心 Wheel 仅靠 4 个纯 Python 依赖即可运行；
- 所有外部文本摘录需兼容 `drift_radar/redaction.py` 脱敏管道；
- 新增 `unittest.TestCase`（遵循无 `pytest` 依赖约束，适配 `python -m unittest discover -s tests -v`）。

---

## 三、跨项目互连契约：`invariants.v1.json` 与 7 工具只读 MCP

### 1. `invariants.v1.json` 向后兼容增量契约

通过 `drift-radar scan <dir> --invariants-out invariants.v1.json` 导出（全字段经 `redact_structure` 脱敏），供下游工具（如 `CiteFlow`、`PR-Autopsy`、`ToxiLLM`）零耦合消费：

```json
{
  "schema_version": "invariants.v1",
  "engine_version": "3.0.0",
  "canonical_invariants": [
    {
      "concept_key": "refund.window_days",
      "scope": "global",
      "condition_signature": ["customer_tier==vip"],
      "dimension": "duration",
      "operator": "between",
      "value": 7.0,
      "comparable_value": 7.0,
      "upper_value": 30.0,
      "comparable_upper": 30.0,
      "lower_inclusive": true,
      "upper_inclusive": true,
      "canonical_unit": "calendar_day",
      "conditions": [{ "var": "customer_tier", "op": "==", "value": "vip" }],
      "condition_expr": null,
      "canonical_coord": "policy.md#L3",
      "authoritative_source": { "path": "policy.md", "line_start": 3, "span": [42, 68] },
      "code_aliases": ["max_refund_window_days", "..."],
      "witness_values": [14.0],
      "conflicts": [
        { "finding_id": "DRF-001", "refinement_relation": "contradiction", "fingerprint": "..." }
      ]
    }
  ]
}
```

### 2. 零信任沙箱只读 `stdio` MCP Server（7 个工具）

启动命令：`python -B -X utf8 -m drift_radar mcp`（零外部依赖，行分隔 JSON-RPC 2.0）。通过 `DRIFTRADAR_ALLOWED_ROOT` 限定可访问根目录（默认 `Path.cwd().resolve()`，越界路径返回 403 拒绝），所有输出强制脱敏。

| 工具名 | 说明 |
| --- | --- |
| `drift_scan_directory` | 扫描沙箱内目录，支持 `min_severity`、`max_findings`、`open_discovery` |
| `drift_list_invariants` | 列出抽取的原子不变量，支持按 `concept_key` / `medium` 过滤 |
| `drift_export_invariants` | 导出标准脱敏 `invariants.v1` JSON 契约 |
| `drift_check_clause` | 在改写文档/Prompt/代码前做预检，检查拟修改条款是否与全仓基线冲突 |
| `drift_generate_patch` | 只读生成可 `git apply` 的脱敏聚合 Unified Diff（不写盘） |
| `drift_explain_unsat` *(v3.0)* | 只读输出全仓或指定 `concept_key` 的 Z3 `unsat_core` 最小不可满足冲突核与形式化解释 |
| `drift_verify_patch` *(v3.0)* | 只读预提交验真：在隔离内存副本上跑 Gate A 语法校验与 Gate B 重编译，验证补丁消除冲突且无回归 |

---

## 四、测试、15 场景 Benchmark 与 Wheel 资产发版检验

```bash
# 1. 全量单元测试（标准库 unittest，168/168 用例，零额外测试框架依赖）
python -B -X utf8 -m unittest discover -s tests -v

# 2. 15 场景企业级 Benchmark（36/36 · 100.0% P/R/F1 · 0 负样本误报）
python -B -X utf8 -m drift_radar benchmark

# 3. 打包 sdist & wheel 并校验 6 个 report_ui 静态资产已完整打入 wheel
python -B -X utf8 -m build --no-isolation
```

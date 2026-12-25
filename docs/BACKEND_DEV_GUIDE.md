# DriftRadar 后端引擎与二次开发手册（v2.3）

本手册面向希望深入理解 DriftRadar 编译管线、扩展新语言/新格式提取器、接入自定义 Z3 约束或消费 `invariants.v1.json` / MCP 协议的后端开发者。

---

## 一、核心编译管线与模块地图

一次完整的 `DriftCompiler.scan(target)` 严格按 6 个阶段执行：

1. **文件发现与剪枝**（`engine.py` + `cache.py`）
   - 使用 `os.walk` 原地剪枝 `IGNORED_DIRS` 与项目 `.gitignore` 规则（`load_gitignore_matcher`），叠加 `.driftradar.yaml` 的 `exclude` glob。
2. **多语种符号表预索引**（`symbol_table.py`）
   - 在单文件提取前扫描 `.env`、Python、TS/JS、Go、Java、TOML、`.properties`，构建 `ProjectSymbolTable` 与确定性指纹 `symbol_table.fingerprint()`。
3. **13 类异构提取与增量缓存**（`extractors/*` + `cache.py`）
   - 当 `use_cache=True` 时，以 `(rel_path, size, mtime_ns, sha256, context_fingerprint)` 命中 `.driftradar/cache.db`（WAL SQLite）；`.driftradar.yaml` 或符号表任一改动自动失效。
   - 任何单文件解析异常被隔离写入 `ScanReport.warnings`，永不中断全仓扫描。
   - 若启用 `open_discovery=True`，由 `open_discovery.py` 对未覆盖行做跨文件（`>=2` 文件）词干聚类。
4. **代表元归约与 Z3 SMT 求解**（`engine.py` + `smt_solver.py` + `solver.py`）
   - 按 `(concept_key, scope)` 分组，同文件同条件签名按 `METHOD_PRIORITY` 归约主代表元并记录佐证行。
   - 调用 `check_conditions_overlap`（Z3 `SAT/UNSAT`）消除互斥人群误报；调用 `solve_smt_conflict`（快速区间预选 + 单次 Z3 验真）生成反例见证与双边闭区间 `BETWEEN` 证明。
   - 调用 `detect_concept_deadlocks` 按重合人群分簇求最小 `unsat_core` 死锁核。
   - 执行 `detect_tier_inversions`（客户层级单调性）与 `evaluate_cross_concept_assertions`（`.driftradar.yaml` 跨概念安全 AST + Z3 断言）。
5. **豁免过滤与权威锁定补丁**（`suppressions.py` + `patcher.py`）
   - 应用 `.driftradar-ignore.yaml` 与行内注释豁免，自动分离并标记过期豁免；
   - `enrich_findings_with_patches` 严格按 `AuthorityPolicy` 锁定全局最高权威锚点，同步生成同文件佐证行与伴生税基开关的聚合 `git apply` Unified Diff。
6. **归因、历史与多形态导出**（`git_diff.py` + `history.py` + `reporter.py` + `sarif.py` + `interop.py`）
   - 可选叠加 `--diff` / `--staged` 增量过滤、`--blame` Git 行级归因与 `--record` SQLite 趋势快照。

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
from drift_radar.extractors.ts_js import _build_quantity, _camel_to_snake, _parse_literal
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
        # 2. 用 _build_quantity(...) 复用多币种、精细时长与税基归一化
        # 3. 封装为 AtomicInvariant 并携带精确 line_start / symbol / excerpt
        return invariants
```

### 第 2 步：注册至 `ExtractorRegistry` 与 `METHOD_PRIORITY`

1. 在 `drift_radar/extractors/base.py` 的 `ExtractorRegistry.default()` 中加入 `TerraformExtractor()`；
2. 在 `drift_radar/engine.py` 的 `METHOD_PRIORITY` 中为你的 `extraction_method` 指定优先级（显式常量/配置项设为 `1`，Schema/检查约束设为 `2`）。

### 第 3 步：补齐测试与降级验证

- 所有可选第三方依赖（如 `tree_sitter_*`、`z3`、`openpyxl`）必须在函数内或 `try/except ImportError` 中按需导入，确保核心 Wheel 仅靠 4 个纯 Python 依赖即可运行；
- 新增 `unittest.TestCase`（遵循无 `pytest` 依赖约束，适配 `python -m unittest discover -s tests -v`）。

---

## 三、跨项目互连契约：`invariants.v1.json` 与 `stdio` MCP

### 1. `invariants.v1.json` 契约结构

通过 `drift-radar scan <dir> --invariants-out invariants.v1.json` 导出，供下游工具（如 `PR-Autopsy`、`ToxiLLM`）零耦合消费：

```json
{
  "schema_version": "invariants.v1",
  "engine_version": "2.3.0",
  "canonical_invariants": [
    {
      "concept_key": "refund.auto_approve_limit",
      "dimension": "currency",
      "operator": "<=",
      "value": 2000.0,
      "canonical_unit": "cny",
      "authoritative_source": { "path": "refund_policy.md", "line_start": 13 },
      "code_aliases": ["auto_approve_refund_limit_cny", "..."],
      "witness_values": [4000.0],
      "conflicts": [...]
    }
  ]
}
```

### 2. 只读 `stdio` MCP Server（5 个工具）

启动命令：`python -B -X utf8 -m drift_radar mcp`（零外部依赖，行分隔 JSON-RPC 2.0）。

| 工具名 | 说明 |
| --- | --- |
| `drift_scan_directory` | 扫描目录，支持 `min_severity`、`max_findings`、`open_discovery` |
| `drift_list_invariants` | 列出抽取的原子不变量，支持按 `concept_key` / `medium` 过滤 |
| `drift_export_invariants` | 导出标准 `invariants.v1` JSON 契约 |
| `drift_check_clause` | 在改写文档/Prompt/代码前做预检，检查拟修改条款是否与全仓基线冲突 |
| `drift_generate_patch` | 只读生成可 `git apply` 的聚合 Unified Diff（不写盘） |

---

## 四、测试、Benchmark 与最小 Wheel 发版检验

```bash
# 1. 全量单元测试（标准库 unittest，零额外测试框架依赖）
python -B -X utf8 -m unittest discover -s tests -v

# 2. 8 场景企业级 Benchmark（精确率/召回率/F1/Z3 覆盖率/耗时）
python -B -X utf8 -m drift_radar benchmark

# 3. 打包 sdist & wheel（零构建警告）
python -B -X utf8 -m build --no-isolation
```

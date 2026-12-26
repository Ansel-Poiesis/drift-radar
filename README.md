<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/hero-light.svg" />
  <img alt="DriftRadar — Cross-Medium Business Invariant & Self-Contradiction Compiler" src="docs/assets/hero-light.svg" width="100%" />
</picture>

<br /><br />

[![CI](https://github.com/Ansel-Poiesis/drift-radar/actions/workflows/ci.yml/badge.svg)](https://github.com/Ansel-Poiesis/drift-radar/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Ansel-Poiesis/drift-radar?color=1d4ed8&label=release)](https://github.com/Ansel-Poiesis/drift-radar/releases)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-3776ab)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-16a34a)](LICENSE)
[![Benchmark F1](https://img.shields.io/badge/benchmark%20F1-100.0%25%20(27%2F27)-15803d)](#enterprise-benchmark-results)
[![Offline](https://img.shields.io/badge/execution-100%25%20offline%20%C2%B7%20Z3%20SMT-0f172a)](#how-it-works)

[**English**](README.md) · [**简体中文**](README.zh-CN.md) · [**Config Guide**](docs/CONFIG_AND_RULES_GUIDE.md) · [**Workbench & API**](docs/WORKBENCH_USER_GUIDE.md) · [**Backend Dev**](docs/BACKEND_DEV_GUIDE.md) · [**CI/CD & Docker**](docs/CI_AND_PRECOMMIT_GUIDE.md)

</div>

---

## The Problem: Silent Cross-Medium Rule Drift

Most production incidents after shipping software or AI agents are **not model hallucinations or syntax bugs** — they are **silent contradictions between rules written across different teams and file formats**:

| Artifact Medium | What It Silently Declares | Real-World Failure |
| --- | --- | --- |
| **Legal Policy** (`refund_policy.md` / `.docx` / `.pdf`) | `<= 7 business days`, `<= ¥2,000` auto-approve, `5% tax-inclusive`, custom deploy **FORBIDDEN** | Authoritative company contract |
| **Backend Code** (`billing.py` / `.go` / `.java`) | `<= 14 calendar days`, `<= ¥5,000`, `0.05 tax-exclusive`, custom deploy `True` | Systematic tax gap & unauthorized payouts |
| **Frontend & API** (`rules.ts` Zod / `openapi.yaml`) | `<= 10 days`, `<= ¥3,000` | UI blocks valid requests or leaks excess limits |
| **Configs & DB DDL** (`policy.toml` / `.properties` / `schema.sql`) | `CHECK (refund_days <= 30)`, `DEFAULT TRUE`, or `USD` vs `CNY` mix-up | Storage & deployment admit illegal states |
| **AI Agent Prompt** (`support_agent_prompt.yaml`) | Promises `30 days` full refund & custom deploy refund | Agent promises what billing rejects |
| **Finance Matrix** (`pricing_table.csv` / `.xlsx` / Markdown table) | `8% tax-inclusive` fee or VIP tier strictly worse than Standard | Invoice disputes & tier inversions |

DriftRadar extracts comparable rules from policies, code, prompts and tables. The default scan runs locally. Z3 checks supported comparisons when installed. Optional LLM discovery proposes candidate concepts.

### Review a pair

Run `python -m drift_radar demo`. Open `.runtime/demo_report.html` in a checkout or `.driftradar-demo/demo_report.html` when using the installed package. The Acme fixture has 31 conflicting pairs across six concepts. The refund window alone accounts for 13 pairs. One rule can participate in several comparisons.

For `DRF-001`, try 3,000, 4,000 and 5,001 CNY. The probe evaluates two comparable thresholds. Review the policy reference separately. Conditional rules and mixed calendars need source review. Filters affect the view only. Both exports cover the full scan.

Preview candidate changes on a copy using `scan <directory> --apply --dry-run`. Check permissions, effective dates, tax bases and runtime behavior. Rescan older reports that lack source fingerprints. The workbench checks the reviewed directory and diff before writing. Each file is replaced separately. Benchmark results describe the fixed scenarios only. Expected cases match distinct findings using sources, concept, type and applicable cohort.

---

## How DriftRadar Differs

| Capability | Traditional Linters / Semgrep | Policy Engines (OPA / Conftest) | LLM-as-a-Judge | **DriftRadar v2.3** |
| --- | :---: | :---: | :---: | :---: |
| Cross-medium (Code + Docs + Tables + Prompts + Configs) | Code only | Structured JSON/YAML only | Unstructured text | **13 media unified into one IR** |
| Exact math, currency (`USD/CNY/EUR`), units (`min/sec/biz-day`) | No | Manual Rego rules | Hallucinates arithmetic | **Deterministic normalizer + Z3 SMT** |
| Multi-dimensional cohort disambiguation (VIP vs Standard) | No | Manual | High false positives | **Z3 `UNSAT` cohort prover (0 FP)** |
| Cross-concept assertions & tier inversion (`VIP < Standard`) | No | Partial | Unreliable | **Z3 Real arithmetic (`DRIFT005`)** |
| Actionable multi-file alignment patches (`git apply`) | Single-file autofix | Verdict only | Fragile rewrites | **Per-file replacements with source checks** |
| Runs 100% offline with zero data egress | Yes | Yes | No (API cost & privacy risk) | **Yes (189 KB core wheel, 0 telemetry)** |

---

## How It Works

```mermaid
flowchart LR
    A["13 Enterprise Media<br/>Py · TS · Go · Java · SQL<br/>OpenAPI · .env · TOML · .properties<br/>MD/Word Tables · PDF · YAML · Excel"] --> B["AST & Table Extractors<br/>+ Polyglot Symbol Table<br/>+ WAL Incremental Cache"]
    B --> C["Deterministic Normalizer<br/>Multi-Currency · Fine Duration<br/>Closed Ranges [a~b] · Cohorts"]
    C --> D["Z3 SMT Compiler Core<br/>Disjoint Cohort Pruning<br/>Counterexample Synthesis<br/>UNSAT Deadlocks & Assertions"]
    D --> E["Actionable Outputs<br/>HTML Evidence · SVG Topology<br/>SARIF 2.1.0 · git-apply Diff<br/>PR Comment · stdio MCP"]
```

---

## Visual Showcase

### 1. Side-by-Side Contradiction Evidence Report (`drift-radar demo` / `serve`)

![DriftRadar Side-by-Side Contradiction Report](docs/assets/report-preview.png)

### 2. Interactive Cross-Medium Conflict Topology Graph (`drift-radar serve`)

Click any artifact node or severity-weighted edge to jump straight to that file's filtered contradictions:

![DriftRadar Cross-Medium Conflict Topology Graph](docs/assets/workbench-topology.png)

### 3. Live Z3 Counterexample Sandbox (`drift-radar serve`)

Test hypothetical business inputs (value slider, customer tier, contract phase) live against every medium in your repository to watch where policies split between `ALLOW` and `REJECT`:

![DriftRadar Live Z3 Counterexample Sandbox](docs/assets/workbench-sandbox.png)

<details>
<summary><strong>Inspect a real Z3 witness & auto-generated <code>git apply</code> patch from the Acme demo</strong></summary>

```text
DRF-001 [CRITICAL] refund.auto_approve_limit — 数值阈值冲突 (<= 3,000 元 vs <= 5,000 元)
  Z3 SMT Witness: input 4,000 元 -> frontend_rules.ts REJECT / support_agent_prompt.yaml ALLOW
  Canonical Baseline: refund_policy.md:13 (<= 2,000 元)
```

```diff
--- a/billing_service.py
+++ b/billing_service.py
@@ -13,2 +13,2 @@
 MAX_REFUND_WINDOW_DAYS = 14
-AUTO_APPROVE_REFUND_LIMIT_CNY = 5000
+AUTO_APPROVE_REFUND_LIMIT_CNY = 2000
```

</details>

---

## Core Capabilities (v2.3)

- **13 Enterprise Media + Markdown/Word Multi-Column Tables**
  - **Code & Contracts**: Python `ast` (with `os.getenv` fallbacks & cross-file `import` propagation), TypeScript/TSX/JS (`tree-sitter` + Zod + `process.env` + ES imports), Go (`tree-sitter`), Java (`tree-sitter` + `@Max/@DecimalMax`), SQL DDL (`sqlglot` + compound `CHECK`), OpenAPI 3.x / Swagger, `.env`, TOML (`tomllib`), Spring `.properties`, and K8s `ConfigMap` / `application.yml` (smartly classified as `CODE`, never confused with Agent Prompts).
  - **Docs, Tables, Prompts & Spreadsheets**: Markdown / Plain Text / PDF (`pymupdf`) / Word (`.docx`) with **multi-column tiered matrix & Key-Value table cross-header parsing**, Agent YAML/JSON Prompts & Tool Schemas, CSV/TSV & multi-sheet Excel (`.xlsx`).
- **Deterministic Multi-Currency, Fine-Duration & Closed-Interval (`a~b`) Normalization**
  - Normalizes `CNY / USD / EUR / GBP / HKD / JPY` and flags cross-currency mismatches (`USD vs CNY`) as `CRITICAL`.
  - Normalizes `years / months / weeks / calendar days / business days / hours / minutes / seconds / ms` (`30 minutes == 1800 seconds` → `0` false positives) and closed interval ranges (`7~14 business days`, `between $500 and $2,000`, `5%~10%`).
- **Multi-Dimensional Z3 SMT Prover, Cross-Concept Assertions & Tier Inversion**
  - Checks for disjoint cohorts (`VIP` vs `Standard` → `UNSAT`), synthesizes multi-dimensional witnesses, and extracts minimal Z3 `unsat_core` deadlocks.
  - Supports declarative `.driftradar.yaml` **SSOT `authority.paths`**, **cross-concept Z3 `assertions:`** (`DRIFT005`), and automatic **customer-tier monotonicity inversion** detection.
- **Scale, Attribution, Pre-Commit & Local Workbench**
  - Honors `.gitignore` with in-place directory pruning, optional WAL SQLite **incremental file-hash IR cache (`--cache`)**, and PEP 562 lazy CLI startup (`117 ms`).
  - Built-in **Git Blame attribution (`--blame`)**, **`drift-radar watch`**, **`--staged` + `.pre-commit-hooks.yaml`**, **`drift-radar doctor`**, expiring waivers (`.driftradar-ignore.yaml`), SQLite drift trend (`drift-radar trend`), slim `[ci]` extra, multi-stage `Dockerfile`, and read-only `stdio` MCP Server (5 tools).

---

## Enterprise Benchmark Results

Reproducible via `python -m drift_radar benchmark` across 8 enterprise scenarios (including hard negatives with unit-converted equivalents and disjoint cohorts):

| Scenario | Media | Expected | Detected | Precision | Recall | F1 | Z3 Verified | Latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `saas_refund_polyglot` | 5 | 13 | 13 | 100.0% | 100.0% | 100.0% | 9 | 65.3 ms |
| `fintech_lending_smt` | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 60.7 ms |
| `ecommerce_open_discovery` | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 25.4 ms |
| `clean_aligned_negative` | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0 | 33.8 ms |
| `pr_incremental_diff` | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 54.2 ms |
| `spring_cloud_config_polyglot` | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 17.8 ms |
| `cross_concept_assertions_tiers` | 2 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 20.7 ms |
| `markdown_table_and_ranges` | 2 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 75.0 ms |
| **Micro Aggregate** | — | **27** | **27** | **100.0%** | **100.0%** | **100.0%** | **23** | **352.8 ms** |

---

## Quick Start

```bash
# Install slim CI stack (AST + Z3 SMT) or full stack (adds Office, PDF & Web Workbench)
pip install -e ".[ci]"
# pip install -e ".[all]"

# 1. Run built-in 6-medium polyglot demo (HTML + JSON + SARIF + git-apply diff + PR comment)
drift-radar demo

# 2. Scan any repository with open discovery, Git Blame attribution & incremental cache
drift-radar scan ./my-repo --open-discovery --blame --cache \
  --html-out report.html --sarif-out report.sarif --patch-out alignment.diff --fail-on high

# 3. Launch the local interactive Web Workbench (Topology Graph + Z3 Sandbox + Waivers)
drift-radar serve ./my-repo --port 8785

# 4. Bootstrap .driftradar.yaml & validate environment/assertions health
drift-radar init ./my-repo
drift-radar doctor ./my-repo

# 5. Local pre-commit staged gating & continuous watch mode
drift-radar scan . --staged --cache --fail-on high
drift-radar watch ./my-repo --open-discovery --blame
```

### GitHub Action & Docker

```yaml
- name: DriftRadar Cross-Medium Invariant Check
  uses: Ansel-Poiesis/drift-radar@v2
  with:
    target: "."
    diff-range: "origin/main...HEAD"
    install-extras: "ci"
    open-discovery: "true"
    fail-on: "high"
```

```bash
docker build -t drift-radar:2.3.0 .
docker run --rm -v "$(pwd):/workspace" drift-radar:2.3.0 scan /workspace --blame --fail-on high
```

### Agent-Native MCP Server

```json
{
  "mcpServers": {
    "drift-radar": {
      "command": "python",
      "args": ["-B", "-X", "utf8", "-m", "drift_radar", "mcp"]
    }
  }
}
```

---

## Documentation Hub

| Manual | Audience | What You'll Learn |
| --- | --- | --- |
| [**Configuration & Rule Governance Guide**](docs/CONFIG_AND_RULES_GUIDE.md) | Tech Leads · Policy Owners | `.driftradar.yaml` schema, `authority.paths`, Z3 `assertions`, Markdown/Word tables, expiring waivers |
| [**Web Workbench & REST API Guide**](docs/WORKBENCH_USER_GUIDE.md) | PM · Legal · Finance · Devs | Interactive UI walkthrough, SVG Topology Graph, Z3 Sandbox, drag-and-drop checks, `/api/*` spec |
| [**Backend Engine & Developer Guide**](docs/BACKEND_DEV_GUIDE.md) | Contributors · Platform Devs | 6-stage compiler internals, writing custom `BaseExtractor` plugins, `invariants.v1`, MCP tools |
| [**CI/CD, Pre-commit & Docker Guide**](docs/CI_AND_PRECOMMIT_GUIDE.md) | DevOps · Engineering Teams | GitHub Actions + SARIF, GitLab CI, `.pre-commit-hooks.yaml`, Docker, 3-week rollout playbook |
| [**System Architecture**](docs/ARCHITECTURE.md) | Architects | Formal IR design, solver architecture, and cross-project interop contracts |
| [**Research & Industry Benchmarks**](docs/RESEARCH_AND_BENCHMARKS.md) | Researchers | Deep-dive positioning against static analysis, Policy-as-Code, and LLM verification tools |

---

## Community & License

- [Changelog](CHANGELOG.md) · [Contributing Guide](CONTRIBUTING.md) · [Security Policy](SECURITY.md)
- Licensed under the **MIT License** — see [LICENSE](LICENSE).

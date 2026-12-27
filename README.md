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
[![Benchmark F1](https://img.shields.io/badge/15--Scenario%20F1-100.0%25%20(36%2F36)-15803d)](#enterprise-benchmark-results)
[![Offline](https://img.shields.io/badge/execution-100%25%20offline%20%C2%B7%20Z3%20SMT%202.0-0f172a)](#how-it-works)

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

DriftRadar v3.0.0 compiles comparable rules from policies, code, configs, schemas, prompts, and tables into a single typed intermediate representation (IR). Default scans run 100% offline with zero data egress; Z3 SMT proves contradictions when installed (with a deterministic fallback when core-only is installed), and optional LLM discovery proposes candidate concepts only.

---

## What's New in v3.0.0: Four Local Deterministic Pillars

1. **Semantic Compiler Extractors 2.0**:
   - **Polyglot constant folding & cross-file propagation**: evaluates constant arithmetic (`60 * 60 * 24`, `1024 * 1024`, `10 * time.Second`, `Duration.ofMinutes(30)`), merges Pydantic `Field(ge=..., le=...)` & Zod `.min()/.max()` bilateral bounds, resolves OpenAPI local `$ref` schemas, folds SQL `CREATE TABLE` + `ALTER TABLE` migrations, and handles merged Excel cells & multi-column Markdown/Word tables.
   - **High-SNR Open Discovery denoising**: suppresses HTML/semver/delta/count noise, eliminates unitless currency false inferences, and protects non-domain time identifiers.
2. **Thread-Isolated Z3 SMT Solver 2.0**:
   - **Per-thread isolated `z3.Context()`** (never touches global `main_ctx`, recycled every 512 solves) — verified crash-free under 8-thread concurrent scans and FastAPI requests.
   - **Compound boolean `condition_expr` AST (`And`/`Or`/`Not`)**, generalized open/closed/half-open intervals (`[a, b]`, `(a, b]`, `!=`, negative domains), **`throughput` (`qps/rpm/rph/rpd` + `B/s..GiB/s`)**, **`data_size` (`B..TB` SI & `KiB..TiB` IEC)**, and **`bps` / `‰` rate normalization**.
   - **Directional refinement proving (`refinement_policy`)**: distinguishes safe defensive edge tightening (`strict_refinement`) from loosening contradictions, plus currency-bucketed `unsat_core` deadlock isolation, chained cross-concept assertions (`0 < a <= b` with div-by-zero guards), and **Concept Star Reduction** (`concept_clusters`).
3. **2PC Atomic Patcher 2.0 & Enterprise Security Hardening**:
   - **Span-ordered reverse rewriting + Gate A syntax self-verification** (`ast.parse`, `json.loads`, `yaml.safe_load`, `tomllib.loads`, `sqlglot`) + **Two-Phase Commit (2PC) cross-file atomic write** with byte-level `drift-radar patch rollback [tx_id]`.
   - **Drift Ratchet (`baseline snapshot` + `--ratchet`)**: lock existing debt into a `ratchet.v1` fingerprint baseline and fail CI only on newly introduced or severity-upgraded contradictions.
   - **9-channel end-to-end credential redaction** across excerpts, JSON, HTML, SARIF, Unified Diffs, PR Comments, `invariants.v1`, Web API, and MCP outputs (0 credential leaks), plus **strict HTTP 403 root sandboxing** in Web Workbench and 7-tool read-only MCP (`DRIFTRADAR_ALLOWED_ROOT`) and **PR Comment fence/HTML injection defense**.
4. **Unified Dual-Theme Review Workbench 2.0**:
   - Shared `oklch` light/dark design tokens (`drift_radar/report_ui/*`) across both the zero-CDN offline HTML report and live FastAPI Web Workbench.
   - **Interactive Directed SVG Conflict Topology Engine 2.0** (authoritative star anchors, directed edges `anchor → drift`, zoom/fit, click-to-filter), **Concept Star Ruler**, **offline 3-state review workflow with 50-step `Ctrl+Z` undo** (`确认修复 / 申请豁免 / 已知接受`), **Fine-Grained Patch Cherry-Pick & 2PC Transaction Rollback**, and **Dynamic Multi-Dimensional Z3 Counterexample Sandbox 2.0**.

---

## How DriftRadar Differs

| Capability | Traditional Linters / Semgrep | Policy Engines (OPA / Conftest) | LLM-as-a-Judge | **DriftRadar v3.0.0** |
| --- | :---: | :---: | :---: | :---: |
| Cross-medium (Code + Docs + Tables + Prompts + Configs) | Code only | Structured JSON/YAML only | Unstructured text | **13 media unified into one IR** |
| Exact math, currency (`USD/CNY/EUR`), `bps`, `throughput`, `data_size` | No | Manual Rego rules | Hallucinates arithmetic | **Deterministic normalizer + Z3 SMT 2.0** |
| Compound `And/Or/Not` cohorts & directional refinement | No | Manual | High false positives | **Thread-isolated Z3 `UNSAT` prover (0 FP)** |
| Cross-concept chained assertions & tier inversion (`VIP < Standard`) | No | Partial | Unreliable | **Z3 Real arithmetic (`DRIFT005`)** |
| Safe multi-file alignment patches (`git apply` / `--apply`) | Single-file autofix | Verdict only | Fragile rewrites | **Gate A syntax check + 2PC atomic rollback** |
| Enterprise zero-trust & offline privacy | Yes | Yes | No (API cost & egress) | **100% offline · 9-channel redaction · 403 sandbox** |

---

## How It Works

```mermaid
flowchart LR
    A["13 Enterprise Media<br/>Py · TS/Zod · Go · Java · SQL<br/>OpenAPI $ref · .env · TOML · .properties<br/>MD/Word/Excel Tables · PDF · Prompts"] --> B["Semantic Extractors 2.0<br/>Constant Folding · Symbol Table<br/>SHA-256 WAL Incremental Cache"]
    B --> C["Deterministic Normalizer<br/>Multi-Currency · Fine Duration<br/>Throughput · Data Size · bps<br/>Open/Closed Intervals · Bool AST"]
    C --> D["Thread-Safe Z3 SMT 2.0<br/>Compound Cohort Pruning<br/>Refinement & Star Reduction<br/>UNSAT Deadlocks & Assertions"]
    D --> E["Redacted Actionable Outputs<br/>Dual-Theme HTML · Topology 2.0<br/>SARIF 2.1.0 · 2PC Atomic Patch<br/>Ratchet · PR Comment · 7-Tool MCP"]
```

---

## Visual Showcase (v3.0.0)

### 1. Offline Review Report 2.0 (`drift-radar demo` / `--html-out`)

Unified light/dark zero-CDN single-file HTML report featuring Concept Star Ruler, 3-state offline review with 50-step undo, interactive Z3 boundary probe, and PR Comment / Ignore YAML / Unified Diff exports:

![DriftRadar v3.0.0 Offline Review Report](docs/assets/report-preview.png)

### 2. Interactive Directed SVG Conflict Topology 2.0 — Dark Theme (`drift-radar serve`)

Directed conflict graph (`authoritative anchor ★ → drifting artifact`) with zoom/fit controls, concept scoping, and click-to-filter jump into findings:

![DriftRadar v3.0.0 Directed SVG Topology Graph (Dark Theme)](docs/assets/workbench-topology.png)

### 3. Dynamic Multi-Dimensional Z3 Counterexample Sandbox 2.0 (`drift-radar serve`)

Synthesize a splitting Z3 witness in one click or probe custom values & boundary chips live across every medium in the repository:

![DriftRadar v3.0.0 Live Z3 Counterexample Sandbox](docs/assets/workbench-sandbox.png)

### 4. Fine-Grained Patch Cherry-Pick & 2PC Atomic Transactions (`drift-radar serve`)

Select individual findings, inspect Gate A syntax verification badges and structured diffs, dry-run or atomically apply patches, and roll back any 2PC transaction byte-for-byte:

![DriftRadar v3.0.0 Fine-Grained Patch Cherry-Pick & 2PC Panel](docs/assets/workbench-patches.png)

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

## Enterprise Benchmark Results (15 Scenarios)

Reproducible via `python -B -X utf8 -m drift_radar benchmark` across 15 enterprise scenarios (8 baseline + 7 v3.0 Gen-3 scenarios covering `==`/`!=`, Pydantic bilateral intervals, `qps` vs `rpm`, compound `OR`/`else` De Morgan cohorts, cross-currency deadlock isolation, chained assertions, and directional strict refinement):

| Scenario | Media | Expected | Detected | Precision | Recall | F1 | Z3 Verified | Latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `saas_refund_polyglot` | 5 | 13 | 13 | 100.0% | 100.0% | 100.0% | 9 | 166.8 ms |
| `fintech_lending_smt` | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 55.4 ms |
| `ecommerce_open_discovery` | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 38.7 ms |
| `clean_aligned_negative` | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0 | 23.3 ms |
| `pr_incremental_diff` | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 73.1 ms |
| `spring_cloud_config_polyglot` | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 22.9 ms |
| `cross_concept_assertions_tiers` | 2 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 17.5 ms |
| `markdown_table_and_ranges` | 2 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 25.6 ms |
| `eq_vs_neq_contradiction` | 2 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 22.6 ms |
| `bilateral_interval_zero_fp` | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0 | 12.4 ms |
| `throughput_qps_vs_rpm` | 2 | 1 | 1 | 100.0% | 100.0% | 100.0% | 1 | 9.8 ms |
| `compound_bool_or_else_zero_fp` | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0 | 19.8 ms |
| `cross_currency_deadlock_iso` | 2 | 1 | 1 | 100.0% | 100.0% | 100.0% | 1 | 5.9 ms |
| `chained_cross_concept_assertion` | 1 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 30.1 ms |
| `directional_strict_refinement` | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 14.5 ms |
| **Micro Aggregate** | — | **36** | **36** | **100.0%** | **100.0%** | **100.0%** | **32** | **538.2 ms** |

> Benchmark scores describe these 15 fixed scenarios only. Expected cases match distinct findings by sources, concept key, conflict type, and applicable cohort. Core-only installs (without `z3-solver` or `tree-sitter`) also achieve **36/36 (100.0% P/R/F1)** via the deterministic fallback engine.

---

## Quick Start

```bash
# Install slim CI stack (AST + Z3 SMT) or full stack (adds Office, PDF & Web Workbench)
pip install -e ".[ci]"
# pip install -e ".[all]"

# 0. Check version & environment capabilities
drift-radar --version
drift-radar doctor .

# 1. Run built-in 6-medium polyglot demo (HTML + JSON + SARIF + git-apply diff + PR comment)
drift-radar demo

# 2. Scan any repository with open discovery, Git Blame & read-only external cache
drift-radar scan ./my-repo --open-discovery --blame --cache --cache-dir /tmp/dr-cache \
  --html-out report.html --sarif-out report.sarif --patch-out alignment.diff --fail-on high

# 3. Drift Ratchet: snapshot existing debt & block only new or upgraded regressions
drift-radar baseline snapshot ./my-repo --out .driftradar-baseline.json
drift-radar scan ./my-repo --ratchet .driftradar-baseline.json --fail-on high

# 4. Safe 2PC Atomic Patching & instant byte-level rollback
drift-radar scan ./my-repo --apply --dry-run
drift-radar scan ./my-repo --apply --select DRF-001
drift-radar patch list ./my-repo
drift-radar patch rollback --target ./my-repo

# 5. Launch the sandboxed local Web Workbench 2.0 (light/dark, Topology 2.0, Z3 Sandbox, 2PC Patches)
drift-radar serve ./my-repo --port 8785

# 6. Pre-commit staged gating, bootstrap config & continuous watch mode
drift-radar init ./my-repo
drift-radar scan . --staged --cache --fail-on high
drift-radar watch ./my-repo --open-discovery --blame
```

### GitHub Action & Docker

```yaml
- name: DriftRadar Cross-Medium Invariant Check
  uses: Ansel-Poiesis/drift-radar@v3
  with:
    target: "."
    diff-range: "origin/main...HEAD"
    install-extras: "ci"
    open-discovery: "true"
    fail-on: "high"
```

```bash
docker build -t drift-radar:3.0.0 .
docker run --rm -v "$(pwd):/workspace" drift-radar:3.0.0 scan /workspace --blame --fail-on high
```

### Agent-Native Sandboxed MCP Server (7 Read-Only Tools)

Set `DRIFTRADAR_ALLOWED_ROOT` (defaults to current working directory) to lock MCP file access inside your workspace:

```json
{
  "mcpServers": {
    "drift-radar": {
      "command": "python",
      "args": ["-B", "-X", "utf8", "-m", "drift_radar", "mcp"],
      "env": {
        "DRIFTRADAR_ALLOWED_ROOT": "/path/to/your/workspace"
      }
    }
  }
}
```

Available tools: `drift_scan_directory`, `drift_list_invariants`, `drift_export_invariants`, `drift_check_clause`, `drift_generate_patch`, `drift_explain_unsat`, and `drift_verify_patch`.

---

## Documentation Hub

| Manual | Audience | What You'll Learn |
| --- | --- | --- |
| [**Configuration & Rule Governance Guide**](docs/CONFIG_AND_RULES_GUIDE.md) | Tech Leads · Policy Owners | `.driftradar.yaml` schema, `data_size` & `throughput`, `refinement_policy`, `authority.paths`, Z3 `assertions`, Drift Ratchet, 2PC rollback, expiring waivers |
| [**Web Workbench & REST API Guide**](docs/WORKBENCH_USER_GUIDE.md) | PM · Legal · Finance · Devs | Dual-theme Workbench 2.0 walkthrough, Directed SVG Topology 2.0, Dynamic Z3 Sandbox, Patch Cherry-Pick & 2PC rollback, 403 sandbox, `/api/*` spec |
| [**Backend Engine & Developer Guide**](docs/BACKEND_DEV_GUIDE.md) | Contributors · Platform Devs | 6-stage compiler internals, thread-isolated Z3, 9-channel secret redaction, writing custom `BaseExtractor` plugins, additive `invariants.v1`, 7-tool MCP |
| [**CI/CD, Pre-commit & Docker Guide**](docs/CI_AND_PRECOMMIT_GUIDE.md) | DevOps · Engineering Teams | GitHub Actions + SARIF, GitLab CI, `.pre-commit-hooks.yaml`, Docker, Drift Ratchet 3-week rollout playbook |
| [**System Architecture**](docs/ARCHITECTURE.md) | Architects | Formal IR design, Z3 SMT 2.0 architecture, 2PC atomic patcher, and cross-project interop contracts |
| [**Research & Industry Benchmarks**](docs/RESEARCH_AND_BENCHMARKS.md) | Researchers | Deep-dive positioning against static analysis, Policy-as-Code, and LLM verification tools |

---

## Community & License

- [Changelog](CHANGELOG.md) · [Contributing Guide](CONTRIBUTING.md) · [Security Policy](SECURITY.md)
- Licensed under the **MIT License** — see [LICENSE](LICENSE).

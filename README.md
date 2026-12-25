<div align="center">

# DriftRadar

**Cross-Medium Enterprise Business Invariant & Self-Contradiction Compiler**

*Compile business rules across Code, SQL, OpenAPI, `.env`, Docs (Markdown / PDF / Word), Agent Prompts, and Tables (CSV / Excel) into one formal IR — then prove contradictions with Z3 SMT counterexample witnesses and emit `git apply`-ready patches.*

[English](README.md) · [简体中文](README.zh-CN.md) · [Architecture](docs/ARCHITECTURE.md) · [Research & Benchmarks](docs/RESEARCH_AND_BENCHMARKS.md)

</div>

---

## Why DriftRadar?

Most production incidents after shipping AI agents are **not model failures** — they are **silent rule contradictions already living inside the company**:

| Medium | What it silently says | Real-world consequence |
| --- | --- | --- |
| **Legal Policy** (`refund_policy.md` / `.docx` / `.pdf`) | `<= 7 business days`, `<= ¥2,000` auto-approve, `5% tax-inclusive` fee, custom deploy **FORBIDDEN** | Authoritative baseline |
| **Backend Code** (`billing.py` / `.go` / `.java`) | `<= 14 calendar days`, `<= ¥5,000`, `0.05 tax-exclusive`, custom deploy `True` | Systematic tax gap & unauthorized payouts |
| **Frontend / API** (`rules.ts` Zod / `openapi.yaml`) | `<= 10 days`, `<= ¥3,000` | UI blocks what backend allows |
| **Database DDL** (`migrations.sql` `CHECK`) | `<= 30 days`, `DEFAULT TRUE` | Database admits invalid refunds |
| **Agent Prompt & Tool Schema** (`agent.yaml`) | Promises `30 days` full refund & custom deploy refund | AI promises what billing rejects |
| **Finance Table** (`pricing.csv` / `.xlsx`) | `8% tax-inclusive` cancellation fee | Finance and billing disagree on invoice amount |

Unit tests pass. Type checks pass. Linters stay green. **DriftRadar catches all of them in milliseconds — 100% locally and deterministically.**

![DriftRadar v2.0 Side-by-Side Contradiction Evidence Report](docs/assets/report-preview.png)

---

## Core Capabilities (v2.1)

- **11 Heterogeneous Enterprise Media (True AST + Cross-File Symbols + Graceful Fallback)**
  - **Code & Contracts**: Python `ast` (incl. `os.getenv` / `os.environ.get` defaults & cross-file `import` propagation), TypeScript/TSX/JavaScript (`tree-sitter` AST + Zod + `process.env` fallbacks + ES imports), Go (`tree-sitter`), Java (`tree-sitter` + `@Max/@DecimalMax`), SQL DDL (`sqlglot` AST + compound `CHECK`), OpenAPI 3.x / Swagger, `.env` configs.
  - **Docs, Prompts & Tables**: Markdown / Plain Text, PDF (`pymupdf`), Word (`.docx`), Agent YAML/JSON Prompts & Tool Schemas (exact YAML physical line numbers), CSV/TSV & multi-sheet Excel (`.xlsx`).
- **Deterministic Bilingual Normalization**
  - Converts `万元/千元/元/分`, `calendar days / business days / weeks / months / hours / minutes`, `0.05 vs 5%`, `tax_inclusive vs tax_exclusive`, `before vs after`, `ALLOW vs FORBID`, and semver `v2.4 vs v1.8` with **zero LLM arithmetic hallucination**.
- **Multi-Dimensional Z3 SMT Solver & Deadlock Prover**
  - Extracts scoping cohort predicates (`customer_tier`, `contract_phase`, `order_type`, `region`, `order_amount`, `credit_score`) from enclosing `if` branches, SQL `CHECK`, prose clauses, and table columns.
  - **Zero false positives on disjoint cohorts**: Z3 proves `customer_tier == vip` vs `customer_tier == standard` is `UNSAT` (disjoint) and suppresses bogus alerts.
  - **Counterexample witness synthesis**: Synthesizes exact failing inputs (e.g., `cohort {customer_tier=vip}, input 20 calendar days: Left ALLOW / Right REJECT`).
  - **Formal UNSAT Deadlock Detection**: Extracts minimal Z3 `unsat_core` when multi-file constraints admit no valid solution.
- **Zero-Config Open-Domain Discovery & `drift-radar init`**
  - `--open-discovery` automatically extracts and clusters unknown domain thresholds (e.g., free shipping thresholds, API rate limits, login retry limits, points deduction caps) across 2+ files with **zero config and zero API cost**.
  - `drift-radar init .` scans your repository and generates a clean, commit-ready `.driftradar.yaml`.
  - Optional `--discover-llm` neuro-symbolic mode: LLM only proposes unfamiliar concept candidates; Z3 & deterministic normalizer compute all math and verdicts.
- **Actionable `git apply` Alignment Patches**
  - `--patch-out alignment.diff` synthesizes an aggregated, canonical-anchored Unified Diff that passes `git apply --check`.
  - `--apply --dry-run` previews safe edits; `--apply` writes atomically (`tmp + fsync + os.replace`) with line-drift protection.
- **Interactive Local Web Workbench & Z3 Counterexample Sandbox (`drift-radar serve`)**
  - Zero-build FastAPI workbench for scanning local repos or drag-and-drop multi-file checks, testing hypothetical business inputs live against every medium in the **Z3 Counterexample Sandbox**, signing off expiring waivers, and previewing/applying unified diffs.
- **Expiring Suppressions & SQLite Drift Trends**
  - Inline waivers (`# driftradar: ignore <concept> expires=YYYY-MM-DD reason="..."`) and `.driftradar-ignore.yaml` ledger with automatic re-alerting upon expiration.
  - WAL-backed `.driftradar/history.db` snapshots (`--record`) and `drift-radar trend` delta tracking (newly introduced vs resolved vs persisting drifts).
- **Enterprise CI & Agent-Native MCP**
  - **OASIS SARIF 2.1.0** (`--sarif-out`) with dual-file `locations` + `relatedLocations` for GitHub Code Scanning.
  - **PR Incremental Diff Mode** (`--diff origin/main...HEAD`) + **PR Markdown Comment** (`--pr-comment-out`).
  - **Read-only `stdio` MCP Server** (`drift-radar mcp`) exposing 5 compact tools (`drift_scan_directory`, `drift_list_invariants`, `drift_export_invariants`, `drift_check_clause`, `drift_generate_patch`).

---

## Enterprise Benchmark Results (v2.0)

Reproducible via `python -m drift_radar benchmark` across 5 enterprise scenarios (including a hard negative suite with unit-converted equivalents and disjoint cohorts):

| Scenario | Media | Expected | Detected | Precision | Recall | F1 | Z3 Verified | Latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `saas_refund_polyglot` | 5 | 13 | 13 | 100.0% | 100.0% | 100.0% | 9 | 185.1 ms |
| `fintech_lending_smt` | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 67.9 ms |
| `ecommerce_open_discovery` | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 37.3 ms |
| `clean_aligned_negative` | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0 | 25.5 ms |
| `pr_incremental_diff` | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 3 | 137.5 ms |
| **Micro Aggregate** | — | **21** | **21** | **100.0%** | **100.0%** | **100.0%** | **18** | **453.3 ms** |

---

## Quick Start

```bash
# Install core + full AST / Z3 SMT / Office / PDF stack
pip install -e ".[ast,smt,office,pdf]"

# 1. Run built-in 6-medium polyglot demo (HTML + JSON + SARIF + git-apply diff + PR comment)
drift-radar demo

# 2. Scan any repository with zero-config open discovery and CI gating
drift-radar scan ./my-repo \
  --open-discovery \
  --html-out report.html \
  --sarif-out report.sarif \
  --patch-out alignment.diff \
  --pr-comment-out pr-comment.md \
  --fail-on high

# 3. Bootstrap a custom .driftradar.yaml from your existing codebase
drift-radar init ./my-repo

# 4. Incremental PR diff check (builds full repo graph, reports only PR-touched drifts)
drift-radar scan . --diff HEAD~1..HEAD --fail-on high

# 5. Preview or apply canonical alignment patches safely
drift-radar scan ./my-repo --apply --dry-run
git apply alignment.diff

# 6. Launch the interactive local Web workbench & Z3 Counterexample Sandbox
drift-radar serve ./my-repo --port 8785

# 7. Track drift history over time and manage expiring waivers
drift-radar scan ./my-repo --record
drift-radar trend ./my-repo
drift-radar suppress add refund.window_days --target ./my-repo --expires 2027-03-31 --reason "Q1 migration waiver"

# 8. Reproduce the 5-scenario enterprise benchmark
drift-radar benchmark
```

### Interactive Z3 Counterexample Sandbox (`drift-radar serve`)

![DriftRadar v2.1 Z3 Counterexample Sandbox](docs/assets/workbench-sandbox.png)

---

## GitHub Action Integration

Drop DriftRadar into any Pull Request workflow with built-in SARIF upload and patch generation:

```yaml
- name: DriftRadar Cross-Medium Invariant Check
  uses: Ansel-Poiesis/drift-radar@v2
  with:
    target: "."
    diff-range: "origin/main...HEAD"
    open-discovery: "true"
    fail-on: "high"
    sarif-out: "driftradar.sarif"
    patch-out: "driftradar-alignment.diff"

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: driftradar.sarif
```

---

## Agent-Native MCP Server

Add DriftRadar as a zero-dependency, read-only `stdio` MCP server in Claude Code, Cursor, Codex, or Antigravity so coding agents pre-flight check policy/prompt/code edits before saving:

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

## Documentation

- [中文说明 (README.zh-CN.md)](README.zh-CN.md)
- [System Architecture & Compiler Pipeline](docs/ARCHITECTURE.md)
- [Industry Research & Open-Source Benchmarks](docs/RESEARCH_AND_BENCHMARKS.md)

## License

MIT — see [LICENSE](LICENSE).

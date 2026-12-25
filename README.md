<div align="center">

# DriftRadar

**Cross-Medium Enterprise Business Invariant & Self-Contradiction Compiler**

*Compile business rules across Code, SQL, OpenAPI, `.env`, TOML, Spring `.properties`, K8s ConfigMaps, Docs (Markdown / PDF / Word), Agent Prompts, and Tables (CSV / Excel) into one formal IR — then prove contradictions, cross-concept assertions, and tier inversions with Z3 SMT counterexample witnesses and emit `git apply`-ready patches.*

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

## Core Capabilities (v2.2)

- **13 Heterogeneous Enterprise Media (True AST + Cross-File Symbols + Graceful Fallback)**
  - **Code & Contracts**: Python `ast` (incl. `os.getenv` / `os.environ.get` defaults & cross-file `import` propagation), TypeScript/TSX/JavaScript (`tree-sitter` AST + Zod + `process.env` fallbacks + ES imports), Go (`tree-sitter`), Java (`tree-sitter` + `@Max/@DecimalMax`), SQL DDL (`sqlglot` AST + compound `CHECK`), OpenAPI 3.x / Swagger, `.env`, TOML (stdlib `tomllib`), Java Spring `.properties`, and K8s `ConfigMap` / `application.yml` configs (smartly separated from Agent Prompts).
  - **Docs, Prompts & Tables**: Markdown / Plain Text, PDF (`pymupdf`), Word (`.docx`), Agent YAML/JSON Prompts & Tool Schemas (exact YAML physical line numbers), CSV/TSV & multi-sheet Excel (`.xlsx`).
- **Deterministic Multi-Currency & Fine-Duration Normalization**
  - Converts multi-currency amounts (`CNY/元/万元`, `USD/$`, `EUR/€`, `GBP/£`, `HKD/HK$`, `JPY`) and catches cross-currency mismatches (`USD vs CNY` as `CRITICAL` `UNIT_BASIS_CONFLICT`).
  - Normalizes `years / months / weeks / calendar days / business days / hours / minutes / seconds / ms` (`30 minutes == 1800 seconds` produces zero false positives), `0.05 vs 5%`, `tax_inclusive vs tax_exclusive`, `before vs after`, `ALLOW vs FORBID`, and semver `v2.4 vs v1.8` with **zero LLM arithmetic hallucination**.
- **Multi-Dimensional Z3 SMT Solver, Cross-Concept Assertions & Tier-Inversion Prover**
  - Extracts scoping cohort predicates (`customer_tier`, `contract_phase`, `order_type`, `region`, `order_amount`, `credit_score`) from enclosing `if` branches, SQL `CHECK`, prose clauses, TOML/properties prefixes, and table columns.
  - **Zero false positives on disjoint cohorts**: Z3 proves `customer_tier == vip` vs `customer_tier == standard` is `UNSAT` (disjoint) and suppresses bogus alerts.
  - **Declarative Cross-Concept Z3 Assertions** (`assertions:` in `.driftradar.yaml`): Prove repo-wide relational formulas such as `refund.auto_approve_limit <= refund.max_single_amount` or `sla.uptime_target >= 99.9` (`DRIFT005`).
  - **Customer-Tier Monotonicity / Privilege Inversion Detection**: Automatically catches inverted tier policies (e.g., VIP customers receiving strictly worse refund windows or SLA targets than Standard users).
  - **Declarative SSOT Authority Override** (`authority.paths` & `medium_order` in `.driftradar.yaml`): Designate `openapi.yaml`, `config/policy.toml`, or `contracts/**` as canonical truth for both reporting and `git apply` patch direction.
  - **Counterexample Witness & UNSAT Deadlock Core**: Synthesizes exact failing inputs and minimal Z3 `unsat_core` proofs when multi-file constraints admit no valid solution.
- **Zero-Config Open-Domain Discovery, `init` & `doctor`**
  - `--open-discovery` automatically extracts and clusters unknown domain thresholds across 2+ files with **zero config and zero API cost**.
  - `drift-radar init .` bootstraps a commit-ready `.driftradar.yaml`; `drift-radar doctor .` validates installed parsers/Z3 capabilities, assertion syntax, suppression expiry health, and history DB integrity.
- **Actionable `git apply` Alignment Patches & Pre-Commit Hook**
  - `--patch-out alignment.diff` synthesizes an aggregated, canonical-anchored Unified Diff (`git apply --check` verified); `--apply` writes atomically (`tmp + fsync + os.replace`) with line-drift protection.
  - `--staged` scans only `git diff --cached` staged changes (shipped with `.pre-commit-hooks.yaml` for instant local pre-commit gating).
- **Interactive Local Web Workbench & Z3 Counterexample Sandbox (`drift-radar serve`)**
  - Zero-build FastAPI workbench for scanning local repos or drag-and-drop multi-file checks, testing hypothetical business inputs live against every medium in the **Z3 Counterexample Sandbox**, signing off expiring waivers, previewing/applying unified diffs, and exporting offline HTML / SARIF / JSON reports (`/api/export`).
- **Expiring Suppressions, SQLite Drift Trends & Agent-Native MCP**
  - Inline waivers (`# driftradar: ignore <concept> expires=YYYY-MM-DD reason="..."`) and `.driftradar-ignore.yaml` ledger with automatic re-alerting upon expiration.
  - WAL-backed `.driftradar/history.db` snapshots (`--record`) and `drift-radar trend` delta tracking.
  - **OASIS SARIF 2.1.0** (`DRIFT001`–`DRIFT005`), PR incremental `--diff`, PR Markdown Comment, and zero-dependency read-only `stdio` MCP Server (`drift-radar mcp`, 5 tools).

---

## Enterprise Benchmark Results (v2.2)

Reproducible via `python -m drift_radar benchmark` across 7 enterprise scenarios (including hard negatives with unit-converted equivalents and disjoint cohorts):

| Scenario | Media | Expected | Detected | Precision | Recall | F1 | Z3 Verified | Latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `saas_refund_polyglot` | 5 | 13 | 13 | 100.0% | 100.0% | 100.0% | 9 | 142.7 ms |
| `fintech_lending_smt` | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 84.2 ms |
| `ecommerce_open_discovery` | 3 | 3 | 3 | 100.0% | 100.0% | 100.0% | 3 | 30.8 ms |
| `clean_aligned_negative` | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% | 0 | 48.0 ms |
| `pr_incremental_diff` | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 72.9 ms |
| `spring_cloud_config_polyglot` | 3 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 19.1 ms |
| `cross_concept_assertions_tiers` | 2 | 2 | 2 | 100.0% | 100.0% | 100.0% | 2 | 22.2 ms |
| **Micro Aggregate** | — | **25** | **25** | **100.0%** | **100.0%** | **100.0%** | **21** | **419.8 ms** |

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

# 8. Diagnose environment capabilities, assertion syntax, and waiver health
drift-radar doctor ./my-repo

# 9. Local pre-commit staged check (or add via .pre-commit-hooks.yaml)
drift-radar scan . --staged --fail-on high

# 10. Reproduce the 7-scenario enterprise benchmark
drift-radar benchmark
```

### Interactive Z3 Counterexample Sandbox (`drift-radar serve`)

![DriftRadar v2.2 Z3 Counterexample Sandbox](docs/assets/workbench-sandbox.png)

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

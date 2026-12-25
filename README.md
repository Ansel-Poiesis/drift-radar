<div align="center">

# DriftRadar

**Cross-Medium Enterprise Business Invariant & Self-Contradiction Compiler**

*Compile business rules across Code, SQL, OpenAPI, `.env`, TOML, Spring `.properties`, K8s ConfigMaps, Docs (Markdown / PDF / Word), Agent Prompts, and Tables (CSV / Excel) into one formal IR — then prove contradictions, cross-concept assertions, and tier inversions with Z3 SMT counterexample witnesses and emit `git apply`-ready patches.*

[English](README.md) · [简体中文](README.zh-CN.md) · [Architecture](docs/ARCHITECTURE.md) · [Config Guide](docs/CONFIG_AND_RULES_GUIDE.md) · [Workbench Guide](docs/WORKBENCH_USER_GUIDE.md) · [Backend Dev Guide](docs/BACKEND_DEV_GUIDE.md) · [CI/CD Guide](docs/CI_AND_PRECOMMIT_GUIDE.md)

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

## Core Capabilities (v2.3)

- **13 Heterogeneous Enterprise Media + Markdown/Word Multi-Column Tables**
  - **Code & Contracts**: Python `ast` (incl. `os.getenv` / `os.environ.get` defaults & cross-file `import` propagation), TypeScript/TSX/JavaScript (`tree-sitter` AST + Zod + `process.env` fallbacks + ES imports), Go (`tree-sitter`), Java (`tree-sitter` + `@Max/@DecimalMax`), SQL DDL (`sqlglot` AST + compound `CHECK`), OpenAPI 3.x / Swagger, `.env`, TOML (stdlib `tomllib`), Java Spring `.properties`, and K8s `ConfigMap` / `application.yml` configs (smartly separated from Agent Prompts).
  - **Docs, Multi-Column Tables, Prompts & Spreadsheets**: Markdown / Plain Text, PDF (`pymupdf`), Word (`.docx`) — including **cross-header multi-column matrix & key-value table parsing** (`| Tier | Refund Window | Auto-Approve | Fee |`), Agent YAML/JSON Prompts & Tool Schemas, CSV/TSV & multi-sheet Excel (`.xlsx`).
- **Deterministic Multi-Currency, Fine-Duration & Closed-Interval (`a~b`) Normalization**
  - Converts multi-currency amounts (`CNY`, `USD/$`, `EUR/€`, `GBP/£`, `HKD/HK$`, `JPY`) and catches cross-currency mismatches (`USD vs CNY` as `CRITICAL` `UNIT_BASIS_CONFLICT`).
  - Normalizes `years / months / weeks / calendar days / business days / hours / minutes / seconds / ms` (`30 minutes == 1800 seconds` produces zero false positives) and **closed interval ranges** (`7~14 business days`, `between $500 and $2,000`, `5%~10%`) solved directly in Z3.
- **Multi-Dimensional Z3 SMT Solver, Cross-Concept Assertions & Tier-Inversion Prover**
  - Extracts scoping cohort predicates (`customer_tier`, `contract_phase`, `order_type`, `region`, `order_amount`, `credit_score`) from enclosing `if` branches, SQL `CHECK`, prose clauses, table scope columns, and TOML/properties prefixes — **zero false positives on disjoint cohorts**.
  - **Declarative Cross-Concept Z3 Assertions** (`assertions:` in `.driftradar.yaml`) & **Customer-Tier Monotonicity Detection** (`DRIFT005`).
  - **Declarative SSOT Authority Override** (`authority.paths` & `medium_order`) driving both conflict anchors and `git apply` patch direction.
  - **Counterexample Witness & UNSAT Deadlock Core**: Fast-path interval pre-selection + single-shot Z3 verification and minimal `unsat_core` proofs.
- **Monorepo Scale, Incremental Cache, Git Blame & Watch Mode**
  - Honors `.gitignore` with in-place directory pruning; optional WAL SQLite **incremental file-hash IR cache** (`--cache`, auto-invalidated on config/symbol changes); PEP 562 lazy CLI startup.
  - **`--blame`** attaches Git author, commit date, and staleness days to findings across HTML, PR Comment, and Web Workbench; **`drift-radar watch`** continuously re-compiles on save.
  - **`--staged`** + `.pre-commit-hooks.yaml` for local pre-commit gating; lightweight `[ci]` extra & multi-stage `Dockerfile`.
- **Interactive Local Web Workbench (`drift-radar serve`)**
  - Zero-build FastAPI workbench featuring **Findings**, interactive **Cross-Medium Conflict Topology Graph (SVG)**, live **Z3 Counterexample Sandbox**, expiring waiver sign-off, patch dry-run/apply, drift trends, and one-click HTML / SARIF / JSON export (`/api/export`).

---

## Enterprise Benchmark Results (v2.3)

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

## Documentation & Manuals

- [中文说明 (README.zh-CN.md)](README.zh-CN.md)
- [Configuration & Rule Governance Guide (`.driftradar.yaml`, Assertions, Tables, Waivers)](docs/CONFIG_AND_RULES_GUIDE.md)
- [Web Workbench User Guide & REST API Reference](docs/WORKBENCH_USER_GUIDE.md)
- [Backend Engine & Extension Developer Guide (Custom Extractors, Z3, MCP, `invariants.v1`)](docs/BACKEND_DEV_GUIDE.md)
- [CI/CD, Pre-commit & Docker Operations Guide](docs/CI_AND_PRECOMMIT_GUIDE.md)
- [System Architecture & Compiler Pipeline](docs/ARCHITECTURE.md)
- [Industry Research & Open-Source Benchmarks](docs/RESEARCH_AND_BENCHMARKS.md)

## License

MIT — see [LICENSE](LICENSE).

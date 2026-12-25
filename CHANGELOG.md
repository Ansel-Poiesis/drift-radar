# Changelog

All notable changes to **DriftRadar** are documented in this file.

## [2.3.0] — 2026-12-25

### Performance & Scale
- **PEP 562 Lazy CLI Startup**: Cold-start import latency reduced from `274 ms` to `117 ms`; lightweight commands (`--help`, `doctor`, `trend`, `suppress`) never import `z3` or `sqlglot`.
- **`.gitignore` Pruning & WAL Incremental IR Cache (`--cache`)**: Honors repository `.gitignore` patterns with in-place directory pruning and caches per-file extracted `AtomicInvariant` lists in `.driftradar/cache.db` (auto-invalidated on `.driftradar.yaml` or symbol-table changes).
- **Z3 Fast-Path Verification**: Interval arithmetic pre-selects the cleanest separating witness point before single-shot Z3 verification, accelerating the 8-scenario benchmark total to `352.8 ms`.

### Added
- **Markdown & Word Multi-Column Cross-Header Table Parser**: Extracts multi-column tiered matrices (`| Tier | Refund Window | Auto-Approve | Fee |`) and 2-column Key-Value rule tables from `.md` and `.docx` files.
- **Closed Interval Ranges (`a~b` / `between a and b`)**: Normalizes duration, currency, and rate ranges (`7~14 business days`, `between $500 and $2,000`, `5%~10%`) and solves disjoint/partial overlaps directly in Z3.
- **Git Blame Drift Attribution (`--blame`)**: Annotates left/right evidence with `@author`, commit date, and staleness age across Terminal, HTML, PR Comments, and Web Workbench.
- **Live Watch Mode (`drift-radar watch`)**: Polls for saves and incrementally re-compiles with added/resolved drift deltas.
- **Interactive SVG Cross-Medium Conflict Topology Graph**: New tab in `drift-radar serve` with orthogonal top/bottom skip-column buses and click-to-filter jump into findings.
- **Slim `[ci]` Extra & Multi-Stage `Dockerfile`**: Lightweight AST + Z3 container build for GitLab CI, Jenkins, and air-gapped environments.
- **Complete 4-Manual Documentation Suite**: Added Config & Rules Guide, Web Workbench & REST API Guide, Backend Developer Guide, and CI/CD & Pre-commit Guide.
- **8-Scenario Enterprise Benchmark** (`27/27`, `100.0%` Precision/Recall/F1, `0` hard-negative FPs) and **56/56** unit tests.

## [2.2.0] — 2026-12-25

### Added
- **Multi-Currency & Fine-Duration Normalization**: Added `USD`, `EUR`, `GBP`, `HKD`, `JPY`, `CNY` with `CRITICAL` cross-currency `UNIT_BASIS_CONFLICT` detection, plus `years / minutes / seconds / ms` (`30 minutes == 1800 seconds` zero false positives).
- **TOML, Spring `.properties`, and Smart YAML/JSON Config Routing**: Stdlib `tomllib` and `.properties` extractors with section/prefix cohort conditions; K8s `ConfigMap` and `application.yml` classified as `CODE` instead of `PROMPT`; expanded `ProjectSymbolTable` to Go, Java, TOML, and `.properties`.
- **Declarative SSOT Authority, Z3 Cross-Concept Assertions & Tier Inversion**: `.driftradar.yaml` `authority.paths` override (governing both anchors and patch direction), Z3 relational `assertions:` (`DRIFT005`), and customer-tier monotonicity inversion detection.
- **Developer Ergonomics**: `drift-radar doctor [--json]`, `drift-radar scan --staged`, `.pre-commit-hooks.yaml`, and Workbench `/api/export?format=html|sarif|json`.

## [2.1.0] — 2026-12-25

### Added
- Cross-file symbol table & `os.getenv` / `process.env` fallback extraction.
- Expiring suppressions (`.driftradar-ignore.yaml` + inline comments that auto re-alert after expiry).
- WAL SQLite drift history trend store (`--record` & `drift-radar trend`).
- Zero-build FastAPI local Web Workbench (`drift-radar serve`) with live Z3 Counterexample Sandbox.
- Wheel-bundled demo data (`drift_radar/demo_data/`) and corrupt-file fault isolation.

## [2.0.0] — 2026-12-25

### Added
- Tree-sitter AST extractors for TypeScript/JavaScript, Go, and Java; `sqlglot` AST for SQL; `.docx`, `.xlsx`, OpenAPI 3.x, and `.env` extractors.
- Multi-dimensional Z3 SMT cohort overlap prover, XOR witness synthesizer, and `unsat_core` deadlock detector.
- Zero-config offline open-domain clustering (`--open-discovery`) and `drift-radar init`.
- Canonical-anchored `git apply` Unified Diff patcher and atomic `--apply`.
- 5-scenario enterprise benchmark, GitHub Action (`action.yml`), PR Comment renderer, and dual-matrix CI.

## [1.0.0] — 2026-12-25

### Added
- Initial standalone release extracted with Python/TS/SQL/Markdown/PDF/YAML/CSV extractors, interval witness solver, OASIS SARIF 2.1.0 export, `invariants.v1.json` interop contract, and zero-dependency `stdio` MCP server.

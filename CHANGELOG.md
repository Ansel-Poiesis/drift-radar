# Changelog

All notable changes to **DriftRadar** are documented in this file.

## [3.0.0] — 2026-12-27

### Semantic Compiler Extractors 2.0
- **Polyglot Constant Folding & Cross-File Propagation**: Evaluates arithmetic expressions (`60 * 60 * 24`, `1024 * 1024`, Go `time.Second`, Java `Duration.ofMinutes(30)`) across Python, TypeScript/JS, Go, and Java; merges Pydantic `Field(ge=..., le=...)` and Zod `.min()/.max()` bilateral intervals; dereferences local OpenAPI `$ref` schemas; folds SQL `CREATE TABLE` + `ALTER TABLE` migrations; parses merged Excel cells and Chinese/English KV headers.
- **High-SNR Open Discovery Denoising**: Filters HTML/semver/delta/count noise, stops unitless numbers from being coerced into `CNY`, and prevents non-domain time identifiers from leaking false calendar-day rules.

### Thread-Isolated Z3 SMT Solver 2.0 & Normalizer Expansion
- **Per-Thread Isolated `z3.Context()`**: Eliminates global `z3.main_ctx()` contention (recycled every 512 solves) with bounded thread-safe condition overlap memoization, verified crash-free under 8-thread concurrent scans and FastAPI load.
- **Compound Boolean `condition_expr` AST (`And`/`Or`/`Not`)**: Proves `OR` branches and `else` De Morgan negations without false positives; generalizes open/closed/half-open intervals (`[a, b]`, `(a, b]`, `!=`, negative domains).
- **New Dimensions & Rate Units**: Added `throughput` (`qps`, `rps`, `rpm`, `rph`, `rpd`, `B/s..GiB/s`, `次/秒..次/天`), `data_size` (SI `B/KB/MB/GB/TB` and IEC `KiB/MiB/GiB/TiB`, with `storage`/`bytes`/`size`/`memory` dimension aliases), and `bps` / `‰` rate normalization (`50 bps == 5‰ == 0.5% == 0.005`).
- **Directional Refinement Proving & Concept Star Reduction**: Added `.driftradar.yaml` `refinement_policy` (`allow_stricter_edge` / `stricter_edge_severity`) to downgrade defensive `strict_refinement` while still blocking loosening contradictions; added currency-bucketed `unsat_core` deadlock isolation, chained cross-concept assertions (`0 < a <= b` with div-by-zero guards), and `concept_clusters` star reduction.

### Patcher 2.0 (2PC Atomic Commit & Rollback), Ratchet & Enterprise Security
- **Span-Ordered Reverse Rewriting + Gate A Syntax Self-Check + 2PC Atomic Rollback**: Validates patched Python/JSON/YAML/TOML/SQL syntax before committing, handles JSON float-to-semver string quoting safely, commits multi-file edits via two-phase commit (`.driftradar/tx/<tx_id>/`), and supports `drift-radar patch list` / `drift-radar patch rollback [tx_id]`.
- **Drift Ratchet (`baseline snapshot` + `--ratchet`)**: Exports `ratchet.v1` fingerprint snapshots and gates CI strictly on newly introduced or severity-upgraded contradictions.
- **9-Channel End-to-End Credential Redaction (`drift_radar/redaction.py`)**: Scrubs API keys, tokens, passwords, PEM private keys, and URL credentials across excerpts, JSON, HTML, SARIF, Unified Diffs, PR Comments, `invariants.v1`, Web API, and MCP responses.
- **Zero-Trust Sandboxes & Hardening**: Enforced HTTP 403 root sandboxing across Web Workbench (`allowed_root`) and MCP Server (`DRIFTRADAR_ALLOWED_ROOT`), mandatory `reviewed_root`/`reviewed_diff` pre-review tokens on real disk writes, PR Comment dynamic backtick-fence & HTML/table escape hardening, and SHA-256 same-mtime WAL cache invalidation with read-only `--cache-dir`.
- **Expanded MCP & Additive `invariants.v1`**: Added `drift_explain_unsat` and `drift_verify_patch` (7 read-only sandboxed MCP tools total) and additive interval/condition/coordinate fields in `invariants.v1.json`.

### Unified Dual-Theme Review Workbench 2.0
- **Shared `oklch` Light/Dark Design System (`drift_radar/report_ui/*`)**: Unified offline single-file HTML report and live FastAPI Web Workbench with zero external CDN dependencies and zero native `window.confirm` popups.
- **Interactive Directed SVG Conflict Topology Engine 2.0**: Authoritative anchor star badges, directed `anchor → drift` edges, zoom/fit controls, concept scoping, and click-to-filter jump into findings.
- **Offline 3-State Review & Workbench Upgrades**: Added 3-state offline review (`确认修复` / `申请豁免` / `已知接受`) with 50-step `Ctrl+Z` undo, PR Comment / Ignore YAML exports, Concept Star Ruler, Fine-Grained Patch Cherry-Pick & 2PC Rollback panel, Dynamic Multi-Dimensional Z3 Sandbox 2.0, and CLI `--version` / `-V`.
- **15-Scenario Enterprise Benchmark** (`36/36`, `100.0%` Precision/Recall/F1, `0` hard-negative FPs, `32` Z3-verified) and **169/169** unit tests.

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

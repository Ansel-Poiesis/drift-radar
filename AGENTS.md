# AGENTS.md — Contributor & Coding Agent Guide for DriftRadar

**DriftRadar** is a cross-medium enterprise business invariant and self-contradiction compiler powered by Tree-sitter AST, sqlglot, and Z3 SMT.

## Architecture Boundaries & Engineering Rules

1. **Neuro-Symbolic Separation**: Optional LLM discovery (`--discover-llm`) and offline open-domain clustering (`--open-discovery`) only propose concept candidates. All unit/tax-basis/polarity normalization, cohort overlap proofs, Z3 SMT counterexample witnesses, and contradiction verdicts must remain 100% deterministic and offline.
2. **Optional Heavy Dependencies with Graceful Fallback**: `tree-sitter*`, `sqlglot`, `z3-solver`, `openpyxl`, `python-docx`, `pymupdf`, and `fastapi`/`uvicorn` are optional extras. Core CLI commands (`scan`, `demo`, `init`, `trend`, `suppress`, `benchmark`, `mcp`) must degrade gracefully without crashing when optional extras are absent.
3. **Fault Isolation**: A single malformed binary or encoding-broken file inside a repository must emit a warning in `ScanReport.warnings` without aborting the repository-wide scan.
4. **Safe Patch Application**: Generated unified diffs must always anchor to the highest-authority overlapping baseline and never rewrite authoritative documents toward drifting code. Disk writes via `--apply` must validate source-line fingerprints, pass Gate A syntax self-verification, and use 2PC cross-file atomic commits with `.driftradar/tx/` byte-level rollback (`drift-radar patch rollback`).
5. **Zero-Trust Security & Backwards-Compatible Contracts**: Keep all 9 output channels credential-redacted (`drift_radar/redaction.py`), enforce strict 403 root sandboxing in Web Workbench and MCP (`DRIFTRADAR_ALLOWED_ROOT`), and keep `invariants.v1` (`drift_radar/interop.py`) and read-only `stdio` MCP tool contracts (`drift_radar/mcp_server.py`) backwards-compatible.

## Common Commands

```bash
# Run full automated test suite
python -B -X utf8 -m unittest discover -s tests -v

# Run built-in 6-medium polyglot demo
python -B -X utf8 -m drift_radar demo

# Zero-config scan, config bootstrap, and git-apply patch generation
python -B -X utf8 -m drift_radar init ./target-repo
python -B -X utf8 -m drift_radar scan ./target-repo --open-discovery --patch-out alignment.diff --record

# Drift trend & expiring suppressions
python -B -X utf8 -m drift_radar trend ./target-repo
python -B -X utf8 -m drift_radar suppress list ./target-repo

# Launch interactive local Web workbench & Z3 sandbox
python -B -X utf8 -m drift_radar serve ./examples/acme_refund_case --port 8785

# Run 15-scenario enterprise benchmark
python -B -X utf8 -m drift_radar benchmark

# Start read-only stdio MCP server
python -B -X utf8 -m drift_radar mcp

# Verify clean sdist + wheel build
python -B -X utf8 -m build --no-isolation
```

## Hygiene

- Never commit `.runtime/`, `.references/`, `.driftradar/`, `dist/`, `build/`, or `*.egg-info/`.
- Any change to extractors, solver, patcher, or Web UI must include unit tests and end-to-end verification before release.

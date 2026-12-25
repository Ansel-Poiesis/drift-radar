# Contributing to DriftRadar

Thank you for helping make cross-medium business rules verifiable and drift-free!

## Development Setup

```bash
git clone https://github.com/Ansel-Poiesis/drift-radar.git
cd drift-radar
pip install -e ".[all,dev]"
```

## Verification Before Opening a Pull Request

DriftRadar uses Python's standard library `unittest` (zero external test runner required):

```bash
# 1. Full unit test suite
python -B -X utf8 -m unittest discover -s tests -v

# 2. 8-scenario enterprise benchmark (must stay 100.0% F1 with 0 negative FPs)
python -B -X utf8 -m drift_radar benchmark

# 3. Environment & config sanity check
python -B -X utf8 -m drift_radar doctor .

# 4. Wheel & sdist packaging check
python -B -X utf8 -m build --no-isolation
```

## Architecture & Contribution Guidelines

- **Zero-Crash Graceful Fallback**: Core dependencies are strictly limited to `pydantic`, `PyYAML`, `rich`, and `typer`. Optional parsers (`tree-sitter`, `sqlglot`, `z3-solver`, `openpyxl`, `python-docx`, `pymupdf`, `fastapi`) must always degrade gracefully when absent.
- **Deterministic Math Only**: Never rely on an LLM for numeric comparison, unit conversion, or contradiction verdicts. Semantic discovery may propose concept candidates; all math stays inside `normalizer.py`, `solver.py`, and `smt_solver.py`.
- **Adding a New Extractor**: Follow the step-by-step tutorial in [docs/BACKEND_DEV_GUIDE.md](docs/BACKEND_DEV_GUIDE.md).
- **Backward Compatibility**: Preserve `invariants.v1.json` schema stability and read-only `stdio` MCP contracts.

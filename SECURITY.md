# Security Policy

## Local-First Privacy Guarantee

DriftRadar is designed for sensitive enterprise policies, contracts, billing code, and internal Agent prompts:

- **100% Offline by Default**: Standard CLI scans, Z3 SMT solving, HTML/SARIF/patch exports, and the local Web Workbench (`drift-radar serve`) make **zero outbound network requests** and collect **zero telemetry**.
- **No Cloud LLM Calls Unless Explicitly Opted In**: Only `--discover-llm` calls an OpenAI-compatible endpoint configured explicitly by the user via environment variables.
- **No Arbitrary Code Execution**: Code extractors parse Python `ast`, Tree-sitter syntax trees, and `sqlglot` ASTs strictly statically without executing target repository code. Declarative `.driftradar.yaml` assertions are evaluated through a whitelisted arithmetic/relational AST interpreter (no Python `eval()`).
- **Safe Atomic Patch Writes**: `--apply` validates target source-line fingerprints before writing via same-directory `tmp + fsync + os.replace`.

## Supported Versions

| Version | Supported |
| --- | --- |
| `2.3.x` | Yes |
| `< 2.3` | Please upgrade to latest `2.3.x` |

## Reporting a Vulnerability

If you discover a security issue (for example, path traversal in the local Web Workbench, unsafe YAML/XML parsing, or injection in patch/Git helpers), please **do not** open a public issue with exploit details.

Instead, report privately via [GitHub Security Advisories](https://github.com/Ansel-Poiesis/drift-radar/security/advisories/new). We aim to acknowledge reports within 48 hours and provide a verified patch promptly.

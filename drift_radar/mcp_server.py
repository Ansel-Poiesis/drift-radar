"""Zero-dependency read-only JSON-RPC 2.0 stdio MCP Server for DriftRadar v2.0."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Optional, TextIO

from drift_radar.concepts import ConceptRegistry
from drift_radar.engine import DriftCompiler
from drift_radar.interop import build_invariants_manifest
from drift_radar.models import Severity, SEVERITY_RANK
from drift_radar.patcher import build_combined_unified_diff

SERVER_NAME = "drift-radar"
SERVER_VERSION = "2.3.0"
PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "drift_scan_directory",
        "description": (
            "Scan a directory of heterogeneous enterprise files (Python, TypeScript/JS, Go, Java, SQL, "
            "OpenAPI, .env, Markdown/PDF/DOCX policies, YAML/JSON prompts, CSV/Excel tables) for "
            "cross-medium business rule contradictions with Z3 SMT witnesses."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Directory or file path to scan."},
                "min_severity": {
                    "type": "string",
                    "enum": ["low", "medium", "high", "critical"],
                    "default": "low",
                    "description": "Minimum severity threshold to return.",
                },
                "max_findings": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "default": 20,
                    "description": "Maximum findings returned to keep agent context compact.",
                },
                "open_discovery": {
                    "type": "boolean",
                    "default": False,
                    "description": "Enable zero-config offline cross-file concept clustering.",
                },
            },
            "required": ["target"],
        },
    },
    {
        "name": "drift_list_invariants",
        "description": (
            "List extracted atomic business invariants from a repository, optionally filtered by "
            "concept_key or medium (code, doc, prompt, table)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Directory path to inspect."},
                "concept_key": {"type": "string", "description": "Optional canonical concept key filter."},
                "medium": {
                    "type": "string",
                    "enum": ["code", "doc", "prompt", "table"],
                    "description": "Optional medium filter.",
                },
            },
            "required": ["target"],
        },
    },
    {
        "name": "drift_export_invariants",
        "description": (
            "Export the canonical `invariants.v1` JSON manifest (authoritative values, code aliases, "
            "witness values) consumable by PR-Autopsy and ToxiLLM."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Directory path to scan."},
            },
            "required": ["target"],
        },
    },
    {
        "name": "drift_check_clause",
        "description": (
            "Pre-flight check a proposed policy, prompt, or code clause against an existing repository's "
            "invariants before saving changes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Baseline repository directory."},
                "clause_text": {"type": "string", "description": "Proposed rule text or code snippet."},
                "medium": {
                    "type": "string",
                    "enum": ["doc", "prompt", "code"],
                    "default": "prompt",
                    "description": "Medium of the proposed snippet.",
                },
            },
            "required": ["target", "clause_text"],
        },
    },
    {
        "name": "drift_generate_patch",
        "description": (
            "Generate a read-only `git apply`-compatible unified diff aligning drifting files to "
            "authoritative business baselines without modifying disk."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Directory path to scan."},
                "open_discovery": {
                    "type": "boolean",
                    "default": False,
                    "description": "Enable zero-config offline open-domain clustering.",
                },
            },
            "required": ["target"],
        },
    },
]


def _compact_finding(f) -> dict[str, Any]:
    return {
        "id": f.id,
        "severity": f.severity.value,
        "conflict_type": f.conflict_type.value,
        "concept_key": f.concept_key,
        "title": f.title,
        "left": {
            "location": f.left.source.location_label,
            "medium": f.left.source.medium.value,
            "value": f.left.quantity.display_compact(),
        },
        "right": {
            "location": f.right.source.location_label,
            "medium": f.right.source.medium.value,
            "value": f.right.quantity.display_compact(),
        },
        "witness": f.witness_summary,
        "witness_context": f.witness_context,
        "smt_verified": f.smt_verified,
        "suggested_value": f.patch_suggestions[0].suggested_value if f.patch_suggestions else None,
    }


class DriftRadarMCPServer:
    """Stateless, read-only JSON-RPC 2.0 MCP handler for DriftRadar."""

    def __init__(self, compiler: Optional[DriftCompiler] = None) -> None:
        self.compiler = compiler or DriftCompiler()

    def handle_request(self, req: dict[str, Any]) -> Optional[dict[str, Any]]:
        method = req.get("method")
        req_id = req.get("id")
        params = req.get("params") or {}

        if req_id is None and method in {"notifications/initialized", "notifications/cancelled"}:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

        if method == "tools/call":
            name = params.get("name")
            arguments = params.get("arguments") or {}
            try:
                payload = self._dispatch_tool(str(name), arguments)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "drift_scan_directory":
            target = Path(str(args["target"])).resolve()
            if not target.exists():
                raise FileNotFoundError(f"Path not found: {target}")
            min_sev = Severity(str(args.get("min_severity", "low")).lower())
            max_findings = max(1, min(int(args.get("max_findings", 20)), 100))
            open_disc = bool(args.get("open_discovery", False))

            compiler = DriftCompiler(open_discovery=open_disc) if open_disc else self.compiler
            report = compiler.scan(target)
            filtered = [
                f for f in report.findings if SEVERITY_RANK[f.severity] >= SEVERITY_RANK[min_sev]
            ]
            return {
                "project_root": report.project_root,
                "engine_version": report.engine_version,
                "stats": report.stats,
                "deadlocks": report.deadlocks,
                "warnings": report.warnings,
                "returned_findings": len(filtered[:max_findings]),
                "truncated": len(filtered) > max_findings,
                "findings": [_compact_finding(f) for f in filtered[:max_findings]],
            }

        if name == "drift_list_invariants":
            target = Path(str(args["target"])).resolve()
            if not target.exists():
                raise FileNotFoundError(f"Path not found: {target}")
            concept_filter = args.get("concept_key")
            medium_filter = args.get("medium")

            report = self.compiler.scan(target)
            items = []
            for inv in report.invariants:
                if concept_filter and inv.concept_key != concept_filter:
                    continue
                if medium_filter and inv.source.medium.value != medium_filter:
                    continue
                items.append(
                    {
                        "id": inv.id,
                        "concept_key": inv.concept_key,
                        "concept_label": inv.concept_label,
                        "conditions": [c.display() for c in inv.conditions],
                        "display": inv.quantity.display_compact(),
                        "location": inv.source.location_label,
                        "medium": inv.source.medium.value,
                        "method": inv.extraction_method,
                    }
                )
            return {"count": len(items), "invariants": items}

        if name == "drift_export_invariants":
            target = Path(str(args["target"])).resolve()
            if not target.exists():
                raise FileNotFoundError(f"Path not found: {target}")
            report = self.compiler.scan(target)
            return build_invariants_manifest(report)

        if name == "drift_check_clause":
            target = Path(str(args["target"])).resolve()
            if not target.exists():
                raise FileNotFoundError(f"Path not found: {target}")
            clause_text = str(args["clause_text"])
            medium_str = str(args.get("medium", "prompt")).lower()
            ext_map = {"doc": ".md", "prompt": ".yaml", "code": ".py"}
            ext = ext_map.get(medium_str, ".md")

            baseline_report = self.compiler.scan(target)
            registry = ConceptRegistry.for_project(target if target.is_dir() else target.parent)

            with tempfile.TemporaryDirectory(prefix="driftradar_preflight_") as tmp:
                tmp_path = Path(tmp) / f"proposed_change{ext}"
                if ext == ".yaml" and ":" not in clause_text:
                    tmp_path.write_text(f"system_prompt: |\n  {clause_text}\n", encoding="utf-8")
                else:
                    tmp_path.write_text(clause_text, encoding="utf-8")
                extractor = self.compiler.extractor_registry.find_extractor(tmp_path)
                proposed_invs = extractor.extract(tmp_path, Path(tmp), registry) if extractor else []

            if not proposed_invs:
                return {
                    "proposed_invariants": 0,
                    "conflicts": [],
                    "note": "未在待检片段中识别到已知业务不变量。",
                }

            combined = list(baseline_report.invariants) + proposed_invs
            all_findings, _ = self.compiler._compile_contradictions(combined, registry)
            touching = [
                _compact_finding(f)
                for f in all_findings
                if f.left.source.path.startswith("proposed_change")
                or f.right.source.path.startswith("proposed_change")
            ]
            return {
                "proposed_invariants": len(proposed_invs),
                "proposed_values": [
                    {"concept_key": i.concept_key, "display": i.quantity.display_compact()}
                    for i in proposed_invs
                ],
                "conflict_count": len(touching),
                "conflicts": touching,
            }

        if name == "drift_generate_patch":
            target = Path(str(args["target"])).resolve()
            if not target.exists():
                raise FileNotFoundError(f"Path not found: {target}")
            open_disc = bool(args.get("open_discovery", False))
            compiler = DriftCompiler(open_discovery=open_disc, attach_patches=True)
            report = compiler.scan(target)
            diff_text = build_combined_unified_diff(report, root_dir=target if target.is_dir() else target.parent)
            patched_files = sorted(
                {
                    ps.target_path
                    for f in report.findings
                    for ps in f.patch_suggestions
                    if ps.auto_applicable
                }
            )
            return {
                "patched_files": patched_files,
                "patch_count": len(patched_files),
                "unified_diff": diff_text,
            }

        raise ValueError(f"Unknown tool: {name}")


def serve_stdio(
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
) -> None:
    """Run line-delimited JSON-RPC 2.0 stdio loop for MCP clients."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    server = DriftRadarMCPServer()

    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            resp: Optional[dict[str, Any]] = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
        else:
            resp = server.handle_request(req)
        if resp is not None:
            out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out_stream.flush()

"""Cross-project `invariants.v1` contract exporter for PR-Autopsy and ToxiLLM interop."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Optional

from drift_radar.concepts import ConceptRegistry
from drift_radar.engine import _authority_sort_key
from drift_radar.models import AtomicInvariant, ScanReport


def build_invariants_manifest(
    report: ScanReport,
    registry: Optional[ConceptRegistry] = None,
) -> dict[str, Any]:
    """Build a canonical `invariants.v1` JSON manifest consumable by PR-Autopsy & ChaosLLM."""
    reg = registry or ConceptRegistry.for_project(Path(report.project_root))
    policy_cfg = ConceptRegistry.load_project_policy(Path(report.project_root))

    by_concept: dict[tuple[str, str], list[AtomicInvariant]] = defaultdict(list)
    for inv in report.invariants:
        by_concept[(inv.concept_key, inv.scope)].append(inv)

    findings_by_concept: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for f in report.findings:
        findings_by_concept[(f.concept_key, f.left.scope)].append(
            {
                "finding_id": f.id,
                "conflict_type": f.conflict_type.value,
                "severity": f.severity.value,
                "left_location": f.left.source.location_label,
                "right_location": f.right.source.location_label,
                "witness_value": f.witness_value,
                "witness_summary": f.witness_summary,
            }
        )

    canonical_entries: list[dict[str, Any]] = []
    for (concept_key, scope), group in sorted(by_concept.items()):
        # Choose authoritative baseline using the same rule as DriftCompiler
        ranked = sorted(group, key=lambda x: x.source.path)
        ranked.sort(key=lambda x: _authority_sort_key(x, policy_cfg.authority), reverse=True)
        anchor = ranked[0]
        spec = reg.get(concept_key)

        conflicts = findings_by_concept.get((concept_key, scope), [])
        witness_vals: list[float] = []
        for item in conflicts:
            wv = item.get("witness_value")
            if isinstance(wv, (int, float)) and float(wv) not in witness_vals:
                witness_vals.append(float(wv))

        other_sources = [
            {
                "path": inv.source.path,
                "medium": inv.source.medium.value,
                "line_start": inv.source.line_start,
                "symbol": inv.source.symbol,
                "display": inv.quantity.display_compact(),
                "value": inv.quantity.value,
                "comparable_value": inv.quantity.comparable_value,
                "operator": inv.quantity.operator.value,
                "basis": inv.quantity.basis,
                "polarity": inv.quantity.polarity,
            }
            for inv in ranked[1:]
        ]

        canonical_entries.append(
            {
                "concept_key": concept_key,
                "concept_label": anchor.concept_label,
                "scope": scope,
                "dimension": anchor.quantity.dimension,
                "operator": anchor.quantity.operator.value,
                "value": anchor.quantity.value,
                "comparable_value": anchor.quantity.comparable_value,
                "canonical_unit": anchor.quantity.canonical_unit,
                "basis": anchor.quantity.basis or "default",
                "polarity": anchor.quantity.polarity or "neutral",
                "display": anchor.quantity.display_compact(),
                "authoritative_source": {
                    "path": anchor.source.path,
                    "medium": anchor.source.medium.value,
                    "line_start": anchor.source.line_start,
                    "symbol": anchor.source.symbol,
                    "excerpt": anchor.source.excerpt,
                    "doc_version": anchor.source.doc_version,
                    "effective_date": anchor.source.effective_date,
                },
                "code_aliases": list(spec.code_aliases) if spec else [],
                "yaml_keys": list(spec.yaml_keys) if spec else [],
                "witness_values": witness_vals,
                "other_sources": other_sources,
                "conflicts": conflicts,
            }
        )

    return {
        "schema_version": "invariants.v1",
        "generated_at": report.generated_at,
        "engine_version": report.engine_version,
        "project_root": report.project_root,
        "canonical_invariants": canonical_entries,
        "findings_summary": {
            "total": report.stats.get("findings_total", 0),
            "critical": report.stats.get("critical", 0),
            "high": report.stats.get("high", 0),
            "medium": report.stats.get("medium", 0),
            "low": report.stats.get("low", 0),
        },
    }


def write_invariants_manifest(
    report: ScanReport,
    out_path: Path,
    registry: Optional[ConceptRegistry] = None,
) -> Path:
    manifest = build_invariants_manifest(report, registry=registry)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return out_path

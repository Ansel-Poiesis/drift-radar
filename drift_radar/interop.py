"""Cross-project `invariants.v1` additive contract exporter for CiteFlow, PR-Autopsy, and ToxiLLM interop (v3.0)."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Optional

from drift_radar.concepts import ConceptRegistry
from drift_radar.engine import _authority_sort_key
from drift_radar.models import AtomicInvariant, ScanReport
from drift_radar.redaction import redact_secrets, redact_structure


def build_invariants_manifest(
    report: ScanReport,
    registry: Optional[ConceptRegistry] = None,
) -> dict[str, Any]:
    """Build a backwards-compatible additive `invariants.v1` JSON manifest with conditions, intervals & coords."""
    reg = registry or ConceptRegistry.for_project(Path(report.project_root))
    policy_cfg = ConceptRegistry.load_project_policy(Path(report.project_root))

    by_concept: dict[tuple[str, str, tuple[str, ...]], list[AtomicInvariant]] = defaultdict(list)
    for inv in report.invariants:
        by_concept[(inv.concept_key, inv.scope, inv.condition_signature())].append(inv)

    findings_by_group: dict[tuple[str, str, tuple[str, ...]], list[dict[str, Any]]] = defaultdict(list)
    for f in report.findings:
        entry_f = {
            "finding_id": f.id,
            "conflict_type": f.conflict_type.value,
            "severity": f.severity.value,
            "left_location": f.left.source.location_label,
            "right_location": f.right.source.location_label,
            "witness_value": f.witness_value,
            "witness_summary": redact_secrets(f.witness_summary) if f.witness_summary else None,
            "refinement_relation": f.refinement_relation,
            "fingerprint": f.fingerprint,
        }
        left_k = (f.concept_key, f.left.scope, f.left.condition_signature())
        right_k = (f.concept_key, f.right.scope, f.right.condition_signature())
        findings_by_group[left_k].append(entry_f)
        if right_k != left_k:
            findings_by_group[right_k].append(entry_f)

    canonical_entries: list[dict[str, Any]] = []
    # Sort so global/unconditioned entries (len(cond_sig) == 0) appear cleanly alongside cohort-specific entries
    for (concept_key, scope, cond_sig), group in sorted(
        by_concept.items(),
        key=lambda item: (item[0][0], item[0][1], len(item[0][2]), item[0][2]),
    ):
        ranked = sorted(group, key=lambda x: x.source.path)
        ranked.sort(key=lambda x: _authority_sort_key(x, policy_cfg.authority), reverse=True)
        anchor = ranked[0]
        spec = reg.get(concept_key)

        conflicts = findings_by_group.get((concept_key, scope, cond_sig), [])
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
                "upper_value": inv.quantity.upper_value,
                "comparable_upper": inv.quantity.comparable_upper,
                "lower_inclusive": inv.quantity.lower_inclusive,
                "upper_inclusive": inv.quantity.upper_inclusive,
                "operator": inv.quantity.operator.value,
                "basis": inv.quantity.basis,
                "polarity": inv.quantity.polarity,
                "conditions": [c.model_dump() for c in inv.conditions],
                "condition_expr": inv.condition_expr,
                "canonical_coord": inv.source.canonical_coord,
            }
            for inv in ranked[1:]
        ]

        canonical_entries.append(
            {
                "concept_key": concept_key,
                "concept_label": anchor.concept_label,
                "scope": scope,
                "condition_signature": list(cond_sig),
                "dimension": anchor.quantity.dimension,
                "operator": anchor.quantity.operator.value,
                "value": anchor.quantity.value,
                "comparable_value": anchor.quantity.comparable_value,
                "upper_value": anchor.quantity.upper_value,
                "comparable_upper": anchor.quantity.comparable_upper,
                "lower_inclusive": anchor.quantity.lower_inclusive,
                "upper_inclusive": anchor.quantity.upper_inclusive,
                "canonical_unit": anchor.quantity.canonical_unit,
                "basis": anchor.quantity.basis or "default",
                "polarity": anchor.quantity.polarity or "neutral",
                "display": anchor.quantity.display_compact(),
                "conditions": [c.model_dump() for c in anchor.conditions],
                "condition_expr": anchor.condition_expr,
                "canonical_coord": anchor.source.canonical_coord,
                "authoritative_source": {
                    "path": anchor.source.path,
                    "medium": anchor.source.medium.value,
                    "line_start": anchor.source.line_start,
                    "symbol": anchor.source.symbol,
                    "excerpt": redact_secrets(anchor.source.excerpt),
                    "doc_version": anchor.source.doc_version,
                    "effective_date": anchor.source.effective_date,
                    "canonical_coord": anchor.source.canonical_coord,
                    "span": list(anchor.source.span) if anchor.source.span is not None else None,
                },
                "code_aliases": list(spec.code_aliases) if spec else [],
                "yaml_keys": list(spec.yaml_keys) if spec else [],
                "witness_values": witness_vals,
                "other_sources": other_sources,
                "conflicts": conflicts,
            }
        )

    return redact_structure(
        {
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
    )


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

"""OASIS SARIF 2.1.0 exporter with mandatory secret redaction for GitHub Code Scanning & enterprise CI (v3.0)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from drift_radar.models import ConflictType, ContradictionFinding, ScanReport, Severity
from drift_radar.redaction import redact_secrets, redact_structure

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

RULE_DEFINITIONS: dict[ConflictType, dict[str, Any]] = {
    ConflictType.VALUE_CONFLICT: {
        "id": "DRIFT001",
        "name": "CrossMediumValueConflict",
        "shortDescription": {"text": "跨介质业务数值阈值冲突"},
        "fullDescription": {
            "text": "同一业务概念在不同企业介质（代码、制度文档、Agent Prompt、报价表或 SQL 约束）中存在实质性数值或区间边界分歧。"
        },
        "defaultConfiguration": {"level": "error"},
    },
    ConflictType.POLARITY_CONFLICT: {
        "id": "DRIFT002",
        "name": "CrossMediumPolarityConflict",
        "shortDescription": {"text": "跨介质规则极性或时间方向对立"},
        "fullDescription": {
            "text": "同一业务概念在不同介质中出现允许/禁止黑白对立、提前/延后时间方向反转或上下界区间无交集。"
        },
        "defaultConfiguration": {"level": "error"},
    },
    ConflictType.UNIT_BASIS_CONFLICT: {
        "id": "DRIFT003",
        "name": "CrossMediumUnitOrBasisConflict",
        "shortDescription": {"text": "跨介质计量单位或含税口径冲突"},
        "fullDescription": {
            "text": "同一业务概念在工作日/自然日或含税/不含税口径上发生混用，导致表面一致但实际执行出现系统性偏差。"
        },
        "defaultConfiguration": {"level": "warning"},
    },
    ConflictType.VERSION_DRIFT: {
        "id": "DRIFT004",
        "name": "PolicyBaselineVersionDrift",
        "shortDescription": {"text": "下游介质声明的策略基线版本滞后"},
        "fullDescription": {
            "text": "代码、Prompt 或 SQL 约束声明的策略版本号低于最新制度文档版本，存在未同步的规则漂移风险。"
        },
        "defaultConfiguration": {"level": "warning"},
    },
    ConflictType.INVARIANT_VIOLATION: {
        "id": "DRIFT005",
        "name": "CrossConceptOrTierInvariantViolation",
        "shortDescription": {"text": "跨概念业务不变量或客户层级单调性违背"},
        "fullDescription": {
            "text": "Z3 SMT 证实跨概念关系断言（如自动审批上限 <= 单笔限额）或客户层级权益单调性（高付费层级反而不如普通层级）被打破。"
        },
        "defaultConfiguration": {"level": "error"},
    },
}


def _severity_to_sarif_level(sev: Severity) -> str:
    if sev in {Severity.CRITICAL, Severity.HIGH}:
        return "error"
    if sev == Severity.MEDIUM:
        return "warning"
    return "note"


def _finding_to_sarif_result(finding: ContradictionFinding) -> dict[str, Any]:
    rule_def = RULE_DEFINITIONS[finding.conflict_type]
    msg_parts = [finding.title, finding.summary]
    if finding.witness_summary:
        msg_parts.append(finding.witness_summary)

    # Point primary location to the drifting artifact (right) and relatedLocation to the anchor (left)
    primary = finding.right.source
    anchor = finding.left.source

    return {
        "ruleId": rule_def["id"],
        "level": _severity_to_sarif_level(finding.severity),
        "message": {"text": redact_secrets(" | ".join(msg_parts))},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": primary.path},
                    "region": {
                        "startLine": primary.line_start,
                        "endLine": primary.line_end,
                        "snippet": {"text": redact_secrets(primary.excerpt)},
                    },
                }
            }
        ],
        "relatedLocations": [
            {
                "id": 1,
                "message": {
                    "text": redact_secrets(
                        f"对照基线 ({anchor.medium.value}): {finding.left.quantity.display_compact()}"
                    )
                },
                "physicalLocation": {
                    "artifactLocation": {"uri": anchor.path},
                    "region": {
                        "startLine": anchor.line_start,
                        "endLine": anchor.line_end,
                        "snippet": {"text": redact_secrets(anchor.excerpt)},
                    },
                },
            }
        ],
        "properties": redact_structure(
            {
                "finding_id": finding.id,
                "concept_key": finding.concept_key,
                "severity": finding.severity.value,
                "conflict_type": finding.conflict_type.value,
                "witness_value": finding.witness_value,
                "witness_context": finding.witness_context,
                "smt_verified": finding.smt_verified,
                "solver_backend": finding.solver_backend,
                "disjoint": finding.interval_disjoint,
                "refinement_relation": finding.refinement_relation,
                "fingerprint": finding.fingerprint,
            }
        ),
    }


def build_sarif_report(report: ScanReport) -> dict[str, Any]:
    """Convert a ScanReport into a secret-redacted OASIS SARIF 2.1.0 dictionary."""
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "DriftRadar",
                        "version": report.engine_version,
                        "informationUri": "https://github.com/Ansel-Poiesis/drift-radar",
                        "rules": list(RULE_DEFINITIONS.values()),
                    }
                },
                "results": [_finding_to_sarif_result(f) for f in report.findings],
            }
        ],
    }


def write_sarif_report(report: ScanReport, out_path: Path) -> Path:
    sarif = build_sarif_report(report)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(sarif, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return out_path

"""DriftRadar — Cross-medium enterprise business invariant & self-contradiction compiler.

Uses PEP 562 lazy module exports so `drift-radar --help` / `doctor` / `trend` / `suppress`
never pay Z3 SMT or parser import latency until `DriftCompiler` is actually needed.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

__version__ = "2.3.0"

__all__ = [
    "__version__",
    "DriftCompiler",
    "ArtifactSource",
    "ArtifactSummary",
    "AtomicInvariant",
    "ConditionPredicate",
    "ConflictType",
    "ContradictionFinding",
    "MediumType",
    "NormalizedQuantity",
    "Operator",
    "PatchSuggestion",
    "ScanReport",
    "Severity",
]

_MODEL_EXPORTS = {
    "ArtifactSource",
    "ArtifactSummary",
    "AtomicInvariant",
    "ConditionPredicate",
    "ConflictType",
    "ContradictionFinding",
    "MediumType",
    "NormalizedQuantity",
    "Operator",
    "PatchSuggestion",
    "ScanReport",
    "Severity",
}

if TYPE_CHECKING:
    from drift_radar.engine import DriftCompiler
    from drift_radar.models import (
        ArtifactSource,
        ArtifactSummary,
        AtomicInvariant,
        ConditionPredicate,
        ConflictType,
        ContradictionFinding,
        MediumType,
        NormalizedQuantity,
        Operator,
        PatchSuggestion,
        ScanReport,
        Severity,
    )


def __getattr__(name: str) -> Any:
    if name == "DriftCompiler":
        from drift_radar.engine import DriftCompiler

        return DriftCompiler
    if name in _MODEL_EXPORTS:
        from drift_radar import models

        return getattr(models, name)
    raise AttributeError(f"module 'drift_radar' has no attribute {name!r}")

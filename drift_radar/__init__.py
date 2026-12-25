"""DriftRadar — Cross-medium enterprise business invariant & self-contradiction compiler."""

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

__version__ = "2.1.0"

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

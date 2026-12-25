"""Core Pydantic v2 data models for DriftRadar."""

from __future__ import annotations

from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class MediumType(str, Enum):
    """Supported enterprise artifact media."""

    CODE = "code"
    DOC = "doc"
    PROMPT = "prompt"
    TABLE = "table"


class Operator(str, Enum):
    """Normalized comparison or deontic operator."""

    LTE = "<="
    LT = "<"
    GTE = ">="
    GT = ">"
    EQ = "=="
    NEQ = "!="
    ALLOW = "allow"
    FORBID = "forbid"


class ConflictType(str, Enum):
    """Classification of cross-medium business contradictions."""

    VALUE_CONFLICT = "value_conflict"
    POLARITY_CONFLICT = "polarity_conflict"
    UNIT_BASIS_CONFLICT = "unit_basis_conflict"
    VERSION_DRIFT = "version_drift"


class Severity(str, Enum):
    """Impact severity ordered from highest to lowest."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
}


class ArtifactSource(BaseModel):
    """Compiler-grade physical and logical provenance for an extracted invariant."""

    path: str
    medium: MediumType
    line_start: int = Field(..., ge=1)
    line_end: int = Field(..., ge=1)
    symbol: Optional[str] = None
    excerpt: str
    doc_version: Optional[str] = None
    effective_date: Optional[str] = None

    @property
    def location_label(self) -> str:
        if self.line_end > self.line_start:
            return f"{self.path}:{self.line_start}-{self.line_end}"
        return f"{self.path}:{self.line_start}"


class NormalizedQuantity(BaseModel):
    """Unit-, basis-, and polarity-normalized value representation."""

    raw_value: str
    value: Optional[float] = None
    canonical_unit: str
    dimension: str
    comparable_value: Optional[float] = None
    basis: Optional[str] = None
    operator: Operator = Operator.EQ
    polarity: Optional[str] = None
    version_tuple: Optional[tuple[int, ...]] = None

    def display_compact(self) -> str:
        """Compact, unambiguous human-readable representation."""
        if self.dimension == "boolean":
            return "允许 (ALLOW)" if self.operator == Operator.ALLOW else "禁止 (FORBID)"
        if self.dimension == "version":
            if self.version_tuple:
                ver = ".".join(str(p) for p in self.version_tuple)
                return f"v{ver}"
            return self.raw_value

        op = self.operator.value
        val_str = self.raw_value
        if self.value is not None:
            if abs(self.value - round(self.value)) < 1e-9:
                num_str = f"{int(round(self.value)):,}"
            else:
                num_str = f"{self.value:,.2f}".rstrip("0").rstrip(".")

            unit_map = {
                "calendar_day": "自然日",
                "business_day": "工作日",
                "cny": "元 (CNY)",
                "percent": "%",
            }
            unit_label = unit_map.get(self.canonical_unit, self.canonical_unit)
            if unit_label == "%":
                val_str = f"{num_str}%"
            else:
                val_str = f"{num_str} {unit_label}"

        tags: list[str] = []
        if self.basis == "tax_inclusive":
            tags.append("含税")
        elif self.basis == "tax_exclusive":
            tags.append("不含税")
        if self.polarity == "before":
            tags.append("提前")
        elif self.polarity == "after":
            tags.append("延后")

        tag_suffix = f" [{', '.join(tags)}]" if tags else ""
        return f"{op} {val_str}{tag_suffix}"


class AtomicInvariant(BaseModel):
    """Unified intermediate representation (IR) of a single business rule assertion."""

    id: str = ""
    concept_key: str
    concept_label: str
    scope: str = "global"
    quantity: NormalizedQuantity
    source: ArtifactSource
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    extraction_method: str
    notes: Optional[str] = None


class PatchSuggestion(BaseModel):
    """Concrete, reviewable alignment edit proposal for a drifting artifact."""

    target_path: str
    line_start: int = Field(..., ge=1)
    medium: MediumType
    current_excerpt: str
    proposed_action: str
    suggested_value: str


class ContradictionFinding(BaseModel):
    """Detected cross-medium or intra-artifact business rule contradiction."""

    id: str
    conflict_type: ConflictType
    severity: Severity
    concept_key: str
    concept_label: str
    title: str
    summary: str
    impact: str
    left: AtomicInvariant
    right: AtomicInvariant
    canonical_reference: Optional[str] = None
    witness_value: Optional[float] = None
    witness_summary: Optional[str] = None
    interval_disjoint: bool = False
    patch_suggestions: list[PatchSuggestion] = Field(default_factory=list)


class ArtifactSummary(BaseModel):
    """Summary metadata for each scanned enterprise artifact."""

    path: str
    medium: MediumType
    invariant_count: int
    doc_version: Optional[str] = None
    effective_date: Optional[str] = None


class ScanReport(BaseModel):
    """Top-level report returned by DriftCompiler and consumed by reporters."""

    project_root: str
    generated_at: str
    engine_version: str = "1.0.0"
    artifacts: list[ArtifactSummary] = Field(default_factory=list)
    invariants: list[AtomicInvariant] = Field(default_factory=list)
    findings: list[ContradictionFinding] = Field(default_factory=list)
    stats: dict[str, int] = Field(default_factory=dict)

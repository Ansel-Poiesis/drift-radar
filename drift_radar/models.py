"""Core Pydantic v2 data models for DriftRadar v2.0."""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional, Union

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
    BETWEEN = "between"
    ALLOW = "allow"
    FORBID = "forbid"


class ConflictType(str, Enum):
    """Classification of cross-medium business contradictions."""

    VALUE_CONFLICT = "value_conflict"
    POLARITY_CONFLICT = "polarity_conflict"
    UNIT_BASIS_CONFLICT = "unit_basis_conflict"
    VERSION_DRIFT = "version_drift"
    INVARIANT_VIOLATION = "invariant_violation"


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


class ConditionPredicate(BaseModel):
    """Structured applicability predicate scoping when a business invariant holds."""

    var: str
    op: str = "=="  # == | != | <= | < | >= | > | in | not_in
    value: Union[str, float, int, bool, list[str]]

    def display(self) -> str:
        if isinstance(self.value, list):
            joined = ",".join(str(v) for v in self.value)
            return f"{self.var} {self.op} [{joined}]"
        if isinstance(self.value, bool):
            return f"{self.var}={str(self.value).lower()}"
        if isinstance(self.value, float) and abs(self.value - round(self.value)) < 1e-9:
            return f"{self.var}{self.op}{int(round(self.value))}"
        return f"{self.var}{self.op}{self.value}"

    def canonical_key(self) -> tuple[str, str, str]:
        if isinstance(self.value, list):
            val_repr = ",".join(sorted(str(v).lower() for v in self.value))
        else:
            val_repr = str(self.value).lower()
        return (self.var.lower(), self.op, val_repr)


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
    last_author: Optional[str] = None
    last_commit: Optional[str] = None
    last_modified_date: Optional[str] = None
    stale_days: Optional[int] = None
    span: Optional[tuple[int, int]] = None
    canonical_coord: Optional[str] = None

    @property
    def location_label(self) -> str:
        if self.line_end > self.line_start:
            return f"{self.path}:{self.line_start}-{self.line_end}"
        return f"{self.path}:{self.line_start}"


class NormalizedQuantity(BaseModel):
    """Unit-, basis-, and polarity-normalized value representation."""

    raw_value: str
    value: Optional[float] = None
    upper_value: Optional[float] = None
    canonical_unit: str
    dimension: str
    comparable_value: Optional[float] = None
    comparable_upper: Optional[float] = None
    lower_inclusive: bool = True
    upper_inclusive: bool = True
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

        def _fmt_num(n: float) -> str:
            if abs(n - round(n)) < 1e-9:
                return f"{int(round(n)):,}"
            if self.dimension == "duration":
                return f"{n:,.6f}".rstrip("0").rstrip(".")
            return f"{n:,.2f}".rstrip("0").rstrip(".")

        unit_map = {
            "calendar_day": "自然日",
            "business_day": "工作日",
            "minute": "分钟",
            "second": "秒",
            "cny": "元 (CNY)",
            "usd": "USD",
            "eur": "EUR",
            "gbp": "GBP",
            "hkd": "HKD",
            "jpy": "JPY",
            "percent": "%",
            "bps": "bps",
            "req_per_sec": "req/s",
            "req_per_min": "req/min",
            "byte": "B",
            "kb": "KB",
            "mb": "MB",
            "gb": "GB",
            "kib": "KiB",
            "mib": "MiB",
            "gib": "GiB",
            "count": "次",
            "score": "",
            "ratio": "",
        }
        unit_label = unit_map.get(self.canonical_unit, self.canonical_unit)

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

        if self.operator == Operator.BETWEEN and self.value is not None and self.upper_value is not None:
            lo_s = _fmt_num(self.value)
            hi_s = _fmt_num(self.upper_value)
            lb = "[" if self.lower_inclusive else "("
            rb = "]" if self.upper_inclusive else ")"
            if unit_label == "%":
                return f"{lb}{lo_s}% ~ {hi_s}%{rb}{tag_suffix}"
            if unit_label:
                return f"{lb}{lo_s} ~ {hi_s}{rb} {unit_label}{tag_suffix}"
            return f"{lb}{lo_s} ~ {hi_s}{rb}{tag_suffix}"

        op = self.operator.value
        val_str = self.raw_value
        if self.value is not None:
            value = self.value
            if self.canonical_unit == "calendar_day" and 0 < value < 1:
                value *= 24
                unit_label = "小时"
            num_str = _fmt_num(value)
            if unit_label == "%":
                val_str = f"{num_str}%"
            elif unit_label:
                val_str = f"{num_str} {unit_label}"
            else:
                val_str = num_str

        return f"{op} {val_str}{tag_suffix}"


class AtomicInvariant(BaseModel):
    """Unified intermediate representation (IR) of a single business rule assertion."""

    id: str = ""
    concept_key: str
    concept_label: str
    scope: str = "global"
    conditions: list[ConditionPredicate] = Field(default_factory=list)
    condition_expr: Optional[dict[str, Any]] = None
    quantity: NormalizedQuantity
    source: ArtifactSource
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    extraction_method: str
    notes: Optional[str] = None

    def condition_signature(self) -> tuple[tuple[str, str, str], ...]:
        """Deterministic canonical signature of applicability conditions."""
        return tuple(sorted(c.canonical_key() for c in self.conditions))

    def condition_display(self) -> str:
        if not self.conditions:
            return ""
        return " ∧ ".join(c.display() for c in self.conditions)


class PatchSuggestion(BaseModel):
    """Concrete, reviewable alignment edit proposal for a drifting artifact."""

    target_path: str
    line_start: int = Field(..., ge=1)
    medium: MediumType
    current_excerpt: str
    proposed_action: str
    suggested_value: str
    replacement_line: Optional[str] = None
    unified_diff: Optional[str] = None
    auto_applicable: bool = False
    anchor_path: Optional[str] = None
    anchor_digest: Optional[str] = None
    span: Optional[tuple[int, int]] = None
    verification_status: Optional[str] = None
    verification_detail: Optional[str] = None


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
    witness_context: dict[str, Any] = Field(default_factory=dict)
    interval_disjoint: bool = False
    smt_verified: bool = False
    solver_backend: str = "interval"
    refinement_relation: Optional[str] = None
    fingerprint: Optional[str] = None
    unified_diff: Optional[str] = None
    patch_suggestions: list[PatchSuggestion] = Field(default_factory=list)


class ArtifactSummary(BaseModel):
    """Summary metadata for each scanned enterprise artifact."""

    path: str
    medium: MediumType
    invariant_count: int
    doc_version: Optional[str] = None
    effective_date: Optional[str] = None
    last_author: Optional[str] = None
    last_commit: Optional[str] = None
    last_modified_date: Optional[str] = None
    stale_days: Optional[int] = None
    span: Optional[tuple[int, int]] = None
    canonical_coord: Optional[str] = None


class ScanReport(BaseModel):
    """Top-level report returned by DriftCompiler and consumed by reporters."""

    project_root: str
    generated_at: str
    engine_version: str = "3.0.0"
    artifacts: list[ArtifactSummary] = Field(default_factory=list)
    invariants: list[AtomicInvariant] = Field(default_factory=list)
    findings: list[ContradictionFinding] = Field(default_factory=list)
    suppressed_findings: list[dict[str, Any]] = Field(default_factory=list)
    expired_suppressions: list[dict[str, Any]] = Field(default_factory=list)
    deadlocks: list[dict[str, Any]] = Field(default_factory=list)
    concept_clusters: list[dict[str, Any]] = Field(default_factory=list)
    ratchet_summary: Optional[dict[str, Any]] = None
    warnings: list[str] = Field(default_factory=list)
    stats: dict[str, int] = Field(default_factory=dict)

"""Neuro-symbolic zero-config LLM concept discovery layer.

Design boundary:
- The LLM ONLY proposes candidate `(concept_key, label, dimension, raw_value, unit, operator, basis, line_start)`
  items from unfamiliar clauses not yet covered by built-in or `.driftradar.yaml` rules.
- All unit conversions, basis checks, interval intersections, witness generation, and contradiction verdicts
  remain 100% deterministic inside `normalizer.py`, `solver.py`, and `engine.py`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, Optional, Protocol

from drift_radar.extractors.base import rel_posix_path
from drift_radar.models import ArtifactSource, AtomicInvariant, MediumType, Operator
from drift_radar.normalizer import (
    normalize_boolean,
    normalize_currency,
    normalize_duration,
    normalize_operator,
    normalize_rate,
    normalize_version,
)


class SemanticDiscoverer(Protocol):
    """Protocol for pluggable LLM/semantic candidate extractors."""

    def propose_candidates(
        self,
        *,
        rel_path: str,
        medium: MediumType,
        content: str,
        existing_concepts: list[str],
    ) -> list[dict[str, Any]]:
        """Return raw JSON candidate invariant proposals for deterministic normalization."""


DISCOVERY_SYSTEM_PROMPT = (
    "You are a precision business-rule extractor. Read the artifact and extract ONLY concrete, "
    "enforceable enterprise invariants (thresholds, fees, windows, allow/forbid switches, SLA targets) "
    "that are NOT already captured by existing_concepts. Output strict JSON: "
    '{"candidates": [{"concept_key": "domain.rule_name", "concept_label": "中文规则名", '
    '"dimension": "duration|currency|rate|boolean|version", "operator": "<=|>=|<|>|==|allow|forbid", '
    '"raw_value": "value", "unit": "天|工作日|元|万元|%", "basis": "tax_inclusive|tax_exclusive|calendar|business_day|before|after|null", '
    '"line_start": 1, "symbol": "section_or_var", "excerpt": "verbatim source line"}]}. '
    "Never invent values or extrapolate missing rules."
)


class OpenAISemanticDiscoverer:
    """OpenAI-compatible semantic concept discoverer (supports custom base_url / DeepSeek / local vLLM)."""

    def __init__(
        self,
        *,
        model: Optional[str] = None,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        transport_fn: Optional[Callable[[str, str], str]] = None,
    ) -> None:
        self.model = model or os.getenv("DRIFT_RADAR_LLM_MODEL", "deepseek-chat")
        self.api_key = api_key or os.getenv("DRIFT_RADAR_API_KEY") or os.getenv("OPENAI_API_KEY")
        self.base_url = base_url or os.getenv("DRIFT_RADAR_BASE_URL") or os.getenv("OPENAI_BASE_URL")
        self._transport_fn = transport_fn

    def propose_candidates(
        self,
        *,
        rel_path: str,
        medium: MediumType,
        content: str,
        existing_concepts: list[str],
    ) -> list[dict[str, Any]]:
        user_payload = json.dumps(
            {
                "path": rel_path,
                "medium": medium.value,
                "existing_concepts": existing_concepts,
                "numbered_lines": [
                    f"{i}: {line}" for i, line in enumerate(content.splitlines()[:250], start=1)
                ],
            },
            ensure_ascii=False,
        )

        if self._transport_fn is not None:
            raw_text = self._transport_fn(DISCOVERY_SYSTEM_PROMPT, user_payload)
        else:
            if not self.api_key:
                raise RuntimeError(
                    "启用 --discover-llm 需要设置 DRIFT_RADAR_API_KEY 或 OPENAI_API_KEY 环境变量。"
                )
            from openai import OpenAI

            client = OpenAI(api_key=self.api_key, base_url=self.base_url)
            resp = client.chat.completions.create(
                model=self.model,
                temperature=0.0,
                response_format={"type": "json_object"},
                messages=[
                    {"role": "system", "content": DISCOVERY_SYSTEM_PROMPT},
                    {"role": "user", "content": user_payload},
                ],
            )
            raw_text = resp.choices[0].message.content or "{}"

        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError:
            return []
        candidates = parsed.get("candidates", [])
        return candidates if isinstance(candidates, list) else []


def materialize_discovered_invariants(
    candidates: list[dict[str, Any]],
    *,
    path: Path,
    root_dir: Path,
    medium: MediumType,
    existing_keys_in_file: set[str],
) -> list[AtomicInvariant]:
    """Validate and deterministically normalize raw LLM proposals into AtomicInvariant IR."""
    lines = path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    rel_path = rel_posix_path(path, root_dir)
    out: list[AtomicInvariant] = []

    for item in candidates:
        if not isinstance(item, dict):
            continue
        concept_key = str(item.get("concept_key", "")).strip()
        if not concept_key or concept_key in existing_keys_in_file:
            continue
        dimension = str(item.get("dimension", "")).strip().lower()
        if dimension not in {"duration", "currency", "rate", "boolean", "version"}:
            continue

        line_start = max(1, min(int(item.get("line_start", 1) or 1), max(len(lines), 1)))
        excerpt = str(item.get("excerpt") or (lines[line_start - 1] if lines else "")).strip()[:240]
        raw_val = item.get("raw_value", "")
        unit = str(item.get("unit", "") or "")
        basis_raw = item.get("basis")
        basis = str(basis_raw).strip() if basis_raw not in (None, "", "null") else None
        op = normalize_operator(str(item.get("operator", "==")), default=Operator.EQ)

        qty = None
        try:
            if dimension == "duration":
                qty = normalize_duration(
                    raw_val,
                    unit or "天",
                    operator=op,
                    context_text=excerpt,
                    explicit_basis=basis,
                    raw_value=f"{raw_val} {unit}".strip(),
                )
            elif dimension == "currency":
                qty = normalize_currency(
                    raw_val,
                    unit or "元",
                    operator=op,
                    context_text=excerpt,
                    explicit_basis=basis,
                    raw_value=f"{raw_val} {unit}".strip(),
                )
            elif dimension == "rate":
                qty = normalize_rate(
                    raw_val,
                    unit,
                    operator=op,
                    context_text=excerpt,
                    explicit_basis=basis,
                    raw_value=f"{raw_val}{unit}".strip(),
                )
            elif dimension == "boolean":
                qty = normalize_boolean(
                    raw_val if isinstance(raw_val, bool) else str(raw_val),
                    context_text=excerpt,
                )
            elif dimension == "version":
                qty = normalize_version(str(raw_val))
        except (ValueError, TypeError):
            qty = None

        if qty is None:
            continue

        existing_keys_in_file.add(concept_key)
        out.append(
            AtomicInvariant(
                concept_key=concept_key,
                concept_label=str(item.get("concept_label") or concept_key),
                quantity=qty,
                source=ArtifactSource(
                    path=rel_path,
                    medium=medium,
                    line_start=line_start,
                    line_end=line_start,
                    symbol=str(item.get("symbol") or "llm_discovered"),
                    excerpt=excerpt,
                ),
                confidence=0.82,
                extraction_method="llm_semantic_discovery",
                notes="神经符号模式：语义由 LLM 发现，量纲与冲突由确定性引擎核验",
            )
        )

    return out

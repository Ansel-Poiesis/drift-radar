"""Agent System Prompt & Tool Schema extractor for YAML and JSON definitions."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Optional

import yaml

from drift_radar.concepts import ConceptRegistry, ConceptSpec
from drift_radar.conditions import deduplicate_conditions, extract_text_conditions
from drift_radar.extractors.base import BaseExtractor, rel_posix_path
from drift_radar.extractors.ts_js import _camel_to_snake, _parse_literal
from drift_radar.models import ArtifactSource, AtomicInvariant, ConditionPredicate, MediumType, NormalizedQuantity, Operator
from drift_radar.normalizer import (
    extract_quantity_from_clause,
    infer_unit_from_identifier,
    normalize_boolean,
    normalize_currency,
    normalize_duration,
    normalize_rate,
    normalize_version,
)

SCHEMA_BOUND_OPS: dict[str, Operator] = {
    "maximum": Operator.LTE,
    "exclusiveMaximum": Operator.LT,
    "minimum": Operator.GTE,
    "exclusiveMinimum": Operator.GT,
}

TEXT_RULE_KEYS = {
    "system_prompt",
    "prompt",
    "instructions",
    "rules",
    "guardrails",
    "policy_rules",
    "guidelines",
}

CONFIG_FILENAME_HINTS = (
    "application",
    "config",
    "settings",
    "values",
    "helm",
    "configmap",
    "k8s",
    "deployment",
    "service",
    "billing",
)

PROMPT_FILENAME_HINTS = (
    "prompt",
    "agent",
    "assistant",
    "bot",
    "persona",
    "llm",
    "copilot",
    "guardrail",
)


def _infer_yaml_json_medium(path: Path, raw_text: str) -> MediumType:
    """Distinguish Agent Prompts (`PROMPT`) from Spring/Helm/K8s app configs (`CODE`)."""
    fname = path.name.lower()
    if any(h in fname for h in PROMPT_FILENAME_HINTS):
        return MediumType.PROMPT
    lowered = raw_text.lower()
    if any(re.search(rf'(?:^|\n)\s*["\']?{re.escape(k)}["\']?\s*:', lowered) for k in TEXT_RULE_KEYS):
        return MediumType.PROMPT
    if re.search(r'(?:^|\n)\s*["\']?kind["\']?\s*:\s*["\']?configmap\b', lowered):
        return MediumType.CODE
    if any(h in fname for h in CONFIG_FILENAME_HINTS):
        return MediumType.CODE
    return MediumType.PROMPT


def _prefix_conditions(path_parts: list[str]) -> list[ConditionPredicate]:
    if not path_parts:
        return []
    joined = " ".join(p.replace("_", " ").replace("-", " ") for p in path_parts)
    return deduplicate_conditions(extract_text_conditions(joined))


class PromptRulesExtractor(BaseExtractor):
    """Extract business invariants from YAML/JSON agent prompts, rules, and tool parameter schemas."""

    medium = MediumType.PROMPT
    supported_extensions = (".yaml", ".yml", ".json")

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        raw_text = path.read_text(encoding="utf-8-sig")
        raw_lines = raw_text.splitlines()
        rel_path = rel_posix_path(path, root_dir)
        file_medium = _infer_yaml_json_medium(path, raw_text)

        if path.suffix.lower() == ".json":
            return self._extract_json(raw_text, raw_lines, rel_path, registry, file_medium)
        return self._extract_yaml(raw_text, raw_lines, rel_path, registry, file_medium)

    def _extract_yaml(
        self,
        raw_text: str,
        raw_lines: list[str],
        rel_path: str,
        registry: ConceptRegistry,
        file_medium: MediumType = MediumType.PROMPT,
    ) -> list[AtomicInvariant]:
        try:
            root_node = yaml.compose(raw_text)
        except yaml.YAMLError:
            return []
        if root_node is None:
            return []

        doc_version: Optional[str] = None
        effective_date: Optional[str] = None
        invariants: list[AtomicInvariant] = []

        # Extract top-level metadata first
        if isinstance(root_node, yaml.MappingNode):
            for k_node, v_node in root_node.value:
                k = str(k_node.value).strip()
                if isinstance(v_node, yaml.ScalarNode):
                    val = str(v_node.value).strip()
                    if k.lower() in {"policy_version", "rules_version"}:
                        doc_version = val
                    elif k.lower() in {"effective_date", "policy_effective_date"}:
                        effective_date = val

        def _excerpt(line_no: int) -> str:
            if 1 <= line_no <= len(raw_lines):
                return raw_lines[line_no - 1].strip()[:240]
            return ""

        def _find_clause_line(clause: str, start_hint: int) -> int:
            needle = clause.strip()
            if not needle:
                return max(1, start_hint)
            short = needle[:28]
            for idx in range(max(0, start_hint - 1), len(raw_lines)):
                if short in raw_lines[idx]:
                    return idx + 1
            return max(1, start_hint)

        def _build_schema_quantity(
            spec: ConceptSpec,
            prop_name: str,
            raw_val: Any,
            op: Operator,
            context: str,
        ) -> Optional[NormalizedQuantity]:
            if spec.dimension == "boolean":
                return normalize_boolean(raw_val, context_text=context)
            if spec.dimension == "version":
                return normalize_version(str(raw_val))
            try:
                num = float(raw_val)
            except (TypeError, ValueError):
                return None
            if spec.dimension == "duration":
                unit = infer_unit_from_identifier(prop_name, context, "duration")
                return normalize_duration(num, unit, operator=op, context_text=context, raw_value=f"{raw_val} ({prop_name})")
            if spec.dimension == "currency":
                unit = infer_unit_from_identifier(prop_name, context, "currency")
                return normalize_currency(num, unit, operator=op, context_text=context, raw_value=f"{raw_val} ({prop_name})")
            if spec.dimension == "rate":
                return normalize_rate(num, "", operator=op, context_text=context, raw_value=str(raw_val))
            if spec.dimension == "count":
                return NormalizedQuantity(
                    raw_value=f"{raw_val} ({prop_name})",
                    value=num,
                    canonical_unit="count",
                    dimension="count",
                    comparable_value=num,
                    operator=op,
                )
            return None

        def _extract_text_block(text: str, start_line: int, symbol_path: str) -> None:
            for raw_sub in text.splitlines():
                stripped = raw_sub.strip().lstrip("-*• ").strip()
                if not stripped:
                    continue
                clauses = [c.strip() for c in re.split(r"[；;]", stripped) if c.strip()]
                line_no = _find_clause_line(stripped, start_line)
                for clause in clauses:
                    clause_conds = extract_text_conditions(clause)
                    for spec in registry.rank_text_clauses(clause, exclude_version=True):
                        qty = extract_quantity_from_clause(clause, spec.dimension, spec.default_operator)
                        if qty is None:
                            continue
                        invariants.append(
                            AtomicInvariant(
                                concept_key=spec.key,
                                concept_label=spec.label,
                                conditions=list(clause_conds),
                                quantity=qty,
                                source=ArtifactSource(
                                    path=rel_path,
                                    medium=MediumType.PROMPT,
                                    line_start=line_no,
                                    line_end=line_no,
                                    symbol=symbol_path,
                                    excerpt=stripped[:240],
                                    doc_version=doc_version,
                                    effective_date=effective_date,
                                ),
                                extraction_method="yaml_prompt_text",
                                confidence=0.95,
                            )
                        )
                        break

        def _walk(node: yaml.Node, path_parts: list[str]) -> None:
            if isinstance(node, yaml.MappingNode):
                kv_pairs = [(str(k.value), k, v) for k, v in node.value]
                kv_dict = {k: v for k, _, v in kv_pairs}

                # Check if this mapping is a JSON-Schema property node with numeric bounds
                prop_key = path_parts[-1] if path_parts else ""
                desc_node = kv_dict.get("description")
                desc_text = str(desc_node.value) if isinstance(desc_node, yaml.ScalarNode) else ""

                for bound_key, bound_op in SCHEMA_BOUND_OPS.items():
                    if bound_key in kv_dict and isinstance(kv_dict[bound_key], yaml.ScalarNode):
                        b_node = kv_dict[bound_key]
                        spec = registry.match_yaml_key(prop_key) or (
                            registry.match_text_clause(desc_text, exclude_version=True) if desc_text else None
                        )
                        if spec is not None:
                            line_no = b_node.start_mark.line + 1
                            qty = _build_schema_quantity(
                                spec,
                                prop_key,
                                b_node.value,
                                bound_op,
                                f"{prop_key} {desc_text}",
                            )
                            if qty:
                                invariants.append(
                                    AtomicInvariant(
                                        concept_key=spec.key,
                                        concept_label=spec.label,
                                        quantity=qty,
                                        source=ArtifactSource(
                                            path=rel_path,
                                            medium=MediumType.PROMPT,
                                            line_start=line_no,
                                            line_end=line_no,
                                            symbol=".".join(path_parts + [bound_key]),
                                            excerpt=f"{prop_key}.{bound_key}: {b_node.value} ({desc_text})".strip(),
                                            doc_version=doc_version,
                                            effective_date=effective_date,
                                        ),
                                        extraction_method="yaml_tool_schema",
                                    )
                                )

                for key, k_node, v_node in kv_pairs:
                    child_path = path_parts + [key]
                    symbol = ".".join(child_path)

                    if isinstance(v_node, yaml.ScalarNode):
                        line_no = k_node.start_mark.line + 1
                        if key.lower() in TEXT_RULE_KEYS:
                            _extract_text_block(str(v_node.value), v_node.start_mark.line + 1, symbol)
                            continue

                        spec = registry.match_yaml_key(key) or registry.match_code_identifier(
                            _camel_to_snake(key.replace("-", "_"))
                        )
                        if spec is not None:
                            val_py = yaml.safe_load(v_node.value)
                            # Support K8s ConfigMap stringified scalars (e.g. MAX_REFUND_WINDOW_DAYS: "14")
                            if isinstance(val_py, str) and spec.dimension not in {"version", "boolean"}:
                                parsed_lit = _parse_literal(val_py)
                                if parsed_lit is not None:
                                    val_py = parsed_lit
                            qty = _build_schema_quantity(
                                spec,
                                key,
                                val_py,
                                spec.default_operator,
                                _excerpt(line_no),
                            )
                            if qty:
                                invariants.append(
                                    AtomicInvariant(
                                        concept_key=spec.key,
                                        concept_label=spec.label,
                                        conditions=_prefix_conditions(path_parts),
                                        quantity=qty,
                                        source=ArtifactSource(
                                            path=rel_path,
                                            medium=file_medium,
                                            line_start=line_no,
                                            line_end=line_no,
                                            symbol=symbol,
                                            excerpt=_excerpt(line_no),
                                            doc_version=doc_version,
                                            effective_date=effective_date,
                                        ),
                                        extraction_method="yaml_config" if file_medium == MediumType.CODE else "yaml_scalar",
                                    )
                                )
                    elif isinstance(v_node, yaml.SequenceNode):
                        if key.lower() in TEXT_RULE_KEYS:
                            for idx, item in enumerate(v_node.value):
                                if isinstance(item, yaml.ScalarNode):
                                    _extract_text_block(
                                        str(item.value),
                                        item.start_mark.line + 1,
                                        f"{symbol}[{idx}]",
                                    )
                                else:
                                    _walk(item, child_path + [str(idx)])
                        else:
                            for idx, item in enumerate(v_node.value):
                                item_label = str(idx)
                                if isinstance(item, yaml.MappingNode):
                                    for ik, iv in item.value:
                                        if str(ik.value) == "name" and isinstance(iv, yaml.ScalarNode):
                                            item_label = str(iv.value)
                                            break
                                _walk(item, child_path + [item_label])
                    else:
                        _walk(v_node, child_path)
            elif isinstance(node, yaml.SequenceNode):
                for idx, item in enumerate(node.value):
                    _walk(item, path_parts + [str(idx)])

        _walk(root_node, [])
        return invariants

    def _extract_json(
        self,
        raw_text: str,
        raw_lines: list[str],
        rel_path: str,
        registry: ConceptRegistry,
        file_medium: MediumType = MediumType.PROMPT,
    ) -> list[AtomicInvariant]:
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError:
            return []

        doc_version: Optional[str] = None
        effective_date: Optional[str] = None
        if isinstance(data, dict):
            if isinstance(data.get("policy_version"), str):
                doc_version = data["policy_version"].strip()
            if isinstance(data.get("effective_date"), str):
                effective_date = data["effective_date"].strip()

        def _locate_line(needle: str) -> int:
            for idx, line in enumerate(raw_lines, start=1):
                if needle in line:
                    return idx
            return 1

        invariants: list[AtomicInvariant] = []

        def _walk_obj(obj: Any, path_parts: list[str]) -> None:
            if isinstance(obj, dict):
                prop_key = path_parts[-1] if path_parts else ""
                desc = str(obj.get("description", ""))
                for bound_key, bound_op in SCHEMA_BOUND_OPS.items():
                    if bound_key in obj and isinstance(obj[bound_key], (int, float)):
                        spec = registry.match_yaml_key(prop_key) or (
                            registry.match_text_clause(desc, exclude_version=True) if desc else None
                        )
                        if spec:
                            val = obj[bound_key]
                            line_no = _locate_line(f'"{bound_key}"')
                            qty = _normalize_json_scalar(spec, prop_key, val, bound_op, f"{prop_key} {desc}")
                            if qty:
                                invariants.append(
                                    AtomicInvariant(
                                        concept_key=spec.key,
                                        concept_label=spec.label,
                                        quantity=qty,
                                        source=ArtifactSource(
                                            path=rel_path,
                                            medium=MediumType.PROMPT,
                                            line_start=line_no,
                                            line_end=line_no,
                                            symbol=".".join(path_parts + [bound_key]),
                                            excerpt=f"{prop_key}.{bound_key}: {val}",
                                            doc_version=doc_version,
                                            effective_date=effective_date,
                                        ),
                                        extraction_method="json_tool_schema",
                                    )
                                )
                for k, v in obj.items():
                    if isinstance(v, str) and k.lower() in TEXT_RULE_KEYS:
                        for clause in [c.strip() for c in re.split(r"[\n；;]", v) if c.strip()]:
                            spec = registry.match_text_clause(clause, exclude_version=True)
                            if not spec:
                                continue
                            qty = extract_quantity_from_clause(clause, spec.dimension, spec.default_operator)
                            if qty:
                                line_no = _locate_line(clause[:20])
                                invariants.append(
                                    AtomicInvariant(
                                        concept_key=spec.key,
                                        concept_label=spec.label,
                                        conditions=extract_text_conditions(clause),
                                        quantity=qty,
                                        source=ArtifactSource(
                                            path=rel_path,
                                            medium=MediumType.PROMPT,
                                            line_start=line_no,
                                            line_end=line_no,
                                            symbol=".".join(path_parts + [k]),
                                            excerpt=clause[:240],
                                            doc_version=doc_version,
                                            effective_date=effective_date,
                                        ),
                                        extraction_method="json_prompt_text",
                                    )
                                )
                    elif not isinstance(v, (dict, list)):
                        spec = registry.match_yaml_key(k) or registry.match_code_identifier(
                            _camel_to_snake(k.replace("-", "_"))
                        )
                        if spec:
                            val_use = v
                            if isinstance(v, str) and spec.dimension not in {"version", "boolean"}:
                                parsed_lit = _parse_literal(v)
                                if parsed_lit is not None:
                                    val_use = parsed_lit
                            qty = _normalize_json_scalar(spec, k, val_use, spec.default_operator, f"{k}: {v}")
                            if qty:
                                line_no = _locate_line(f'"{k}"')
                                invariants.append(
                                    AtomicInvariant(
                                        concept_key=spec.key,
                                        concept_label=spec.label,
                                        conditions=_prefix_conditions(path_parts),
                                        quantity=qty,
                                        source=ArtifactSource(
                                            path=rel_path,
                                            medium=file_medium,
                                            line_start=line_no,
                                            line_end=line_no,
                                            symbol=".".join(path_parts + [k]),
                                            excerpt=f"{k}: {v}",
                                            doc_version=doc_version,
                                            effective_date=effective_date,
                                        ),
                                        extraction_method="json_config" if file_medium == MediumType.CODE else "json_scalar",
                                    )
                                )
                    else:
                        _walk_obj(v, path_parts + [k])
            elif isinstance(obj, list):
                for idx, item in enumerate(obj):
                    _walk_obj(item, path_parts + [str(idx)])

        _walk_obj(data, [])
        return invariants


def _normalize_json_scalar(
    spec: ConceptSpec,
    key: str,
    val: Any,
    op: Operator,
    context: str,
) -> Optional[NormalizedQuantity]:
    if spec.dimension == "version":
        return normalize_version(str(val))
    if spec.dimension == "boolean":
        return normalize_boolean(val, context_text=context)
    if not isinstance(val, (int, float)) or isinstance(val, bool):
        return None
    if spec.dimension == "duration":
        unit = infer_unit_from_identifier(key, context, "duration")
        return normalize_duration(val, unit, operator=op, context_text=context, raw_value=f"{val} ({key})")
    if spec.dimension == "currency":
        unit = infer_unit_from_identifier(key, context, "currency")
        return normalize_currency(val, unit, operator=op, context_text=context, raw_value=f"{val} ({key})")
    if spec.dimension == "rate":
        return normalize_rate(val, "", operator=op, context_text=context, raw_value=str(val))
    if spec.dimension == "count":
        return NormalizedQuantity(
            raw_value=f"{val} ({key})",
            value=float(val),
            canonical_unit="count",
            dimension="count",
            comparable_value=float(val),
            operator=op,
        )
    return None

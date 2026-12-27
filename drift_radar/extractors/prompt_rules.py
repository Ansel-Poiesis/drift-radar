"""Agent System Prompt & Tool Schema / App Config extractor for YAML and JSON definitions.

v3.0 upgrades:
  - YAML `<<: *base` anchor merge & child-override semantics (eliminates same-file FP).
  - Shell/Spring `${VAR:-default}` & `${VAR:default}` placeholder default extraction.
  - Exact JSON line/span mapping via `parse_json_with_spans` (replacing first-match `_locate_line`).
  - P0-2 secret key skipping and excerpt redaction (`is_sensitive_key`, `redact_secrets`).
  - Support for `throughput`, `data_size`, `bps`/`‰`, dual-bound schema intervals, and `condition_expr`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Optional

import yaml

from drift_radar.concepts import ConceptRegistry, ConceptSpec
from drift_radar.conditions import (
    deduplicate_conditions,
    extract_text_conditions,
    predicates_to_expr,
)
from drift_radar.extractors.base import BaseExtractor, JsonSpanNode, parse_json_with_spans, rel_posix_path
from drift_radar.extractors.ts_js import _camel_to_snake, _parse_literal
from drift_radar.models import (
    ArtifactSource,
    AtomicInvariant,
    ConditionPredicate,
    MediumType,
    NormalizedQuantity,
    Operator,
)
from drift_radar.normalizer import (
    extract_quantity_from_clause,
    infer_unit_from_identifier,
    make_interval_quantity,
    normalize_boolean,
    normalize_currency,
    normalize_data_size,
    normalize_duration,
    normalize_rate,
    normalize_throughput,
    normalize_version,
)
from drift_radar.redaction import is_sensitive_key, redact_secrets
from drift_radar.symbol_table import parse_env_placeholder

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

_ANCHOR_TEMPLATE_NAMES = {"defaults", "default", "base", "common", "template", "templates"}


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


def _collect_merged_anchor_ids(node: yaml.Node, out: set[int], visited: set[int]) -> None:
    if id(node) in visited:
        return
    visited.add(id(node))
    if isinstance(node, yaml.MappingNode):
        for k_node, v_node in node.value:
            if isinstance(k_node, yaml.ScalarNode) and str(k_node.value) == "<<":
                if isinstance(v_node, yaml.MappingNode):
                    out.add(id(v_node))
                elif isinstance(v_node, yaml.SequenceNode):
                    for item in v_node.value:
                        if isinstance(item, yaml.MappingNode):
                            out.add(id(item))
            _collect_merged_anchor_ids(v_node, out, visited)
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            _collect_merged_anchor_ids(item, out, visited)


def _flatten_yaml_mapping(
    node: yaml.MappingNode,
    seen_ids: frozenset[int] = frozenset(),
) -> list[tuple[str, yaml.ScalarNode, yaml.Node]]:
    """Expand YAML `<<: *base` merge keys while strictly letting child keys override inherited keys."""
    if id(node) in seen_ids:
        return []
    next_seen = seen_ids | {id(node)}
    own_pairs: list[tuple[str, yaml.ScalarNode, yaml.Node]] = []
    merge_targets: list[yaml.MappingNode] = []

    for k_node, v_node in node.value:
        if not isinstance(k_node, yaml.ScalarNode):
            continue
        k_str = str(k_node.value)
        if k_str == "<<":
            if isinstance(v_node, yaml.MappingNode):
                merge_targets.append(v_node)
            elif isinstance(v_node, yaml.SequenceNode):
                for item in v_node.value:
                    if isinstance(item, yaml.MappingNode):
                        merge_targets.append(item)
        else:
            own_pairs.append((k_str, k_node, v_node))

    claimed_keys: set[str] = {k for k, _, _ in own_pairs}
    result = list(own_pairs)
    for target in merge_targets:
        for mk, mkn, mvn in _flatten_yaml_mapping(target, next_seen):
            if mk not in claimed_keys:
                claimed_keys.add(mk)
                result.append((mk, mkn, mvn))
    return result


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

        merged_anchor_ids: set[int] = set()
        _collect_merged_anchor_ids(root_node, merged_anchor_ids, set())

        doc_version: Optional[str] = None
        effective_date: Optional[str] = None
        invariants: list[AtomicInvariant] = []

        if isinstance(root_node, yaml.MappingNode):
            for k_node, v_node in root_node.value:
                k = str(k_node.value).strip()
                if is_sensitive_key(k):
                    continue
                if isinstance(v_node, yaml.ScalarNode):
                    val = str(v_node.value).strip()
                    if k.lower() in {"policy_version", "rules_version"}:
                        doc_version = val
                    elif k.lower() in {"effective_date", "policy_effective_date"}:
                        effective_date = val

        def _excerpt(line_no: int) -> str:
            if 1 <= line_no <= len(raw_lines):
                return redact_secrets(raw_lines[line_no - 1].strip())[:240]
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
                unit = infer_unit_from_identifier(prop_name, context, "rate")
                return normalize_rate(num, unit, operator=op, context_text=context, raw_value=str(raw_val))
            if spec.dimension == "throughput":
                unit = infer_unit_from_identifier(prop_name, context, "throughput")
                return normalize_throughput(num, unit, operator=op, context_text=context, raw_value=f"{raw_val} {unit}")
            if spec.dimension == "data_size":
                unit = infer_unit_from_identifier(prop_name, context, "data_size")
                return normalize_data_size(num, unit, operator=op, context_text=context, raw_value=f"{raw_val} {unit}")
            if spec.dimension == "count":
                low = prop_name.lower()
                if any(low.endswith(s) for s in ("_qps", "_rps", "_rpm", "_rph", "_rpd")):
                    unit = infer_unit_from_identifier(prop_name, context, "throughput")
                    return normalize_throughput(num, unit, operator=op, context_text=context, raw_value=f"{raw_val} {unit}")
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
                                condition_expr=predicates_to_expr(clause_conds),
                                quantity=qty,
                                source=ArtifactSource(
                                    path=rel_path,
                                    medium=MediumType.PROMPT,
                                    line_start=line_no,
                                    line_end=line_no,
                                    symbol=symbol_path,
                                    excerpt=redact_secrets(stripped)[:240],
                                    doc_version=doc_version,
                                    effective_date=effective_date,
                                ),
                                extraction_method="yaml_prompt_text",
                                confidence=0.95,
                            )
                        )
                        break

        def _walk(node: yaml.Node, path_parts: list[str], active_ids: frozenset[int] = frozenset()) -> None:
            if id(node) in active_ids:
                return
            next_active = active_ids | {id(node)}
            if isinstance(node, yaml.MappingNode):
                kv_pairs = _flatten_yaml_mapping(node)
                kv_dict = {k: v for k, _, v in kv_pairs}

                # Check if this mapping is a JSON-Schema property node with numeric bounds
                prop_key = path_parts[-1] if path_parts else ""
                if prop_key and not is_sensitive_key(prop_key):
                    desc_node = kv_dict.get("description")
                    desc_text = str(desc_node.value) if isinstance(desc_node, yaml.ScalarNode) else ""
                    spec_prop = registry.match_yaml_key(prop_key) or (
                        registry.match_text_clause(desc_text, exclude_version=True) if desc_text else None
                    )
                    if spec_prop is not None:
                        bounds_found: list[tuple[str, Operator, Any, int]] = []
                        for bound_key, bound_op in SCHEMA_BOUND_OPS.items():
                            if bound_key in kv_dict and isinstance(kv_dict[bound_key], yaml.ScalarNode):
                                b_node = kv_dict[bound_key]
                                b_val = _parse_literal(str(b_node.value))
                                if isinstance(b_val, (int, float)) and not isinstance(b_val, bool):
                                    if bound_op in {Operator.GTE, Operator.GT} and b_val <= 0.0:
                                        continue
                                    bounds_found.append((bound_key, bound_op, b_val, b_node.start_mark.line + 1))

                        lowers = [b for b in bounds_found if b[1] in {Operator.GTE, Operator.GT}]
                        uppers = [b for b in bounds_found if b[1] in {Operator.LTE, Operator.LT}]
                        if len(lowers) == 1 and len(uppers) == 1:
                            q_lo = _build_schema_quantity(spec_prop, prop_key, lowers[0][2], lowers[0][1], f"{prop_key} {desc_text}")
                            q_hi = _build_schema_quantity(spec_prop, prop_key, uppers[0][2], uppers[0][1], f"{prop_key} {desc_text}")
                            if q_lo and q_hi:
                                iv_q = make_interval_quantity(
                                    q_lo,
                                    q_hi,
                                    lower_inclusive=(lowers[0][1] == Operator.GTE),
                                    upper_inclusive=(uppers[0][1] == Operator.LTE),
                                )
                                if iv_q:
                                    lno = min(lowers[0][3], uppers[0][3])
                                    invariants.append(
                                        AtomicInvariant(
                                            concept_key=spec_prop.key,
                                            concept_label=spec_prop.label,
                                            quantity=iv_q,
                                            source=ArtifactSource(
                                                path=rel_path,
                                                medium=MediumType.PROMPT,
                                                line_start=lno,
                                                line_end=max(lowers[0][3], uppers[0][3]),
                                                symbol=".".join(path_parts + [f"{lowers[0][0]}..{uppers[0][0]}"]),
                                                excerpt=redact_secrets(f"{prop_key}: [{lowers[0][2]}, {uppers[0][2]}] ({desc_text})").strip()[:240],
                                                doc_version=doc_version,
                                                effective_date=effective_date,
                                            ),
                                            extraction_method="yaml_tool_schema",
                                        )
                                    )
                                    bounds_found = []

                        for bound_key, bound_op, b_val, line_no in bounds_found:
                            qty = _build_schema_quantity(
                                spec_prop,
                                prop_key,
                                b_val,
                                bound_op,
                                f"{prop_key} {desc_text}",
                            )
                            if qty:
                                invariants.append(
                                    AtomicInvariant(
                                        concept_key=spec_prop.key,
                                        concept_label=spec_prop.label,
                                        quantity=qty,
                                        source=ArtifactSource(
                                            path=rel_path,
                                            medium=MediumType.PROMPT,
                                            line_start=line_no,
                                            line_end=line_no,
                                            symbol=".".join(path_parts + [bound_key]),
                                            excerpt=redact_secrets(f"{prop_key}.{bound_key}: {b_val} ({desc_text})").strip()[:240],
                                            doc_version=doc_version,
                                            effective_date=effective_date,
                                        ),
                                        extraction_method="yaml_tool_schema",
                                    )
                                )

                for key, k_node, v_node in kv_pairs:
                    if is_sensitive_key(key):
                        continue
                    # Skip top-level template anchor blocks (`defaults: &base`, `.base: &base`) that are merged elsewhere
                    if (
                        not path_parts
                        and isinstance(v_node, yaml.MappingNode)
                        and id(v_node) in merged_anchor_ids
                        and (key.lower() in _ANCHOR_TEMPLATE_NAMES or key.startswith(("_", ".")))
                    ):
                        continue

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
                            raw_s = str(v_node.value).strip()
                            note: Optional[str] = None
                            ph = parse_env_placeholder(raw_s)
                            if ph is not None:
                                val_py: Any = _parse_literal(ph[1])
                                if val_py is None:
                                    val_py = ph[1]
                                note = f"占位符 {ph[0]} 默认值"
                            else:
                                val_py = yaml.safe_load(v_node.value)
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
                                p_conds = _prefix_conditions(path_parts)
                                invariants.append(
                                    AtomicInvariant(
                                        concept_key=spec.key,
                                        concept_label=spec.label,
                                        conditions=p_conds,
                                        condition_expr=predicates_to_expr(p_conds),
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
                                            span=(v_node.start_mark.index, v_node.end_mark.index),
                                        ),
                                        extraction_method="yaml_config" if file_medium == MediumType.CODE else "yaml_scalar",
                                        notes=note,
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
                                    _walk(item, child_path + [str(idx)], next_active)
                        else:
                            for idx, item in enumerate(v_node.value):
                                item_label = str(idx)
                                if isinstance(item, yaml.MappingNode):
                                    for ik, iv in item.value:
                                        if str(ik.value) == "name" and isinstance(iv, yaml.ScalarNode):
                                            item_label = str(iv.value)
                                            break
                                _walk(item, child_path + [item_label], next_active)
                    else:
                        _walk(v_node, child_path, next_active)
            elif isinstance(node, yaml.SequenceNode):
                for idx, item in enumerate(node.value):
                    _walk(item, path_parts + [str(idx)], next_active)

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
        # Fast C-speed json.loads first; only build full per-node span tree on normal-sized files (<= 256 KB)
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError:
            return []
        if not isinstance(data, (dict, list)):
            return []

        if len(raw_text) > 256_000:
            # Large JSON data/telemetry snapshots: walk C-parsed dict directly without allocating span nodes
            doc_version: Optional[str] = None
            effective_date: Optional[str] = None
            if isinstance(data, dict):
                if isinstance(data.get("policy_version"), str):
                    doc_version = data["policy_version"].strip()
                if isinstance(data.get("effective_date"), str):
                    effective_date = data["effective_date"].strip()
            invariants_big: list[AtomicInvariant] = []

            def _locate_big(needle: str) -> int:
                for idx, line in enumerate(raw_lines, start=1):
                    if needle in line:
                        return idx
                return 1

            def _walk_big(obj: Any, path_parts: list[str]) -> None:
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        if is_sensitive_key(str(k)):
                            continue
                        if isinstance(v, str) and str(k).lower() in TEXT_RULE_KEYS:
                            for clause in [c.strip() for c in re.split(r"[\n；;]", v) if c.strip()]:
                                spec = registry.match_text_clause(clause, exclude_version=True)
                                if not spec:
                                    continue
                                qty = extract_quantity_from_clause(clause, spec.dimension, spec.default_operator)
                                if qty:
                                    c_conds = extract_text_conditions(clause)
                                    lno = _locate_big(clause[:20])
                                    invariants_big.append(
                                        AtomicInvariant(
                                            concept_key=spec.key,
                                            concept_label=spec.label,
                                            conditions=c_conds,
                                            condition_expr=predicates_to_expr(c_conds),
                                            quantity=qty,
                                            source=ArtifactSource(
                                                path=rel_path,
                                                medium=MediumType.PROMPT,
                                                line_start=lno,
                                                line_end=lno,
                                                symbol=".".join(path_parts + [str(k)]),
                                                excerpt=redact_secrets(clause)[:240],
                                                doc_version=doc_version,
                                                effective_date=effective_date,
                                            ),
                                            extraction_method="json_prompt_text",
                                        )
                                    )
                        elif not isinstance(v, (dict, list)):
                            spec = registry.match_yaml_key(str(k)) or registry.match_code_identifier(
                                _camel_to_snake(str(k).replace("-", "_"))
                            )
                            if spec:
                                qty = _normalize_json_scalar(spec, str(k), v, spec.default_operator, f"{k}: {v}")
                                if qty:
                                    lno = _locate_big(f'"{k}"')
                                    p_conds = _prefix_conditions(path_parts)
                                    invariants_big.append(
                                        AtomicInvariant(
                                            concept_key=spec.key,
                                            concept_label=spec.label,
                                            conditions=p_conds,
                                            condition_expr=predicates_to_expr(p_conds),
                                            quantity=qty,
                                            source=ArtifactSource(
                                                path=rel_path,
                                                medium=file_medium,
                                                line_start=lno,
                                                line_end=lno,
                                                symbol=".".join(path_parts + [str(k)]),
                                                excerpt=redact_secrets(f"{k}: {v}")[:240],
                                                doc_version=doc_version,
                                                effective_date=effective_date,
                                            ),
                                            extraction_method="json_config" if file_medium == MediumType.CODE else "json_scalar",
                                        )
                                    )
                        elif isinstance(v, dict):
                            _walk_big(v, path_parts + [str(k)])
                        elif isinstance(v, list) and len(v) <= 50:
                            for idx_i, item in enumerate(v):
                                _walk_big(item, path_parts + [str(k), str(idx_i)])

            _walk_big(data, [])
            return invariants_big

        root_node = parse_json_with_spans(raw_text)
        if root_node is None:
            return []

        data = root_node.value
        doc_version: Optional[str] = None
        effective_date: Optional[str] = None
        if isinstance(data, dict):
            if isinstance(data.get("policy_version"), str):
                doc_version = data["policy_version"].strip()
            if isinstance(data.get("effective_date"), str):
                effective_date = data["effective_date"].strip()

        invariants: list[AtomicInvariant] = []

        def _walk_node(jnode: JsonSpanNode, path_parts: list[str]) -> None:
            if isinstance(jnode.value, dict) and isinstance(jnode.items, list):
                omap = {k: (kn, vn) for k, kn, vn in jnode.items}
                prop_key = path_parts[-1] if path_parts else ""
                desc = str(jnode.value.get("description", ""))
                if prop_key and not is_sensitive_key(prop_key):
                    for bound_key, bound_op in SCHEMA_BOUND_OPS.items():
                        if bound_key in omap and isinstance(omap[bound_key][1].value, (int, float)) and not isinstance(omap[bound_key][1].value, bool):
                            spec = registry.match_yaml_key(prop_key) or (
                                registry.match_text_clause(desc, exclude_version=True) if desc else None
                            )
                            if spec:
                                vn = omap[bound_key][1]
                                val = vn.value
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
                                                line_start=vn.line_start,
                                                line_end=vn.line_end,
                                                symbol=".".join(path_parts + [bound_key]),
                                                excerpt=redact_secrets(f"{prop_key}.{bound_key}: {val}")[:240],
                                                doc_version=doc_version,
                                                effective_date=effective_date,
                                                span=vn.span,
                                            ),
                                            extraction_method="json_tool_schema",
                                        )
                                    )
                for k, kn, vn in jnode.items:
                    if is_sensitive_key(k):
                        continue
                    v = vn.value
                    if isinstance(v, str) and k.lower() in TEXT_RULE_KEYS:
                        for clause in [c.strip() for c in re.split(r"[\n；;]", v) if c.strip()]:
                            spec = registry.match_text_clause(clause, exclude_version=True)
                            if not spec:
                                continue
                            qty = extract_quantity_from_clause(clause, spec.dimension, spec.default_operator)
                            if qty:
                                c_conds = extract_text_conditions(clause)
                                invariants.append(
                                    AtomicInvariant(
                                        concept_key=spec.key,
                                        concept_label=spec.label,
                                        conditions=c_conds,
                                        condition_expr=predicates_to_expr(c_conds),
                                        quantity=qty,
                                        source=ArtifactSource(
                                            path=rel_path,
                                            medium=MediumType.PROMPT,
                                            line_start=vn.line_start,
                                            line_end=vn.line_end,
                                            symbol=".".join(path_parts + [k]),
                                            excerpt=redact_secrets(clause)[:240],
                                            doc_version=doc_version,
                                            effective_date=effective_date,
                                            span=vn.span,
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
                            note: Optional[str] = None
                            if isinstance(v, str):
                                ph = parse_env_placeholder(v)
                                if ph is not None:
                                    parsed_ph = _parse_literal(ph[1])
                                    val_use = parsed_ph if parsed_ph is not None else ph[1]
                                    note = f"占位符 {ph[0]} 默认值"
                                elif spec.dimension not in {"version", "boolean"}:
                                    parsed_lit = _parse_literal(v)
                                    if parsed_lit is not None:
                                        val_use = parsed_lit
                            qty = _normalize_json_scalar(spec, k, val_use, spec.default_operator, f"{k}: {v}")
                            if qty:
                                p_conds = _prefix_conditions(path_parts)
                                invariants.append(
                                    AtomicInvariant(
                                        concept_key=spec.key,
                                        concept_label=spec.label,
                                        conditions=p_conds,
                                        condition_expr=predicates_to_expr(p_conds),
                                        quantity=qty,
                                        source=ArtifactSource(
                                            path=rel_path,
                                            medium=file_medium,
                                            line_start=vn.line_start,
                                            line_end=vn.line_end,
                                            symbol=".".join(path_parts + [k]),
                                            excerpt=redact_secrets(f"{k}: {v}")[:240],
                                            doc_version=doc_version,
                                            effective_date=effective_date,
                                            span=vn.span,
                                        ),
                                        extraction_method="json_config" if file_medium == MediumType.CODE else "json_scalar",
                                        notes=note,
                                    )
                                )
                    else:
                        _walk_node(vn, path_parts + [k])
            elif isinstance(jnode.value, list) and isinstance(jnode.items, list):
                for idx, item in enumerate(jnode.items):
                    _walk_node(item, path_parts + [str(idx)])

        _walk_node(root_node, [])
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
        unit = infer_unit_from_identifier(key, context, "rate")
        return normalize_rate(val, unit, operator=op, context_text=context, raw_value=str(val))
    if spec.dimension == "throughput":
        unit = infer_unit_from_identifier(key, context, "throughput")
        return normalize_throughput(val, unit, operator=op, context_text=context, raw_value=f"{val} {unit}")
    if spec.dimension == "data_size":
        unit = infer_unit_from_identifier(key, context, "data_size")
        return normalize_data_size(val, unit, operator=op, context_text=context, raw_value=f"{val} {unit}")
    if spec.dimension == "count":
        low = key.lower()
        if any(low.endswith(s) for s in ("_qps", "_rps", "_rpm", "_rph", "_rpd")):
            unit = infer_unit_from_identifier(key, context, "throughput")
            return normalize_throughput(val, unit, operator=op, context_text=context, raw_value=f"{val} {unit}")
        return NormalizedQuantity(
            raw_value=f"{val} ({key})",
            value=float(val),
            canonical_unit="count",
            dimension="count",
            comparable_value=float(val),
            operator=op,
        )
    return None

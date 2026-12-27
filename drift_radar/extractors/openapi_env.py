"""OpenAPI 3.x / Swagger 2.x contract extractor and `.env` runtime configuration extractor.

v3.0 upgrades:
  - P0-2 credential redaction iron rule: skips all `is_sensitive_key()` entries and runs
    `redact_secrets()` on every excerpt so secrets never enter IR invariants.
  - OpenAPI same-file `$ref` (`#/components/...`, cycle-safe), `allOf` merging, `enum`,
    OAS 3.0 boolean `exclusiveMaximum: true` / `exclusiveMinimum: true` -> `<` / `>`,
    dual-bound interval folding, and exact JSON position/span parsing (replacing `_find_line`).
  - `.env` placeholder expansion `${VAR:-default}` / `${VAR:default}`.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Optional

import yaml

from drift_radar.concepts import ConceptRegistry, ConceptSpec
from drift_radar.extractors.base import BaseExtractor, JsonSpanNode, parse_json_with_spans, rel_posix_path
from drift_radar.extractors.ts_js import _build_quantity, _camel_to_snake, _parse_literal
from drift_radar.models import ArtifactSource, AtomicInvariant, MediumType, NormalizedQuantity, Operator
from drift_radar.normalizer import make_interval_quantity
from drift_radar.redaction import is_sensitive_key, redact_secrets
from drift_radar.symbol_table import parse_env_placeholder

OPENAPI_BOUND_OPS: dict[str, Operator] = {
    "maximum": Operator.LTE,
    "exclusiveMaximum": Operator.LT,
    "minimum": Operator.GTE,
    "exclusiveMinimum": Operator.GT,
}

ENV_LINE_RE = re.compile(
    r"^\s*(?:export\s+)?(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<val>[^#\n]*?)\s*(?:#(?P<comment>.*))?$"
)


def _is_openapi_file(path: Path) -> bool:
    if path.suffix.lower() not in {".yaml", ".yml", ".json"}:
        return False
    try:
        head = path.read_text(encoding="utf-8-sig", errors="ignore")[:1200]
    except OSError:
        return False
    return bool(re.search(r'(?:^|\n)\s*["\']?(?:openapi|swagger)["\']?\s*:', head))


def _unescape_json_pointer(token: str) -> str:
    return token.replace("~1", "/").replace("~0", "~")


def _extract_openapi_bounds_and_emit(
    *,
    prop_name: str,
    schema_dict: dict[str, Any],
    line_map: dict[str, tuple[int, int, Optional[tuple[int, int]]]],
    fallback_loc: tuple[int, int, Optional[tuple[int, int]]],
    symbol_prefix: str,
    rel_path: str,
    raw_lines: list[str],
    doc_version: Optional[str],
    registry: ConceptRegistry,
    invariants: list[AtomicInvariant],
    ref_note: Optional[str] = None,
) -> None:
    """Shared OpenAPI property constraint extractor (OAS 3.0 boolean exclusive*, OAS 3.1 numeric, dual-bound fold, enum, default)."""
    if is_sensitive_key(prop_name):
        return
    snake = _camel_to_snake(prop_name)
    spec = (
        registry.match_yaml_key(snake)
        or registry.match_yaml_key(prop_name)
        or registry.match_code_identifier(snake)
    )
    if spec is None:
        return

    desc = str(schema_dict.get("description", ""))

    def _loc(key: str) -> tuple[int, int, Optional[tuple[int, int]]]:
        return line_map.get(key, fallback_loc)

    def _excerpt_for(lno: int, default_txt: str) -> str:
        raw = raw_lines[lno - 1].strip() if 1 <= lno <= len(raw_lines) else default_txt
        return redact_secrets(raw)[:240]

    # Resolve upper & lower bounds respecting BOTH OAS 3.0 boolean `exclusiveMaximum: true`
    # and OAS 3.1 numeric `exclusiveMaximum: 5000`
    upper_bound: Optional[tuple[str, Operator, float, tuple[int, int, Optional[tuple[int, int]]]]] = None
    lower_bound: Optional[tuple[str, Operator, float, tuple[int, int, Optional[tuple[int, int]]]]] = None

    raw_max = schema_dict.get("maximum")
    raw_emax = schema_dict.get("exclusiveMaximum")
    if isinstance(raw_emax, (int, float)) and not isinstance(raw_emax, bool):
        upper_bound = ("exclusiveMaximum", Operator.LT, float(raw_emax), _loc("exclusiveMaximum"))
    elif isinstance(raw_max, (int, float)) and not isinstance(raw_max, bool):
        is_excl = raw_emax is True
        upper_bound = (
            "exclusiveMaximum" if is_excl else "maximum",
            Operator.LT if is_excl else Operator.LTE,
            float(raw_max),
            _loc("maximum"),
        )

    raw_min = schema_dict.get("minimum")
    raw_emin = schema_dict.get("exclusiveMinimum")
    if isinstance(raw_emin, (int, float)) and not isinstance(raw_emin, bool):
        if float(raw_emin) > 0.0:
            lower_bound = ("exclusiveMinimum", Operator.GT, float(raw_emin), _loc("exclusiveMinimum"))
    elif isinstance(raw_min, (int, float)) and not isinstance(raw_min, bool):
        if float(raw_min) > 0.0:
            is_excl = raw_emin is True
            lower_bound = (
                "exclusiveMinimum" if is_excl else "minimum",
                Operator.GT if is_excl else Operator.GTE,
                float(raw_min),
                _loc("minimum"),
            )

    emitted = False

    # Dual-bound interval folding (`minimum: 1` + `maximum: 30` -> `[1, 30]` / `(1, 30)`)
    if lower_bound is not None and upper_bound is not None:
        lo_k, lo_op, lo_v, lo_loc = lower_bound
        hi_k, hi_op, hi_v, hi_loc = upper_bound
        q_lo = _build_quantity(spec, lo_v, operator=lo_op, ident=snake, comment=desc, companion_tax_basis=None)
        q_hi = _build_quantity(spec, hi_v, operator=hi_op, ident=snake, comment=desc, companion_tax_basis=None)
        if q_lo and q_hi:
            iv_q = make_interval_quantity(
                q_lo,
                q_hi,
                lower_inclusive=(lo_op == Operator.GTE),
                upper_inclusive=(hi_op == Operator.LTE),
            )
            if iv_q:
                lno = min(lo_loc[0], hi_loc[0])
                elno = max(lo_loc[1], hi_loc[1])
                invariants.append(
                    AtomicInvariant(
                        concept_key=spec.key,
                        concept_label=spec.label,
                        quantity=iv_q,
                        source=ArtifactSource(
                            path=rel_path,
                            medium=MediumType.CODE,
                            line_start=lno,
                            line_end=elno,
                            symbol=f"{symbol_prefix}.{prop_name}.{lo_k}..{hi_k}",
                            excerpt=_excerpt_for(lno, f"{lo_k}: {lo_v}, {hi_k}: {hi_v}"),
                            doc_version=doc_version,
                            span=fallback_loc[2],
                        ),
                        extraction_method="openapi_schema",
                        confidence=0.96,
                        notes=ref_note,
                    )
                )
                emitted = True

    if not emitted:
        for bound in (upper_bound, lower_bound):
            if bound is None:
                continue
            bk, bop, bval, (lno, elno, bspan) = bound
            qty = _build_quantity(spec, bval, operator=bop, ident=snake, comment=desc, companion_tax_basis=None)
            if qty:
                emitted = True
                invariants.append(
                    AtomicInvariant(
                        concept_key=spec.key,
                        concept_label=spec.label,
                        quantity=qty,
                        source=ArtifactSource(
                            path=rel_path,
                            medium=MediumType.CODE,
                            line_start=lno,
                            line_end=elno,
                            symbol=f"{symbol_prefix}.{prop_name}.{bk}",
                            excerpt=_excerpt_for(lno, f"{bk}: {bval}"),
                            doc_version=doc_version,
                            span=bspan,
                        ),
                        extraction_method="openapi_schema",
                        confidence=0.96,
                        notes=ref_note,
                    )
                )

    # Enum support: numeric `enum: [7, 14]` or singleton `[14]` or boolean `[false]`
    if not emitted and "enum" in schema_dict and isinstance(schema_dict["enum"], list) and schema_dict["enum"]:
        enum_vals = schema_dict["enum"]
        lno, elno, espan = _loc("enum")
        if spec.dimension == "boolean" and len(enum_vals) == 1 and isinstance(enum_vals[0], bool):
            qty = _build_quantity(spec, enum_vals[0], operator=spec.default_operator, ident=snake, comment=desc, companion_tax_basis=None)
            if qty:
                emitted = True
                invariants.append(
                    AtomicInvariant(
                        concept_key=spec.key,
                        concept_label=spec.label,
                        quantity=qty,
                        source=ArtifactSource(
                            path=rel_path,
                            medium=MediumType.CODE,
                            line_start=lno,
                            line_end=elno,
                            symbol=f"{symbol_prefix}.{prop_name}.enum",
                            excerpt=_excerpt_for(lno, f"enum: {enum_vals}"),
                            doc_version=doc_version,
                            span=espan,
                        ),
                        extraction_method="openapi_schema",
                        confidence=0.95,
                        notes=ref_note,
                    )
                )
        else:
            nums = [float(v) for v in enum_vals if isinstance(v, (int, float)) and not isinstance(v, bool)]
            if len(nums) == len(enum_vals) and nums:
                lo_n, hi_n = min(nums), max(nums)
                if len(nums) == 1 or lo_n == hi_n:
                    qty = _build_quantity(spec, lo_n, operator=Operator.EQ, ident=snake, comment=desc, companion_tax_basis=None)
                else:
                    q_lo = _build_quantity(spec, lo_n, operator=Operator.GTE, ident=snake, comment=desc, companion_tax_basis=None)
                    q_hi = _build_quantity(spec, hi_n, operator=Operator.LTE, ident=snake, comment=desc, companion_tax_basis=None)
                    qty = (
                        make_interval_quantity(q_lo, q_hi, lower_inclusive=True, upper_inclusive=True, raw_value=f"enum {enum_vals}")
                        if (q_lo and q_hi)
                        else None
                    )
                if qty:
                    emitted = True
                    enum_note = f"OpenAPI enum 允许集合: {enum_vals}"
                    full_note = f"{ref_note}; {enum_note}" if ref_note else enum_note
                    invariants.append(
                        AtomicInvariant(
                            concept_key=spec.key,
                            concept_label=spec.label,
                            quantity=qty,
                            source=ArtifactSource(
                                path=rel_path,
                                medium=MediumType.CODE,
                                line_start=lno,
                                line_end=elno,
                                symbol=f"{symbol_prefix}.{prop_name}.enum",
                                excerpt=_excerpt_for(lno, f"enum: {enum_vals}"),
                                doc_version=doc_version,
                                span=espan,
                            ),
                            extraction_method="openapi_schema",
                            confidence=0.95,
                            notes=full_note,
                        )
                    )

    if not emitted and "default" in schema_dict and schema_dict["default"] is not None:
        dval = schema_dict["default"]
        if isinstance(dval, (bool, int, float, str)):
            lno, elno, dspan = _loc("default")
            qty = _build_quantity(
                spec,
                dval,
                operator=spec.default_operator,
                ident=snake,
                comment=desc,
                companion_tax_basis=None,
            )
            if qty:
                invariants.append(
                    AtomicInvariant(
                        concept_key=spec.key,
                        concept_label=spec.label,
                        quantity=qty,
                        source=ArtifactSource(
                            path=rel_path,
                            medium=MediumType.CODE,
                            line_start=lno,
                            line_end=elno,
                            symbol=f"{symbol_prefix}.{prop_name}.default",
                            excerpt=_excerpt_for(lno, f"default: {dval}"),
                            doc_version=doc_version,
                            span=dspan,
                        ),
                        extraction_method="openapi_schema",
                        confidence=0.94,
                        notes=ref_note,
                    )
                )


class OpenAPIExtractor(BaseExtractor):
    """Extract numeric bounds, defaults, `$ref`, `allOf`, `enum`, and boolean constraints from OpenAPI / Swagger specs."""

    medium = MediumType.CODE
    supported_extensions = (".yaml", ".yml", ".json")

    def can_handle(self, path: Path) -> bool:
        return _is_openapi_file(path)

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        raw_text = path.read_text(encoding="utf-8-sig")
        raw_lines = raw_text.splitlines()
        rel_path = rel_posix_path(path, root_dir)

        if path.suffix.lower() == ".json":
            return self._extract_json(raw_text, raw_lines, rel_path, registry)
        return self._extract_yaml(raw_text, raw_lines, rel_path, registry)

    def _extract_yaml(
        self,
        raw_text: str,
        raw_lines: list[str],
        rel_path: str,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        try:
            root = yaml.compose(raw_text)
        except yaml.YAMLError:
            return []
        if not isinstance(root, yaml.MappingNode):
            return []

        doc_version: Optional[str] = None
        invariants: list[AtomicInvariant] = []

        def _mapping_dict(node: yaml.MappingNode) -> dict[str, yaml.Node]:
            return {str(k.value): v for k, v in node.value if isinstance(k, yaml.ScalarNode)}

        def _yaml_scalar_py(node: yaml.Node) -> Any:
            if isinstance(node, yaml.ScalarNode):
                lit = _parse_literal(str(node.value))
                return lit if lit is not None else str(node.value)
            if isinstance(node, yaml.SequenceNode):
                return [_yaml_scalar_py(it) for it in node.value]
            return None

        def _resolve_yaml_pointer(ref_str: str) -> Optional[yaml.Node]:
            if not ref_str.startswith("#/"):
                return None
            parts = [_unescape_json_pointer(p) for p in ref_str[2:].split("/") if p != ""]
            cur: yaml.Node = root
            for part in parts:
                if isinstance(cur, yaml.MappingNode):
                    cur_map = _mapping_dict(cur)
                    if part not in cur_map:
                        return None
                    cur = cur_map[part]
                elif isinstance(cur, yaml.SequenceNode):
                    try:
                        cur = cur.value[int(part)]
                    except (ValueError, IndexError):
                        return None
                else:
                    return None
            return cur

        def _resolve_yaml_schema(
            node: yaml.MappingNode,
            visited: frozenset[str] = frozenset(),
            depth: int = 0,
        ) -> tuple[dict[str, Any], dict[str, tuple[int, int, Optional[tuple[int, int]]]], dict[str, yaml.MappingNode], Optional[str]]:
            """Resolve `$ref` and merge `allOf` subschemas with cycle protection (max depth 8)."""
            if depth > 8:
                return {}, {}, {}, None
            nmap = _mapping_dict(node)
            merged_vals: dict[str, Any] = {}
            merged_locs: dict[str, tuple[int, int, Optional[tuple[int, int]]]] = {}
            merged_props: dict[str, yaml.MappingNode] = {}
            notes: list[str] = []

            # 1. `$ref` resolution (cycle-safe)
            ref_node = nmap.get("$ref")
            if isinstance(ref_node, yaml.ScalarNode):
                ref_str = str(ref_node.value).strip()
                if ref_str.startswith("#/") and ref_str not in visited:
                    target = _resolve_yaml_pointer(ref_str)
                    if isinstance(target, yaml.MappingNode):
                        rv, rl, rp, rn = _resolve_yaml_schema(target, visited | {ref_str}, depth + 1)
                        merged_vals.update(rv)
                        merged_locs.update(rl)
                        merged_props.update(rp)
                        notes.append(f"$ref 解析自 {ref_str}")
                        if rn:
                            notes.append(rn)

            # 2. `allOf` subschema merge
            allof_node = nmap.get("allOf")
            if isinstance(allof_node, yaml.SequenceNode):
                for sub in allof_node.value:
                    if isinstance(sub, yaml.MappingNode):
                        sv, sl, sp, sn = _resolve_yaml_schema(sub, visited, depth + 1)
                        merged_vals.update(sv)
                        merged_locs.update(sl)
                        merged_props.update(sp)
                        if sn:
                            notes.append(sn)

            # 3. Own fields override referenced/allOf defaults
            for k_str, v_node in nmap.items():
                if k_str in {"$ref", "allOf"}:
                    continue
                if k_str == "properties" and isinstance(v_node, yaml.MappingNode):
                    for pk, pv in v_node.value:
                        if isinstance(pk, yaml.ScalarNode) and isinstance(pv, yaml.MappingNode):
                            merged_props[str(pk.value)] = pv
                else:
                    py_v = _yaml_scalar_py(v_node)
                    if py_v is not None:
                        merged_vals[k_str] = py_v
                        lno = v_node.start_mark.line + 1
                        elno = v_node.end_mark.line + 1
                        span = (v_node.start_mark.index, v_node.end_mark.index)
                        merged_locs[k_str] = (lno, elno, span)

            return merged_vals, merged_locs, merged_props, ("; ".join(dict.fromkeys(notes)) if notes else None)

        top = _mapping_dict(root)
        info_node = top.get("info")
        if isinstance(info_node, yaml.MappingNode):
            info_map = _mapping_dict(info_node)
            ver_node = info_map.get("version")
            if isinstance(ver_node, yaml.ScalarNode):
                doc_version = str(ver_node.value).strip()
                ver_spec = registry.get("policy.version")
                if ver_spec:
                    qty = _build_quantity(
                        ver_spec,
                        doc_version,
                        operator=Operator.EQ,
                        ident="policy_version",
                        comment="openapi.info.version",
                        companion_tax_basis=None,
                    )
                    if qty:
                        lno = ver_node.start_mark.line + 1
                        invariants.append(
                            AtomicInvariant(
                                concept_key=ver_spec.key,
                                concept_label=ver_spec.label,
                                quantity=qty,
                                source=ArtifactSource(
                                    path=rel_path,
                                    medium=MediumType.CODE,
                                    line_start=lno,
                                    line_end=lno,
                                    symbol="openapi.info.version",
                                    excerpt=redact_secrets(
                                        raw_lines[lno - 1].strip() if lno <= len(raw_lines) else doc_version
                                    )[:240],
                                    doc_version=doc_version,
                                    span=(ver_node.start_mark.index, ver_node.end_mark.index),
                                ),
                                extraction_method="openapi_schema",
                                confidence=0.95,
                            )
                        )

        seen_props: set[tuple[str, str]] = set()

        def _inspect_schema_prop(prop_name: str, prop_node: yaml.MappingNode, symbol_prefix: str) -> None:
            key_sig = (symbol_prefix, prop_name)
            if key_sig in seen_props:
                return
            seen_props.add(key_sig)
            vals, locs, _, ref_note = _resolve_yaml_schema(prop_node)
            fallback_loc = (
                prop_node.start_mark.line + 1,
                prop_node.end_mark.line + 1,
                (prop_node.start_mark.index, prop_node.end_mark.index),
            )
            _extract_openapi_bounds_and_emit(
                prop_name=prop_name,
                schema_dict=vals,
                line_map=locs,
                fallback_loc=fallback_loc,
                symbol_prefix=symbol_prefix,
                rel_path=rel_path,
                raw_lines=raw_lines,
                doc_version=doc_version,
                registry=registry,
                invariants=invariants,
                ref_note=ref_note,
            )

        def _walk(node: yaml.Node, trail: str) -> None:
            if isinstance(node, yaml.MappingNode):
                nmap = _mapping_dict(node)
                # Handle object schema using `allOf` / `$ref` containing properties
                if "properties" in nmap or "allOf" in nmap:
                    _, _, resolved_props, _ = _resolve_yaml_schema(node)
                    for pname, pnode in resolved_props.items():
                        _inspect_schema_prop(pname, pnode, f"{trail}.properties")
                if (
                    "name" in nmap
                    and "schema" in nmap
                    and isinstance(nmap["name"], yaml.ScalarNode)
                    and isinstance(nmap["schema"], yaml.MappingNode)
                ):
                    _inspect_schema_prop(str(nmap["name"].value), nmap["schema"], f"{trail}.param")
                for k_node, v_node in node.value:
                    if isinstance(k_node, yaml.ScalarNode):
                        k_txt = str(k_node.value)
                        # Avoid re-walking already-resolved `allOf` children directly as separate duplicates
                        if k_txt == "allOf":
                            continue
                        _walk(v_node, f"{trail}.{k_txt}" if trail else k_txt)
            elif isinstance(node, yaml.SequenceNode):
                for idx, item in enumerate(node.value):
                    _walk(item, f"{trail}[{idx}]")

        _walk(root, "openapi")
        return invariants

    def _extract_json(
        self,
        raw_text: str,
        raw_lines: list[str],
        rel_path: str,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        root_node = parse_json_with_spans(raw_text)
        if root_node is None or not isinstance(root_node.value, dict):
            return []

        data = root_node.value
        doc_version: Optional[str] = None
        if isinstance(data.get("info"), dict) and data["info"].get("version"):
            doc_version = str(data["info"]["version"])

        def _obj_map(jnode: JsonSpanNode) -> dict[str, tuple[JsonSpanNode, JsonSpanNode]]:
            if not isinstance(jnode.value, dict) or not isinstance(jnode.items, list):
                return {}
            return {k: (kn, vn) for k, kn, vn in jnode.items}

        def _resolve_json_pointer(ref_str: str) -> Optional[JsonSpanNode]:
            if not ref_str.startswith("#/"):
                return None
            parts = [_unescape_json_pointer(p) for p in ref_str[2:].split("/") if p != ""]
            cur: JsonSpanNode = root_node
            for part in parts:
                if isinstance(cur.value, dict):
                    omap = _obj_map(cur)
                    if part not in omap:
                        return None
                    cur = omap[part][1]
                elif isinstance(cur.value, list) and isinstance(cur.items, list):
                    try:
                        cur = cur.items[int(part)]
                    except (ValueError, IndexError):
                        return None
                else:
                    return None
            return cur

        def _resolve_json_schema(
            jnode: JsonSpanNode,
            visited: frozenset[str] = frozenset(),
            depth: int = 0,
        ) -> tuple[dict[str, Any], dict[str, tuple[int, int, Optional[tuple[int, int]]]], dict[str, JsonSpanNode], Optional[str]]:
            if depth > 8 or not isinstance(jnode.value, dict):
                return {}, {}, {}, None
            omap = _obj_map(jnode)
            merged_vals: dict[str, Any] = {}
            merged_locs: dict[str, tuple[int, int, Optional[tuple[int, int]]]] = {}
            merged_props: dict[str, JsonSpanNode] = {}
            notes: list[str] = []

            if "$ref" in omap and isinstance(omap["$ref"][1].value, str):
                ref_str = omap["$ref"][1].value.strip()
                if ref_str.startswith("#/") and ref_str not in visited:
                    target = _resolve_json_pointer(ref_str)
                    if target is not None:
                        rv, rl, rp, rn = _resolve_json_schema(target, visited | {ref_str}, depth + 1)
                        merged_vals.update(rv)
                        merged_locs.update(rl)
                        merged_props.update(rp)
                        notes.append(f"$ref 解析自 {ref_str}")
                        if rn:
                            notes.append(rn)

            if "allOf" in omap and isinstance(omap["allOf"][1].value, list) and isinstance(omap["allOf"][1].items, list):
                for sub in omap["allOf"][1].items:
                    sv, sl, sp, sn = _resolve_json_schema(sub, visited, depth + 1)
                    merged_vals.update(sv)
                    merged_locs.update(sl)
                    merged_props.update(sp)
                    if sn:
                        notes.append(sn)

            for k_str, (_kn, vn) in omap.items():
                if k_str in {"$ref", "allOf"}:
                    continue
                if k_str == "properties" and isinstance(vn.value, dict):
                    for pk, (_pkn, pvn) in _obj_map(vn).items():
                        merged_props[pk] = pvn
                else:
                    merged_vals[k_str] = vn.value
                    merged_locs[k_str] = (vn.line_start, vn.line_end, vn.span)

            return merged_vals, merged_locs, merged_props, ("; ".join(dict.fromkeys(notes)) if notes else None)

        invariants: list[AtomicInvariant] = []
        seen_props: set[tuple[str, str]] = set()

        # Emit info.version if present
        top_map = _obj_map(root_node)
        if "info" in top_map and isinstance(top_map["info"][1].value, dict):
            info_map = _obj_map(top_map["info"][1])
            if "version" in info_map and isinstance(info_map["version"][1].value, str):
                vn = info_map["version"][1]
                ver_spec = registry.get("policy.version")
                if ver_spec:
                    qty = _build_quantity(
                        ver_spec,
                        vn.value,
                        operator=Operator.EQ,
                        ident="policy_version",
                        comment="openapi.info.version",
                        companion_tax_basis=None,
                    )
                    if qty:
                        invariants.append(
                            AtomicInvariant(
                                concept_key=ver_spec.key,
                                concept_label=ver_spec.label,
                                quantity=qty,
                                source=ArtifactSource(
                                    path=rel_path,
                                    medium=MediumType.CODE,
                                    line_start=vn.line_start,
                                    line_end=vn.line_end,
                                    symbol="openapi.info.version",
                                    excerpt=redact_secrets(raw_lines[vn.line_start - 1].strip())[:240],
                                    doc_version=doc_version,
                                    span=vn.span,
                                ),
                                extraction_method="openapi_schema",
                                confidence=0.95,
                            )
                        )

        def _inspect_prop(prop_name: str, prop_node: JsonSpanNode, symbol_prefix: str) -> None:
            sig = (symbol_prefix, prop_name)
            if sig in seen_props:
                return
            seen_props.add(sig)
            vals, locs, _, ref_note = _resolve_json_schema(prop_node)
            _extract_openapi_bounds_and_emit(
                prop_name=prop_name,
                schema_dict=vals,
                line_map=locs,
                fallback_loc=(prop_node.line_start, prop_node.line_end, prop_node.span),
                symbol_prefix=symbol_prefix,
                rel_path=rel_path,
                raw_lines=raw_lines,
                doc_version=doc_version,
                registry=registry,
                invariants=invariants,
                ref_note=ref_note,
            )

        def _walk(jnode: JsonSpanNode, trail: str) -> None:
            if isinstance(jnode.value, dict) and isinstance(jnode.items, list):
                omap = _obj_map(jnode)
                if "properties" in omap or "allOf" in omap:
                    _, _, resolved_props, _ = _resolve_json_schema(jnode)
                    for pname, pnode in resolved_props.items():
                        _inspect_prop(pname, pnode, f"{trail}.properties")
                if "name" in omap and "schema" in omap and isinstance(omap["name"][1].value, str) and isinstance(omap["schema"][1].value, dict):
                    _inspect_prop(omap["name"][1].value, omap["schema"][1], f"{trail}.param")
                for k_str, _kn, vn in jnode.items:
                    if k_str == "allOf":
                        continue
                    _walk(vn, f"{trail}.{k_str}")
            elif isinstance(jnode.value, list) and isinstance(jnode.items, list):
                for idx, item in enumerate(jnode.items):
                    _walk(item, f"{trail}[{idx}]")

        _walk(root_node, "openapi")
        return invariants


class EnvConfigExtractor(BaseExtractor):
    """Extract non-sensitive business threshold overrides from `.env` and `.env.*` deployment files."""

    medium = MediumType.CODE
    supported_extensions = (".env",)

    def can_handle(self, path: Path) -> bool:
        name = path.name.lower()
        return name == ".env" or name.startswith(".env.") or name.endswith(".env")

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
        rel_path = rel_posix_path(path, root_dir)

        doc_version: Optional[str] = None
        companion_tax_basis: Optional[str] = None
        for raw_line in lines:
            m = ENV_LINE_RE.match(raw_line)
            if not m:
                continue
            key_raw = m.group("key")
            if is_sensitive_key(key_raw):
                continue
            k = key_raw.lower()
            v = _parse_literal(m.group("val").strip())
            if k in {"policy_version", "rules_version"} and isinstance(v, str):
                doc_version = v
            if "tax_inclusive" in k and isinstance(v, bool):
                companion_tax_basis = "tax_inclusive" if v else "tax_exclusive"

        invariants: list[AtomicInvariant] = []
        for lineno, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = ENV_LINE_RE.match(raw_line)
            if not m:
                continue
            key = m.group("key")
            # P0-2 Iron Rule: NEVER extract credentials or sensitive keys
            if is_sensitive_key(key):
                continue

            snake = _camel_to_snake(key)
            spec: Optional[ConceptSpec] = (
                registry.match_code_identifier(snake)
                or registry.match_yaml_key(snake)
                or registry.match_csv_metric(snake)
            )
            if spec is None:
                continue

            raw_val = m.group("val").strip()
            note: Optional[str] = None
            ph = parse_env_placeholder(raw_val)
            if ph is not None:
                raw_val = ph[1]
                note = f"占位符 {ph[0]} 默认值"

            lit = _parse_literal(raw_val)
            if lit is None:
                lit = raw_val.strip("'\"")
            comment = redact_secrets((m.group("comment") or "").strip())

            inferred_op = spec.default_operator
            if snake.startswith("max_") or snake.endswith("_limit"):
                inferred_op = Operator.LTE
            elif snake.startswith("min_"):
                inferred_op = Operator.GTE

            qty: Optional[NormalizedQuantity] = _build_quantity(
                spec,
                lit,
                operator=inferred_op,
                ident=snake,
                comment=comment,
                companion_tax_basis=companion_tax_basis,
            )
            if qty is None:
                continue
            invariants.append(
                AtomicInvariant(
                    concept_key=spec.key,
                    concept_label=spec.label,
                    quantity=qty,
                    source=ArtifactSource(
                        path=rel_path,
                        medium=MediumType.CODE,
                        line_start=lineno,
                        line_end=lineno,
                        symbol=f"env.{key}",
                        excerpt=redact_secrets(stripped)[:240],
                        doc_version=doc_version,
                    ),
                    extraction_method="env_config",
                    confidence=0.95,
                    notes=note,
                )
            )

        return invariants

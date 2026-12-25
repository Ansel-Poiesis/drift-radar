"""OpenAPI 3.x / Swagger 2.x contract extractor and `.env` runtime configuration extractor."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Optional

import yaml

from drift_radar.concepts import ConceptRegistry, ConceptSpec
from drift_radar.extractors.base import BaseExtractor, rel_posix_path
from drift_radar.extractors.ts_js import _build_quantity, _camel_to_snake, _parse_literal
from drift_radar.models import ArtifactSource, AtomicInvariant, MediumType, NormalizedQuantity, Operator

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


class OpenAPIExtractor(BaseExtractor):
    """Extract numeric bounds, defaults, and boolean constraints from OpenAPI / Swagger specs."""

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
                                    excerpt=raw_lines[lno - 1].strip()[:240] if lno <= len(raw_lines) else doc_version,
                                    doc_version=doc_version,
                                ),
                                extraction_method="openapi_schema",
                                confidence=0.95,
                            )
                        )

        def _inspect_schema_prop(prop_name: str, prop_node: yaml.MappingNode, symbol_prefix: str) -> None:
            snake = _camel_to_snake(prop_name)
            spec = (
                registry.match_yaml_key(snake)
                or registry.match_yaml_key(prop_name)
                or registry.match_code_identifier(snake)
            )
            if spec is None:
                return

            pmap = _mapping_dict(prop_node)
            desc = ""
            if "description" in pmap and isinstance(pmap["description"], yaml.ScalarNode):
                desc = str(pmap["description"].value)

            emitted = False
            for bound_key, op in OPENAPI_BOUND_OPS.items():
                bnode = pmap.get(bound_key)
                if not isinstance(bnode, yaml.ScalarNode):
                    continue
                val = _parse_literal(str(bnode.value))
                if not isinstance(val, (int, float)) or isinstance(val, bool):
                    continue
                if val == 0.0 and op in {Operator.GTE, Operator.GT}:
                    continue
                lno = bnode.start_mark.line + 1
                qty = _build_quantity(
                    spec,
                    val,
                    operator=op,
                    ident=snake,
                    comment=desc,
                    companion_tax_basis=None,
                )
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
                                line_end=lno,
                                symbol=f"{symbol_prefix}.{prop_name}.{bound_key}",
                                excerpt=raw_lines[lno - 1].strip()[:240] if lno <= len(raw_lines) else f"{bound_key}: {val}",
                                doc_version=doc_version,
                            ),
                            extraction_method="openapi_schema",
                            confidence=0.96,
                        )
                    )

            if not emitted and "default" in pmap and isinstance(pmap["default"], yaml.ScalarNode):
                dnode = pmap["default"]
                val = _parse_literal(str(dnode.value))
                if val is not None:
                    lno = dnode.start_mark.line + 1
                    qty = _build_quantity(
                        spec,
                        val,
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
                                    line_end=lno,
                                    symbol=f"{symbol_prefix}.{prop_name}.default",
                                    excerpt=raw_lines[lno - 1].strip()[:240] if lno <= len(raw_lines) else f"default: {val}",
                                    doc_version=doc_version,
                                ),
                                extraction_method="openapi_schema",
                                confidence=0.94,
                            )
                        )

        def _walk(node: yaml.Node, trail: str) -> None:
            if isinstance(node, yaml.MappingNode):
                nmap = _mapping_dict(node)
                if "properties" in nmap and isinstance(nmap["properties"], yaml.MappingNode):
                    for pk, pv in nmap["properties"].value:
                        if isinstance(pk, yaml.ScalarNode) and isinstance(pv, yaml.MappingNode):
                            _inspect_schema_prop(str(pk.value), pv, f"{trail}.properties")
                if "name" in nmap and "schema" in nmap and isinstance(nmap["name"], yaml.ScalarNode) and isinstance(nmap["schema"], yaml.MappingNode):
                    _inspect_schema_prop(str(nmap["name"].value), nmap["schema"], f"{trail}.param")
                for k_node, v_node in node.value:
                    if isinstance(k_node, yaml.ScalarNode):
                        k_txt = str(k_node.value)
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
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError:
            return []
        if not isinstance(data, dict):
            return []

        doc_version: Optional[str] = None
        if isinstance(data.get("info"), dict) and data["info"].get("version"):
            doc_version = str(data["info"]["version"])

        invariants: list[AtomicInvariant] = []

        def _find_line(needle: str) -> int:
            for idx, line in enumerate(raw_lines, start=1):
                if needle in line:
                    return idx
            return 1

        def _walk(obj: Any, trail: str) -> None:
            if isinstance(obj, dict):
                if isinstance(obj.get("properties"), dict):
                    for pname, pschema in obj["properties"].items():
                        if not isinstance(pschema, dict):
                            continue
                        snake = _camel_to_snake(pname)
                        spec = (
                            registry.match_yaml_key(snake)
                            or registry.match_yaml_key(pname)
                            or registry.match_code_identifier(snake)
                        )
                        if spec is None:
                            continue
                        desc = str(pschema.get("description", ""))
                        for bk, op in OPENAPI_BOUND_OPS.items():
                            if bk in pschema and isinstance(pschema[bk], (int, float)):
                                val = float(pschema[bk])
                                if val == 0.0 and op in {Operator.GTE, Operator.GT}:
                                    continue
                                qty = _build_quantity(
                                    spec, val, operator=op, ident=snake, comment=desc, companion_tax_basis=None
                                )
                                if qty:
                                    lno = _find_line(f'"{pname}"')
                                    invariants.append(
                                        AtomicInvariant(
                                            concept_key=spec.key,
                                            concept_label=spec.label,
                                            quantity=qty,
                                            source=ArtifactSource(
                                                path=rel_path,
                                                medium=MediumType.CODE,
                                                line_start=lno,
                                                line_end=lno,
                                                symbol=f"{trail}.{pname}.{bk}",
                                                excerpt=raw_lines[lno - 1].strip()[:240],
                                                doc_version=doc_version,
                                            ),
                                            extraction_method="openapi_schema",
                                            confidence=0.95,
                                        )
                                    )
                for k, v in obj.items():
                    _walk(v, f"{trail}.{k}")
            elif isinstance(obj, list):
                for idx, item in enumerate(obj):
                    _walk(item, f"{trail}[{idx}]")

        _walk(data, "openapi")
        return invariants


class EnvConfigExtractor(BaseExtractor):
    """Extract business threshold overrides from `.env` and `.env.*` deployment files."""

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
            k = m.group("key").lower()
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
            snake = _camel_to_snake(key)
            spec: Optional[ConceptSpec] = (
                registry.match_code_identifier(snake)
                or registry.match_yaml_key(snake)
                or registry.match_csv_metric(snake)
            )
            if spec is None:
                continue
            raw_val = m.group("val").strip()
            lit = _parse_literal(raw_val)
            if lit is None:
                lit = raw_val.strip("'\"")
            comment = (m.group("comment") or "").strip()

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
                        excerpt=stripped[:240],
                        doc_version=doc_version,
                    ),
                    extraction_method="env_config",
                    confidence=0.95,
                )
            )

        return invariants

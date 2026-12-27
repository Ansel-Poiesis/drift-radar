"""TOML (`tomllib`) and Java Spring `.properties` runtime configuration extractors.

Extracts business thresholds, version baselines, companion tax flags, and section/prefix
cohort conditions (e.g. `[tiers.vip]` or `billing.vip.refund-window-days=30`) with zero
external dependencies on Python 3.11+.
"""

from __future__ import annotations

import re
try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:
    try:
        import tomli as tomllib  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]
from pathlib import Path
from typing import Any, Optional

from drift_radar.concepts import ConceptRegistry, ConceptSpec
from drift_radar.conditions import deduplicate_conditions, extract_text_conditions, predicates_to_expr
from drift_radar.extractors.base import BaseExtractor, LineOffsetIndex, rel_posix_path
from drift_radar.extractors.ts_js import _build_quantity, _camel_to_snake, _parse_literal
from drift_radar.models import ArtifactSource, AtomicInvariant, ConditionPredicate, MediumType, Operator
from drift_radar.redaction import is_sensitive_key, redact_secrets
from drift_radar.symbol_table import parse_env_placeholder

IGNORED_TOML_NAMES = {
    "pyproject.toml",
    "cargo.toml",
    "poetry.toml",
    "ruff.toml",
    "mypy.toml",
    "pytest.toml",
    "pipfile",
}

PROP_LINE_RE = re.compile(
    r"^\s*(?P<key>[A-Za-z0-9_.\-]+)\s*(?:=|:)\s*(?P<val>[^#!\n]*?)\s*(?:(?:#|!)(?P<comment>.*))?$"
)


def _normalize_config_key(raw_key: str) -> str:
    return _camel_to_snake(raw_key.strip().replace("-", "_"))


def _match_config_spec(registry: ConceptRegistry, full_key: str, leaf_key: str) -> Optional[ConceptSpec]:
    norm_full = _normalize_config_key(full_key.replace(".", "_"))
    norm_leaf = _normalize_config_key(leaf_key)
    for cand in (full_key.lower(), norm_full, norm_leaf, leaf_key.lower()):
        spec = (
            registry.match_code_identifier(cand)
            or registry.match_yaml_key(cand)
            or registry.match_csv_metric(cand)
        )
        if spec is not None:
            return spec
    return None


def _conditions_from_prefix(prefix_parts: list[str]) -> list[ConditionPredicate]:
    if not prefix_parts:
        return []
    joined = " ".join(p.replace("_", " ").replace("-", " ") for p in prefix_parts)
    return deduplicate_conditions(extract_text_conditions(joined))


def _infer_op(norm_key: str, spec: ConceptSpec) -> Operator:
    if norm_key.startswith(("max_", "upper_")) or norm_key.endswith(("_limit", "_cap", "_max")):
        return Operator.LTE
    if norm_key.startswith(("min_", "lower_")) or norm_key.endswith(("_min", "_minimum", "_threshold")):
        return Operator.GTE
    return spec.default_operator


class TomlConfigExtractor(BaseExtractor):
    """Extract business invariants from `.toml` runtime config files via stdlib `tomllib`."""

    medium = MediumType.CODE
    supported_extensions = (".toml",)

    def can_handle(self, path: Path) -> bool:
        return path.suffix.lower() == ".toml" and path.name.lower() not in IGNORED_TOML_NAMES

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        if tomllib is None:
            return []
        raw_text_exact = path.read_bytes().decode("utf-8", errors="replace")
        line_index = LineOffsetIndex(raw_text_exact)
        raw_text = raw_text_exact.removeprefix("\ufeff")
        raw_lines = raw_text.splitlines()
        rel_path = rel_posix_path(path, root_dir)

        try:
            data = tomllib.loads(raw_text)
        except Exception:
            return []
        if not isinstance(data, dict):
            return []

        doc_version: Optional[str] = None
        effective_date: Optional[str] = None
        companion_tax_basis: Optional[str] = None

        # Pre-scan metadata & companion tax flags across all sections
        def _prescan(obj: Any) -> None:
            nonlocal doc_version, effective_date, companion_tax_basis
            if isinstance(obj, dict):
                for k, v in obj.items():
                    nk = _normalize_config_key(str(k))
                    if isinstance(v, str) and nk in {"policy_version", "rules_version", "billing_policy_version"}:
                        doc_version = v.strip()
                    elif isinstance(v, str) and nk in {"effective_date", "policy_effective_date"}:
                        effective_date = v.strip()
                    elif isinstance(v, bool) and "tax_inclusive" in nk:
                        companion_tax_basis = "tax_inclusive" if v else "tax_exclusive"
                    elif isinstance(v, bool) and "tax_exclusive" in nk:
                        companion_tax_basis = "tax_exclusive" if v else "tax_inclusive"
                    elif isinstance(v, dict):
                        _prescan(v)

        _prescan(data)

        # Build line lookup indexed by section header for accurate multi-section line numbers
        section_starts: dict[str, int] = {"": 1}
        header_re = re.compile(r"^\s*\[([^\[\]]+)\]\s*(?:#.*)?$")
        for idx, line in enumerate(raw_lines, start=1):
            hm = header_re.match(line)
            if hm:
                section_starts[hm.group(1).strip()] = idx

        def _locate_key_line(section: str, key: str) -> int:
            start_idx = section_starts.get(section, 1)
            key_pat = re.compile(rf"^\s*['\"]?{re.escape(key)}['\"]?\s*=")
            for idx in range(start_idx, len(raw_lines) + 1):
                line = raw_lines[idx - 1]
                if idx > start_idx and header_re.match(line):
                    break
                if key_pat.match(line):
                    return idx
            for idx, line in enumerate(raw_lines, start=1):
                if key_pat.match(line):
                    return idx
            return start_idx

        invariants: list[AtomicInvariant] = []

        def _walk(obj: dict[str, Any], trail: list[str]) -> None:
            section_name = ".".join(trail)
            for k, v in obj.items():
                if is_sensitive_key(str(k)):
                    continue
                if isinstance(v, dict):
                    _walk(v, trail + [str(k)])
                    continue
                if isinstance(v, (list, tuple)):
                    continue

                full_key = ".".join(trail + [str(k)])
                spec = _match_config_spec(registry, full_key, str(k))
                if spec is None:
                    continue

                lno = _locate_key_line(section_name, str(k))
                raw_line = raw_lines[lno - 1] if 1 <= lno <= len(raw_lines) else f"{k} = {v}"
                comment = ""
                if "#" in raw_line:
                    comment = redact_secrets(raw_line.split("#", 1)[1].strip())

                norm_leaf = _normalize_config_key(str(k))
                op = _infer_op(norm_leaf, spec)
                val_conv: Any = v
                note: Optional[str] = None
                if isinstance(v, str):
                    ph = parse_env_placeholder(v)
                    if ph is not None:
                        parsed_ph = _parse_literal(ph[1])
                        val_conv = parsed_ph if parsed_ph is not None else ph[1]
                        note = f"占位符 {ph[0]} 默认值"
                    elif spec.dimension not in {"version", "boolean"}:
                        parsed = _parse_literal(v)
                        if parsed is not None:
                            val_conv = parsed

                qty = _build_quantity(
                    spec,
                    val_conv,
                    operator=op,
                    ident=norm_leaf,
                    comment=comment,
                    companion_tax_basis=companion_tax_basis,
                )
                if qty is None:
                    continue

                conds = _conditions_from_prefix(trail)
                toml_span: Optional[tuple[int, int]] = None
                if 1 <= lno <= len(line_index._lines):
                    l_off = line_index.char_offset_from_line_byte_col(lno, 0)
                    l_exact = line_index._lines[lno - 1].rstrip("\r\n")
                    km = re.search(rf"['\"]?{re.escape(str(k))}['\"]?\s*=\s*[^#\r\n]+", l_exact)
                    if km:
                        s_end = km.end()
                        while s_end > km.start() and l_exact[s_end - 1].isspace():
                            s_end -= 1
                        toml_span = (l_off + km.start(), l_off + s_end)
                invariants.append(
                    AtomicInvariant(
                        concept_key=spec.key,
                        concept_label=spec.label,
                        conditions=conds,
                        condition_expr=predicates_to_expr(conds),
                        quantity=qty,
                        source=ArtifactSource(
                            path=rel_path,
                            medium=MediumType.CODE,
                            line_start=lno,
                            line_end=lno,
                            symbol=f"toml.{full_key}",
                            excerpt=redact_secrets(raw_line.strip())[:240],
                            doc_version=doc_version,
                            effective_date=effective_date,
                            span=toml_span,
                        ),
                        extraction_method="toml_config",
                        confidence=0.96,
                        notes=note,
                    )
                )

        _walk(data, [])
        return invariants


class PropertiesConfigExtractor(BaseExtractor):
    """Extract business invariants from Java/Spring `.properties` configuration files."""

    medium = MediumType.CODE
    supported_extensions = (".properties",)

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        raw_text_exact = path.read_bytes().decode("utf-8", errors="replace")
        line_index = LineOffsetIndex(raw_text_exact)
        raw_lines = raw_text_exact.removeprefix("\ufeff").splitlines()
        rel_path = rel_posix_path(path, root_dir)

        doc_version: Optional[str] = None
        effective_date: Optional[str] = None
        companion_tax_basis: Optional[str] = None

        parsed_rows: list[tuple[int, str, str, str, str, Optional[tuple[int, int]]]] = []
        for lno, raw_line in enumerate(raw_lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "!")):
                continue
            m = PROP_LINE_RE.match(raw_line)
            if not m:
                continue
            key = m.group("key").strip()
            raw_val = m.group("val").strip()
            comment = (m.group("comment") or "").strip()
            prop_span: Optional[tuple[int, int]] = None
            if 1 <= lno <= len(line_index._lines):
                l_off = line_index.char_offset_from_line_byte_col(lno, 0)
                bom_shift = 1 if (lno == 1 and raw_text_exact.startswith("\ufeff")) else 0
                prop_span = (l_off + bom_shift + m.start("key"), l_off + bom_shift + m.end("val"))
            parsed_rows.append((lno, key, raw_val, comment, stripped, prop_span))

            norm_leaf = _normalize_config_key(key.split(".")[-1])
            norm_full = _normalize_config_key(key.replace(".", "_"))
            lit = _parse_literal(raw_val)
            if norm_leaf in {"policy_version", "rules_version"} or norm_full in {"policy_version", "rules_version"}:
                doc_version = str(lit if lit is not None else raw_val).strip()
            elif norm_leaf in {"effective_date", "policy_effective_date"}:
                effective_date = str(lit if lit is not None else raw_val).strip()
            elif "tax_inclusive" in norm_full and isinstance(lit, bool):
                companion_tax_basis = "tax_inclusive" if lit else "tax_exclusive"
            elif "tax_exclusive" in norm_full and isinstance(lit, bool):
                companion_tax_basis = "tax_exclusive" if lit else "tax_inclusive"

        invariants: list[AtomicInvariant] = []
        for lno, key, raw_val, comment, stripped, prop_span in parsed_rows:
            if is_sensitive_key(key):
                continue
            parts = [p for p in key.split(".") if p]
            leaf = parts[-1] if parts else key
            if is_sensitive_key(leaf):
                continue
            prefix = parts[:-1]
            spec = _match_config_spec(registry, key, leaf)
            if spec is None:
                continue

            val_src = raw_val
            note: Optional[str] = None
            ph = parse_env_placeholder(val_src)
            if ph is not None:
                val_src = ph[1]
                note = f"占位符 {ph[0]} 默认值"

            lit = _parse_literal(val_src)
            if lit is None:
                lit = val_src.strip("'\"")

            norm_leaf = _normalize_config_key(leaf)
            op = _infer_op(norm_leaf, spec)
            qty = _build_quantity(
                spec,
                lit,
                operator=op,
                ident=norm_leaf,
                comment=redact_secrets(comment),
                companion_tax_basis=companion_tax_basis,
            )
            if qty is None:
                continue

            conds = _conditions_from_prefix(prefix)
            invariants.append(
                AtomicInvariant(
                    concept_key=spec.key,
                    concept_label=spec.label,
                    conditions=conds,
                    condition_expr=predicates_to_expr(conds),
                    quantity=qty,
                    source=ArtifactSource(
                        path=rel_path,
                        medium=MediumType.CODE,
                        line_start=lno,
                        line_end=lno,
                        symbol=f"prop.{key}",
                        excerpt=redact_secrets(stripped)[:240],
                        doc_version=doc_version,
                        effective_date=effective_date,
                        span=prop_span,
                    ),
                    extraction_method="properties_config",
                    confidence=0.96,
                    notes=note,
                )
            )

        return invariants

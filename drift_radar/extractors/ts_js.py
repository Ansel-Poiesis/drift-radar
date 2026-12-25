"""TypeScript and JavaScript rule extractor for frontend/Node business configs and Zod schemas."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Optional

from drift_radar.concepts import ConceptRegistry, ConceptSpec
from drift_radar.extractors.base import BaseExtractor, rel_posix_path
from drift_radar.models import ArtifactSource, AtomicInvariant, MediumType, Operator
from drift_radar.normalizer import (
    detect_tax_basis,
    detect_temporal_polarity,
    normalize_boolean,
    normalize_currency,
    normalize_duration,
    normalize_operator,
    normalize_rate,
    normalize_version,
)

# export const MAX_REFUND_WINDOW_DAYS = 14;  or  const limit: number = 5000;
TS_CONST_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)"
    r"(?:\s*:\s*[^=]+)?\s*=\s*(?P<val>[^;]+?)\s*;?\s*(?://(?P<comment>.*))?$"
)

# Object / interface default literal: autoApproveRefundLimit: 5000,
TS_PROP_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*(?P<val>(?:true|false|['\"][^'\"]+['\"]|-?\d+(?:\.\d+)?))\s*,?\s*(?://(?P<comment>.*))?$"
)

# Zod field schema: refundWindowDays: z.number().max(14)
ZOD_BOUND_RE = re.compile(
    r"(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*z\.number\(\)[^;\n]*?\.(?P<method>max|min|lte|gte|lt|gt)\(\s*(?P<num>\d+(?:\.\d+)?)\s*\)"
)

# Conditional guard: if (daysSincePurchase <= 14)
TS_COMPARE_RE = re.compile(
    r"\b(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*(?P<op><=|>=|<|>|===|==|!==|!=)\s*(?P<num>\d+(?:\.\d+)?)\b"
)

VERSION_COMMENT_RE = re.compile(
    r"(?:policy[_\s-]*version|策略版本|制度版本)\s*[:：=]\s*['\"]?(v?\d+(?:\.\d+){1,3})['\"]?",
    re.IGNORECASE,
)


def _camel_to_snake(name: str) -> str:
    s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def _parse_literal(raw: str) -> Optional[bool | float | str]:
    cleaned = raw.strip()
    if cleaned.lower() == "true":
        return True
    if cleaned.lower() == "false":
        return False
    if (cleaned.startswith('"') and cleaned.endswith('"')) or (
        cleaned.startswith("'") and cleaned.endswith("'")
    ):
        return cleaned[1:-1]
    try:
        return float(cleaned.replace("_", ""))
    except ValueError:
        return None


def _build_quantity(
    spec: ConceptSpec,
    value: bool | float | str,
    *,
    operator: Operator,
    ident: str,
    comment: str,
    companion_tax_basis: Optional[str],
):
    ctx = f"{ident} {comment}".strip()
    if spec.dimension == "version":
        return normalize_version(str(value))
    if spec.dimension == "boolean":
        if isinstance(value, bool):
            return normalize_boolean(value, context_text=ctx)
        return normalize_boolean(str(value), context_text=ctx)
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None

    if spec.dimension == "duration":
        unit = "工作日" if ("business" in ctx.lower() or "working" in ctx.lower() or "工作日" in ctx) else "自然日"
        explicit_basis = "business_day" if unit == "工作日" else None
        pol = detect_temporal_polarity(ctx)
        qty = normalize_duration(
            value,
            unit,
            operator=operator,
            context_text=ctx,
            explicit_basis=explicit_basis,
            raw_value=f"{value:g}",
        )
        if pol and not qty.polarity:
            qty.polarity = pol
        return qty

    if spec.dimension == "currency":
        unit = "万元" if ("wan" in ident.lower() or "万元" in comment) else "元"
        return normalize_currency(
            value,
            unit,
            operator=operator,
            context_text=ctx,
            explicit_basis=companion_tax_basis,
            raw_value=f"{value:g}",
        )

    if spec.dimension == "rate":
        explicit_tax = detect_tax_basis(ctx) or companion_tax_basis
        return normalize_rate(
            value,
            "",
            operator=operator,
            context_text=ctx,
            explicit_basis=explicit_tax,
            raw_value=f"{value:g}",
        )
    return None


class TypeScriptCodeExtractor(BaseExtractor):
    """Extract business constants, object configs, Zod bounds, and guards from TS/JS files."""

    medium = MediumType.CODE
    supported_extensions = (".ts", ".tsx", ".js", ".mjs", ".cjs")

    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        text = path.read_text(encoding="utf-8-sig")
        lines = text.splitlines()
        rel_path = rel_posix_path(path, root_dir)

        doc_version: Optional[str] = None
        companion_tax_basis: Optional[str] = None
        invariants: list[AtomicInvariant] = []

        # Pass 1: discover file-level version and tax-basis flags
        for raw_line in lines:
            vm = VERSION_COMMENT_RE.search(raw_line)
            if vm and doc_version is None:
                doc_version = vm.group(1)
            cm = TS_CONST_RE.match(raw_line) or TS_PROP_RE.match(raw_line)
            if cm:
                snake = _camel_to_snake(cm.group("name"))
                lit = _parse_literal(cm.group("val"))
                if "policy_version" in snake or "rules_version" in snake:
                    if isinstance(lit, str) and doc_version is None:
                        doc_version = lit
                if "tax_inclusive" in snake and isinstance(lit, bool):
                    companion_tax_basis = "tax_inclusive" if lit else "tax_exclusive"

        seen_line_keys: set[tuple[int, str]] = set()

        for lineno, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("//") or stripped.startswith("*"):
                continue

            # 1. Zod schema bounds
            zm = ZOD_BOUND_RE.search(raw_line)
            if zm:
                ident = zm.group("name")
                snake = _camel_to_snake(ident)
                spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                if spec is not None:
                    method = zm.group("method").lower()
                    num = float(zm.group("num"))
                    op = normalize_operator(method, default=spec.default_operator)
                    if not (num == 0.0 and op in {Operator.GTE, Operator.GT}):
                        qty = _build_quantity(
                            spec,
                            num,
                            operator=op,
                            ident=snake,
                            comment=raw_line,
                            companion_tax_basis=companion_tax_basis,
                        )
                        if qty is not None and (lineno, spec.key) not in seen_line_keys:
                            seen_line_keys.add((lineno, spec.key))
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
                                        symbol=f"zod.{ident}.{method}",
                                        excerpt=stripped[:240],
                                        doc_version=doc_version,
                                    ),
                                    extraction_method="ts_zod_schema",
                                    confidence=0.95,
                                )
                            )
                            continue

            # 2. Const / object property assignments
            am = TS_CONST_RE.match(raw_line) or TS_PROP_RE.match(raw_line)
            if am:
                ident = am.group("name")
                snake = _camel_to_snake(ident)
                comment = (am.group("comment") or "").strip()
                lit = _parse_literal(am.group("val"))
                spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                if spec is not None and lit is not None:
                    qty = _build_quantity(
                        spec,
                        lit,
                        operator=spec.default_operator,
                        ident=snake,
                        comment=comment,
                        companion_tax_basis=companion_tax_basis,
                    )
                    if qty is not None and (lineno, spec.key) not in seen_line_keys:
                        seen_line_keys.add((lineno, spec.key))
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
                                    symbol=ident,
                                    excerpt=stripped[:240],
                                    doc_version=doc_version,
                                ),
                                extraction_method="ts_constant",
                                confidence=0.95,
                            )
                        )
                        continue

            # 3. Inline conditional threshold guards
            for cmp_match in TS_COMPARE_RE.finditer(raw_line):
                ident = cmp_match.group("name")
                snake = _camel_to_snake(ident)
                spec = registry.match_code_identifier(snake) or registry.match_code_identifier(ident)
                if spec is None:
                    continue
                op_raw = cmp_match.group("op")
                if op_raw == "===":
                    op_raw = "=="
                elif op_raw == "!==":
                    op_raw = "!="
                op = normalize_operator(op_raw, default=spec.default_operator)
                num = float(cmp_match.group("num"))
                if num == 0.0 and op in {Operator.GTE, Operator.GT}:
                    continue
                qty = _build_quantity(
                    spec,
                    num,
                    operator=op,
                    ident=snake,
                    comment=raw_line,
                    companion_tax_basis=companion_tax_basis,
                )
                if qty is not None and (lineno, spec.key) not in seen_line_keys:
                    seen_line_keys.add((lineno, spec.key))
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
                                symbol=f"guard.{ident}",
                                excerpt=stripped[:240],
                                doc_version=doc_version,
                            ),
                            extraction_method="ts_compare",
                            confidence=0.9,
                        )
                    )

        return invariants

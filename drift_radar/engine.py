"""Cross-medium invariant graph and contradiction compiler (v3.0 with isolated Z3 SMT, refinement proofs & star clusters)."""

from __future__ import annotations

import hashlib
import math
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import yaml

from drift_radar import __version__
from drift_radar.cache import (
    EXTRA_IGNORED_DIRS,
    IncrementalIRCache,
    compute_context_fingerprint,
    default_cache_db,
    load_gitignore_matcher,
)
from drift_radar.concepts import AuthorityPolicy, ConceptRegistry, ProjectPolicyConfig
from drift_radar.extractors.base import ExtractorRegistry
from drift_radar.history import finding_fingerprint
from drift_radar.llm_discovery import SemanticDiscoverer, materialize_discovered_invariants
from drift_radar.models import (
    ArtifactSummary,
    AtomicInvariant,
    ConflictType,
    ContradictionFinding,
    MediumType,
    Operator,
    PatchSuggestion,
    ScanReport,
    Severity,
    SEVERITY_RANK,
)
from drift_radar.normalizer import compare_version_tuples, normalize_version
from drift_radar.redaction import is_sensitive_key, redact_secrets
from drift_radar.smt_solver import (
    canonical_condition_expr_key,
    check_invariants_overlap,
    detect_concept_deadlocks,
    detect_tier_inversions,
    evaluate_cross_concept_assertions,
    solve_smt_conflict,
)
from drift_radar.solver import compute_refinement_relation, should_enforce_non_negative
from drift_radar.suppressions import (
    apply_suppressions,
    load_ledger_suppressions,
    scan_inline_suppressions,
)
from drift_radar.symbol_table import ProjectSymbolTable

IGNORED_DIRS = {
    ".git",
    ".github",
    ".driftradar",
    ".references",
    "__pycache__",
    ".pytest_cache",
    ".runtime",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "coverage",
    ".mypy_cache",
    "runs",
} | EXTRA_IGNORED_DIRS

IGNORED_FILES = {
    ".driftradar.yaml",
    ".driftradar.yml",
    ".driftradar-ignore.yaml",
    ".driftradar-ignore.yml",
    "pyproject.toml",
    "package-lock.json",
    "pnpm-lock.yaml",
    "tsconfig.json",
    "metrics.json",
    "manifest.json",
    "eval_report.json",
    "eval_report.md",
}

MEDIUM_AUTHORITY: dict[MediumType, int] = {
    MediumType.DOC: 4,
    MediumType.TABLE: 3,
    MediumType.CODE: 2,
    MediumType.PROMPT: 1,
}

METHOD_PRIORITY: dict[str, int] = {
    "ast_constant": 1,
    "ast_env_default": 1,
    "ts_constant": 1,
    "ts_env_default": 1,
    "go_constant": 1,
    "java_constant": 1,
    "env_config": 1,
    "toml_config": 1,
    "properties_config": 1,
    "yaml_config": 1,
    "json_config": 1,
    "sql_metadata": 1,
    "doc_metadata": 1,
    "yaml_scalar": 1,
    "json_scalar": 1,
    "csv_row": 1,
    "xlsx_row": 1,
    "sql_check": 2,
    "openapi_schema": 2,
    "java_annotation": 2,
    "doc_clause_regex": 2,
    "doc_clause_regex_table": 1,
    "docx_clause": 2,
    "docx_clause_table": 1,
    "pdf_clause": 2,
    "pdf_clause_table": 1,
    "yaml_prompt_text": 2,
    "json_prompt_text": 2,
    "ast_pydantic_field": 3,
    "ts_zod_schema": 3,
    "sql_default": 3,
    "yaml_tool_schema": 3,
    "json_tool_schema": 3,
    "ast_compare": 4,
    "ts_compare": 4,
    "go_compare": 4,
    "java_compare": 4,
    "open_discovery": 5,
    "llm_semantic_discovery": 6,
}

_QPS_RE = re.compile(r"(?i)(?:qps|req(?:uests?)?\s*/\s*s(?:ec(?:ond)?)?|次\s*/\s*秒)")
_RPM_RE = re.compile(r"(?i)(?:rpm|req(?:uests?)?\s*/\s*min(?:ute)?|次\s*/\s*分(?:钟)?)")


def _parse_version_sort_key(ver_str: Optional[str]) -> tuple[int, ...]:
    if not ver_str:
        return (0,)
    q = normalize_version(ver_str)
    if q and q.version_tuple:
        return q.version_tuple
    return (0,)


def _authority_sort_key(
    inv: AtomicInvariant,
    authority: Optional[AuthorityPolicy] = None,
) -> tuple[int, str, tuple[int, ...], int, str]:
    """Higher tuple means higher authoritative priority as canonical baseline."""
    path_prio = authority.path_rank(inv.source.path) if authority is not None else 0
    eff = inv.source.effective_date or ""
    ver = _parse_version_sort_key(inv.source.doc_version)
    med = (
        authority.medium_rank(inv.source.medium)
        if authority is not None
        else MEDIUM_AUTHORITY.get(inv.source.medium, 0)
    )
    return (path_prio, eff, ver, med, "")


def _is_upper_bound(op: Operator) -> bool:
    return op in {Operator.LTE, Operator.LT}


def _is_lower_bound(op: Operator) -> bool:
    return op in {Operator.GTE, Operator.GT}


def _full_cond_sig(inv: AtomicInvariant) -> tuple[tuple[tuple[str, str, str], ...], str]:
    return (inv.condition_signature(), canonical_condition_expr_key(inv.condition_expr))


def _load_refinement_policy(root_dir: Path) -> dict[str, Any]:
    """Load optional `refinement_policy` block from `.driftradar.yaml` without mutating concepts.py."""
    for name in (".driftradar.yaml", ".driftradar.yml"):
        cfg_path = root_dir / name
        if cfg_path.is_file():
            try:
                data = yaml.safe_load(cfg_path.read_text(encoding="utf-8-sig")) or {}
            except Exception:
                return {}
            if isinstance(data, dict) and isinstance(data.get("refinement_policy"), dict):
                return dict(data["refinement_policy"])
            return {}
    return {}


def _sanitize_and_canonicalize_invariants(invariants: list[AtomicInvariant]) -> list[AtomicInvariant]:
    """Defense-in-depth secret redaction + throughput rate canonicalization at IR boundary."""
    cleaned: list[AtomicInvariant] = []
    for inv in invariants:
        if inv.source.symbol and is_sensitive_key(inv.source.symbol):
            continue
        inv.source.excerpt = redact_secrets(inv.source.excerpt)
        # Defensive throughput normalization if an extractor emitted raw `qps`/`rpm` inside `count`
        q = inv.quantity
        if q.dimension == "count" and q.value is not None:
            raw_probe = f"{q.raw_value} {inv.source.symbol or ''}"
            if _QPS_RE.search(raw_probe):
                inv.quantity = q.model_copy(
                    update={
                        "dimension": "throughput",
                        "canonical_unit": "req_per_sec",
                        "comparable_value": float(q.value),
                    }
                )
            elif _RPM_RE.search(raw_probe):
                inv.quantity = q.model_copy(
                    update={
                        "dimension": "throughput",
                        "canonical_unit": "req_per_min",
                        "comparable_value": float(q.value) / 60.0,
                    }
                )
        cleaned.append(inv)
    return cleaned


def _merge_compatible_bilateral_bounds(file_invs: list[AtomicInvariant]) -> list[AtomicInvariant]:
    """Merge compatible lower+upper bounds from the same file/concept/condition into a single Operator.BETWEEN.

    Eliminates false-positive POLARITY_CONFLICT on valid bilateral bounds such as Pydantic `Field(ge=1, le=30)`
    or SQL `CHECK (x >= 1 AND x <= 30)`, while leaving empty-intersection bounds (e.g. `ge=30, le=7`) unmerged
    so they surface as formal UNSAT deadlocks.
    """
    if len(file_invs) < 2:
        return file_invs

    # Partition into compatible groups by (dimension, currency_unit, basis, polarity)
    def _compat_key(inv: AtomicInvariant) -> tuple[str, str, str, str]:
        q = inv.quantity
        u = q.canonical_unit if q.dimension == "currency" else ""
        return (q.dimension, u, q.basis or "", q.polarity or "")

    groups: dict[tuple[str, str, str, str], list[AtomicInvariant]] = defaultdict(list)
    for inv in file_invs:
        groups[_compat_key(inv)].append(inv)

    merged_out: list[AtomicInvariant] = []
    for _ckey, grp in groups.items():
        lowers = [i for i in grp if _is_lower_bound(i.quantity.operator)]
        uppers = [i for i in grp if _is_upper_bound(i.quantity.operator)]
        others = [i for i in grp if not _is_lower_bound(i.quantity.operator) and not _is_upper_bound(i.quantity.operator)]

        if not lowers or not uppers:
            merged_out.extend(grp)
            continue

        # Only merge when there is a single consistent lower value and single consistent upper value
        # (if there are conflicting lowers or conflicting uppers, keep them so intra-file drift is caught!)
        lo_vals = {
            (round(float(i.quantity.comparable_value if i.quantity.comparable_value is not None else i.quantity.value), 9), i.quantity.operator)  # type: ignore[arg-type]
            for i in lowers
            if (i.quantity.comparable_value is not None or i.quantity.value is not None)
        }
        hi_vals = {
            (round(float(i.quantity.comparable_value if i.quantity.comparable_value is not None else i.quantity.value), 9), i.quantity.operator)  # type: ignore[arg-type]
            for i in uppers
            if (i.quantity.comparable_value is not None or i.quantity.value is not None)
        }
        if len(lo_vals) != 1 or len(hi_vals) != 1:
            merged_out.extend(grp)
            continue

        lo_inv = lowers[0]
        hi_inv = uppers[0]
        lo_comp = float(lo_inv.quantity.comparable_value if lo_inv.quantity.comparable_value is not None else lo_inv.quantity.value)  # type: ignore[arg-type]
        hi_comp = float(hi_inv.quantity.comparable_value if hi_inv.quantity.comparable_value is not None else hi_inv.quantity.value)  # type: ignore[arg-type]
        lo_inc = lo_inv.quantity.operator == Operator.GTE
        hi_inc = hi_inv.quantity.operator == Operator.LTE

        non_empty = (lo_comp < hi_comp - 1e-9) or (
            math.isclose(lo_comp, hi_comp, rel_tol=0.0, abs_tol=1e-9) and lo_inc and hi_inc
        )
        if not non_empty:
            # Empty intersection (e.g. ge=30 and le=7) -> leave unmerged to trigger POLARITY_CONFLICT + UNSAT deadlock!
            merged_out.extend(grp)
            continue

        lo_raw_val = lo_inv.quantity.value if lo_inv.quantity.value is not None else lo_comp
        hi_raw_val = hi_inv.quantity.value if hi_inv.quantity.value is not None else hi_comp
        lb = "[" if lo_inc else "("
        rb = "]" if hi_inc else ")"
        primary_src = lo_inv.source if lo_inv.source.line_start <= hi_inv.source.line_start else hi_inv.source
        combined_src = primary_src.model_copy(
            update={
                "line_start": min(lo_inv.source.line_start, hi_inv.source.line_start),
                "line_end": max(lo_inv.source.line_end, hi_inv.source.line_end),
                "span": None if lo_inv.source.span != hi_inv.source.span else primary_src.span,
            }
        )
        merged_qty = lo_inv.quantity.model_copy(
            update={
                "raw_value": f"{lb}{lo_inv.quantity.raw_value}, {hi_inv.quantity.raw_value}{rb}",
                "value": float(lo_raw_val),
                "upper_value": float(hi_raw_val),
                "comparable_value": lo_comp,
                "comparable_upper": hi_comp,
                "lower_inclusive": lo_inc,
                "upper_inclusive": hi_inc,
                "operator": Operator.BETWEEN,
            }
        )
        merge_note = f"同文件双边区间归并: L{lo_inv.source.line_start} ∧ L{hi_inv.source.line_start}"
        merged_inv = lo_inv.model_copy(
            update={
                "quantity": merged_qty,
                "source": combined_src,
                "notes": f"{lo_inv.notes}; {merge_note}" if lo_inv.notes else merge_note,
            }
        )
        merged_out.append(merged_inv)
        merged_out.extend(others)

    return merged_out


def _build_concept_clusters(
    invariants: list[AtomicInvariant],
    findings: list[ContradictionFinding],
    authority: Optional[AuthorityPolicy] = None,
) -> list[dict[str, Any]]:
    """Aggregate per-concept star topology: 1 authoritative anchor -> K drifting nodes + aligned nodes."""
    auth_key = lambda inv: _authority_sort_key(inv, authority)
    by_concept: dict[tuple[str, str], list[AtomicInvariant]] = defaultdict(list)
    for inv in invariants:
        by_concept[(inv.concept_key, inv.scope)].append(inv)

    findings_by_concept: dict[tuple[str, str], list[ContradictionFinding]] = defaultdict(list)
    for f in findings:
        findings_by_concept[(f.concept_key, f.left.scope)].append(f)

    clusters: list[dict[str, Any]] = []
    for (concept_key, scope), group in sorted(by_concept.items()):
        # Deduplicate to one representative per (path, full_cond_sig)
        by_file: dict[tuple[str, Any], list[AtomicInvariant]] = defaultdict(list)
        for inv in group:
            by_file[(inv.source.path, _full_cond_sig(inv))].append(inv)
        reps: list[AtomicInvariant] = []
        for items in by_file.values():
            items.sort(key=lambda x: (METHOD_PRIORITY.get(x.extraction_method, 9), x.source.line_start))
            reps.append(items[0])

        reps.sort(key=lambda x: (x.source.path, x.source.line_start))
        reps.sort(key=auth_key, reverse=True)
        anchor = reps[0]

        c_findings = findings_by_concept.get((concept_key, scope), [])
        drifting_map: dict[str, dict[str, Any]] = {}
        for f in c_findings:
            # Identify the non-anchor side (or right side for intra-file/symmetric findings)
            target_inv = (
                f.right
                if f.left.source.location_label == anchor.source.location_label
                else (f.left if f.right.source.location_label == anchor.source.location_label else f.right)
            )
            loc = target_inv.source.location_label
            entry = drifting_map.get(loc)
            auto_patchable = any(ps.auto_applicable for ps in f.patch_suggestions)
            if entry is None:
                drifting_map[loc] = {
                    "path": target_inv.source.path,
                    "location": loc,
                    "medium": target_inv.source.medium.value,
                    "display": target_inv.quantity.display_compact(),
                    "conditions": target_inv.condition_display(),
                    "finding_ids": [f.id],
                    "severity": f.severity.value,
                    "conflict_types": [f.conflict_type.value],
                    "refinement_relation": f.refinement_relation,
                    "auto_patchable": auto_patchable,
                }
            else:
                if f.id not in entry["finding_ids"]:
                    entry["finding_ids"].append(f.id)
                if f.conflict_type.value not in entry["conflict_types"]:
                    entry["conflict_types"].append(f.conflict_type.value)
                if SEVERITY_RANK[f.severity] > SEVERITY_RANK[Severity(entry["severity"])]:
                    entry["severity"] = f.severity.value
                entry["auto_patchable"] = entry["auto_patchable"] or auto_patchable

        drifting_locs = set(drifting_map.keys())
        aligned_nodes = [
            {
                "path": r.source.path,
                "location": r.source.location_label,
                "medium": r.source.medium.value,
                "display": r.quantity.display_compact(),
                "conditions": r.condition_display(),
            }
            for r in reps[1:]
            if r.source.location_label not in drifting_locs
        ]
        max_sev: Optional[str] = None
        if c_findings:
            best_sev = max((f.severity for f in c_findings), key=lambda s: SEVERITY_RANK[s])
            max_sev = best_sev.value

        drifting_paths = {d["path"] for d in drifting_map.values()}
        clusters.append(
            {
                "concept_key": concept_key,
                "concept_label": anchor.concept_label,
                "scope": scope,
                "dimension": anchor.quantity.dimension,
                "anchor": {
                    "path": anchor.source.path,
                    "location": anchor.source.location_label,
                    "medium": anchor.source.medium.value,
                    "display": anchor.quantity.display_compact(),
                    "conditions": anchor.condition_display(),
                },
                "drifting_nodes": list(drifting_map.values()),
                "aligned_nodes": aligned_nodes,
                "finding_ids": [f.id for f in c_findings],
                "finding_count": len(c_findings),
                "max_severity": max_sev,
                "min_fixes_required": len(drifting_paths),
            }
        )

    clusters.sort(
        key=lambda c: (
            -(SEVERITY_RANK[Severity(c["max_severity"])] if c["max_severity"] else 0),
            -c["finding_count"],
            c["concept_key"],
            c["scope"],
        )
    )
    return clusters


class DriftCompiler:
    """Scans heterogeneous enterprise artifacts and compiles cross-medium contradictions."""

    def __init__(
        self,
        extractor_registry: Optional[ExtractorRegistry] = None,
        concept_registry: Optional[ConceptRegistry] = None,
        discoverer: Optional[SemanticDiscoverer] = None,
        open_discovery: bool = False,
        attach_patches: bool = True,
        use_cache: bool = False,
        respect_gitignore: bool = True,
        cache_dir: Optional[Path] = None,
    ) -> None:
        self.extractor_registry = extractor_registry or ExtractorRegistry.default()
        self.concept_registry = concept_registry
        self.discoverer = discoverer
        self.open_discovery = open_discovery
        self.attach_patches = attach_patches
        self.use_cache = use_cache
        self.respect_gitignore = respect_gitignore
        self.cache_dir = Path(cache_dir).resolve() if cache_dir is not None else None

    def discover_files(self, target_dir: Path) -> list[Path]:
        if target_dir.is_file():
            return [target_dir]

        import fnmatch
        import os

        policy_cfg = ConceptRegistry.load_project_policy(target_dir)
        exclude_globs = list(policy_cfg.exclude)
        gi_ignored = load_gitignore_matcher(target_dir) if self.respect_gitignore else (lambda _r, _d: False)

        files: list[Path] = []
        for dirpath, dirnames, filenames in os.walk(target_dir):
            cur_dir = Path(dirpath)
            rel_dir = cur_dir.relative_to(target_dir)
            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                if d in IGNORED_DIRS:
                    continue
                d_rel = (rel_dir / d).as_posix() if str(rel_dir) != "." else d
                if gi_ignored(d_rel, True):
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                if fname.lower() in IGNORED_FILES:
                    continue
                path = cur_dir / fname
                rel_posix = (rel_dir / fname).as_posix() if str(rel_dir) != "." else fname
                if gi_ignored(rel_posix, False):
                    continue
                if exclude_globs and any(fnmatch.fnmatch(rel_posix, g) for g in exclude_globs):
                    continue
                if self.extractor_registry.find_extractor(path) is not None:
                    files.append(path)
        return files

    def scan(self, target: str | Path) -> ScanReport:
        target_path = Path(target).resolve()
        root_dir = target_path.parent if target_path.is_file() else target_path
        registry = self.concept_registry or ConceptRegistry.for_project(root_dir)
        policy_cfg = ConceptRegistry.load_project_policy(root_dir)
        refinement_policy = _load_refinement_policy(root_dir)

        files = self.discover_files(target_path)
        symbol_table = ProjectSymbolTable.build(files, root_dir)
        all_invariants: list[AtomicInvariant] = []
        artifacts: list[ArtifactSummary] = []
        warnings: list[str] = []
        cache_hits = 0
        cache_misses = 0
        file_digests: list[tuple[str, str]] = []

        ir_cache: Optional[IncrementalIRCache] = None
        if self.use_cache and self.discoverer is None and target_path.is_dir():
            ctx_fp = compute_context_fingerprint(root_dir, symbol_table.fingerprint(), f"{__version__}:ir3")
            cache_db = (self.cache_dir / "cache.db") if self.cache_dir is not None else default_cache_db(root_dir)
            ir_cache = IncrementalIRCache(cache_db, ctx_fp)

        binary_exts = {".pdf", ".docx", ".xlsx", ".xlsm"}
        try:
            for file_path in files:
                extractor = self.extractor_registry.find_extractor(file_path)
                if extractor is None:
                    continue
                rel_key = (
                    file_path.relative_to(root_dir).as_posix()
                    if root_dir in file_path.parents or file_path == root_dir
                    else file_path.name
                )
                extracted: Optional[list[AtomicInvariant]] = None
                file_meta = None
                if ir_cache is not None:
                    extracted, file_meta = ir_cache.get(file_path, rel_key)
                    if file_meta is not None:
                        file_digests.append((rel_key, file_meta[2]))
                    if extracted is not None:
                        cache_hits += 1

                if extracted is None:
                    if ir_cache is not None:
                        cache_misses += 1
                    try:
                        try:
                            extracted = extractor.extract(file_path, root_dir, registry, symbol_table=symbol_table)  # type: ignore[call-arg]
                        except TypeError:
                            extracted = extractor.extract(file_path, root_dir, registry)
                    except Exception as exc:
                        warnings.append(f"跳过异常文件 {rel_key}: {type(exc).__name__}: {exc}")
                        continue
                    extracted = _sanitize_and_canonicalize_invariants(extracted)
                    if ir_cache is not None:
                        ir_cache.put(rel_key, file_meta, extracted)
                else:
                    extracted = _sanitize_and_canonicalize_invariants(extracted)

                if self.discoverer is not None and file_path.suffix.lower() not in binary_exts:
                    raw_text = file_path.read_text(encoding="utf-8-sig", errors="replace")
                    rel_p = file_path.relative_to(root_dir).as_posix()
                    existing_keys = {inv.concept_key for inv in extracted}
                    proposals = self.discoverer.propose_candidates(
                        rel_path=rel_p,
                        medium=extractor.medium,
                        content=raw_text,
                        existing_concepts=sorted(existing_keys),
                    )
                    discovered = materialize_discovered_invariants(
                        proposals,
                        path=file_path,
                        root_dir=root_dir,
                        medium=extractor.medium,
                        existing_keys_in_file=existing_keys,
                    )
                    extracted.extend(_sanitize_and_canonicalize_invariants(discovered))
                all_invariants.extend(extracted)

                doc_ver = next((inv.source.doc_version for inv in extracted if inv.source.doc_version), None)
                eff_date = next((inv.source.effective_date for inv in extracted if inv.source.effective_date), None)
                rel_path = (
                    extracted[0].source.path
                    if extracted
                    else file_path.relative_to(root_dir).as_posix()
                )
                artifacts.append(
                    ArtifactSummary(
                        path=rel_path,
                        medium=extracted[0].source.medium if extracted else extractor.medium,
                        invariant_count=len(extracted),
                        doc_version=doc_ver,
                        effective_date=eff_date,
                    )
                )

            # Optional deterministic zero-config open-domain concept clustering (wired into WAL cache!)
            if self.open_discovery:
                open_invs: Optional[list[AtomicInvariant]] = None
                od_fp = ""
                if ir_cache is not None:
                    h_od = hashlib.sha256()
                    h_od.update(ir_cache.context_fingerprint.encode("utf-8"))
                    for rk, dig in sorted(file_digests):
                        h_od.update(f"{rk}:{dig}\n".encode("utf-8"))
                    h_od.update(f"known:{len(all_invariants)}".encode("utf-8"))
                    od_fp = h_od.hexdigest()[:24]
                    cached_od = ir_cache.get_blob("__open_discovery_invariants__", od_fp)
                    if isinstance(cached_od, list):
                        try:
                            open_invs = [AtomicInvariant.model_validate(item) for item in cached_od]
                        except Exception:
                            open_invs = None

                if open_invs is None:
                    from drift_radar.open_discovery import discover_open_domain_invariants

                    open_invs = _sanitize_and_canonicalize_invariants(
                        discover_open_domain_invariants(files, root_dir, all_invariants)
                    )
                    if ir_cache is not None and od_fp:
                        ir_cache.put_blob(
                            "__open_discovery_invariants__",
                            od_fp,
                            [inv.model_dump(mode="json") for inv in open_invs],
                        )

                if open_invs:
                    all_invariants.extend(open_invs)
                    counts_by_path: dict[str, int] = defaultdict(int)
                    for inv in open_invs:
                        counts_by_path[inv.source.path] += 1
                    for art in artifacts:
                        art.invariant_count += counts_by_path.get(art.path, 0)
        finally:
            if ir_cache is not None:
                ir_cache.close()

        # Assign deterministic sequential IDs
        all_invariants.sort(
            key=lambda x: (x.source.path, x.source.line_start, x.concept_key, x.extraction_method)
        )
        for idx, inv in enumerate(all_invariants, start=1):
            inv.id = f"INV-{idx:03d}"

        findings, deadlocks = self._compile_contradictions(
            all_invariants,
            registry,
            policy_cfg=policy_cfg,
            refinement_policy=refinement_policy,
            warnings_out=warnings,
        )

        # Apply expiring ledger + inline suppressions (expired rules automatically re-trigger!)
        suppression_rules = load_ledger_suppressions(root_dir) + scan_inline_suppressions(files, root_dir)
        findings, suppressed_findings, expired_suppressions = apply_suppressions(findings, suppression_rules)
        for idx, f in enumerate(findings, start=1):
            f.id = f"DRF-{idx:03d}"
            f.fingerprint = finding_fingerprint(f)

        if self.attach_patches and findings:
            try:
                from drift_radar.patcher import enrich_findings_with_patches

                enrich_findings_with_patches(
                    findings, root_dir, all_invariants, authority=policy_cfg.authority
                )
            except ImportError:
                pass

        concept_clusters = _build_concept_clusters(all_invariants, findings, authority=policy_cfg.authority)

        stats: dict[str, int] = {
            "artifacts_scanned": len(artifacts),
            "invariants_extracted": len(all_invariants),
            "findings_total": len(findings),
            "suppressed_total": len(suppressed_findings),
            "expired_suppressions": len(expired_suppressions),
            "deadlocks_total": len(deadlocks),
            "concept_clusters_total": len(concept_clusters),
            "smt_verified": sum(1 for f in findings if f.smt_verified),
            "strict_refinements": sum(1 for f in findings if f.refinement_relation == "strict_refinement"),
            "critical": sum(1 for f in findings if f.severity == Severity.CRITICAL),
            "high": sum(1 for f in findings if f.severity == Severity.HIGH),
            "medium": sum(1 for f in findings if f.severity == Severity.MEDIUM),
            "low": sum(1 for f in findings if f.severity == Severity.LOW),
            "value_conflict": sum(1 for f in findings if f.conflict_type == ConflictType.VALUE_CONFLICT),
            "polarity_conflict": sum(1 for f in findings if f.conflict_type == ConflictType.POLARITY_CONFLICT),
            "unit_basis_conflict": sum(1 for f in findings if f.conflict_type == ConflictType.UNIT_BASIS_CONFLICT),
            "version_drift": sum(1 for f in findings if f.conflict_type == ConflictType.VERSION_DRIFT),
            "invariant_violation": sum(1 for f in findings if f.conflict_type == ConflictType.INVARIANT_VIOLATION),
            "cache_hits": cache_hits,
            "cache_misses": cache_misses,
        }

        return ScanReport(
            project_root=root_dir.as_posix(),
            generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            engine_version=__version__,
            artifacts=artifacts,
            invariants=all_invariants,
            findings=findings,
            suppressed_findings=suppressed_findings,
            expired_suppressions=expired_suppressions,
            deadlocks=deadlocks,
            concept_clusters=concept_clusters,
            warnings=warnings,
            stats=stats,
        )

    def _compile_contradictions(
        self,
        invariants: list[AtomicInvariant],
        registry: ConceptRegistry,
        policy_cfg: Optional[ProjectPolicyConfig] = None,
        refinement_policy: Optional[dict[str, Any]] = None,
        warnings_out: Optional[list[str]] = None,
    ) -> tuple[list[ContradictionFinding], list[dict[str, Any]]]:
        policy = policy_cfg or ProjectPolicyConfig()
        ref_policy = refinement_policy or {}
        auth_key = lambda inv: _authority_sort_key(inv, policy.authority)
        by_concept: dict[tuple[str, str], list[AtomicInvariant]] = defaultdict(list)
        by_scope: dict[str, list[AtomicInvariant]] = defaultdict(list)
        for inv in invariants:
            by_concept[(inv.concept_key, inv.scope)].append(inv)
            by_scope[inv.scope].append(inv)

        raw_findings: list[ContradictionFinding] = []
        deadlocks: list[dict[str, Any]] = []
        seen_dl_summaries: set[str] = set()

        def _append_deadlocks(new_dls: list[dict[str, Any]]) -> None:
            for dl in new_dls:
                sig = str(dl.get("summary") or "")
                if sig and sig not in seen_dl_summaries:
                    seen_dl_summaries.add(sig)
                    deadlocks.append(dl)

        for (concept_key, _scope), group in sorted(by_concept.items()):
            seen_pairs: set[tuple[str, str, str]] = set()
            # Step 1: Collapse intra-file assertions per (file_path, full_condition_sig)
            by_file_cond: dict[tuple[str, Any], list[AtomicInvariant]] = defaultdict(list)
            for inv in group:
                by_file_cond[(inv.source.path, _full_cond_sig(inv))].append(inv)

            representatives: list[AtomicInvariant] = []
            by_file_reps: dict[str, list[AtomicInvariant]] = defaultdict(list)

            for (file_path, _cond_sig), raw_file_invs in sorted(by_file_cond.items()):
                # Auto-merge compatible same-file lower+upper bounds (e.g. Field(ge=1, le=30)) into Operator.BETWEEN
                file_invs = _merge_compatible_bilateral_bounds(raw_file_invs)
                file_invs.sort(
                    key=lambda x: (METHOD_PRIORITY.get(x.extraction_method, 9), x.source.line_start)
                )
                primary = file_invs[0]
                corroborating_lines: list[str] = []
                had_intra_disjoint = False

                for secondary in file_invs[1:]:
                    intra = self._evaluate_pair(
                        primary,
                        secondary,
                        registry,
                        canonical_hint=None,
                        refinement_policy=ref_policy,
                    )
                    if intra is not None:
                        if intra.interval_disjoint:
                            had_intra_disjoint = True
                        pair_key = (
                            f"{file_path}:{primary.source.line_start}",
                            f"{file_path}:{secondary.source.line_start}",
                            concept_key,
                        )
                        if pair_key not in seen_pairs:
                            seen_pairs.add(pair_key)
                            raw_findings.append(intra)
                    else:
                        corroborating_lines.append(f"L{secondary.source.line_start}")

                if had_intra_disjoint and len(file_invs) >= 2:
                    _append_deadlocks(detect_concept_deadlocks(concept_key, primary.concept_label, file_invs))

                if corroborating_lines:
                    note = f"同文件佐证: {', '.join(corroborating_lines)}"
                    primary.notes = f"{primary.notes}; {note}" if primary.notes else note
                representatives.append(primary)
                by_file_reps[file_path].append(primary)

            # Check intra-file overlapping condition branches (disjoint cohorts are skipped by Z3!)
            for file_path, f_reps in sorted(by_file_reps.items()):
                if len(f_reps) < 2:
                    continue
                for i in range(len(f_reps)):
                    for j in range(i + 1, len(f_reps)):
                        a, b = f_reps[i], f_reps[j]
                        ov = check_invariants_overlap(a, b)
                        if not ov.overlaps:
                            continue
                        intra = self._evaluate_pair(
                            a,
                            b,
                            registry,
                            canonical_hint=None,
                            overlap_ctx=ov.witness_context,
                            refinement_policy=ref_policy,
                        )
                        if intra is not None:
                            pair_key = (
                                f"{file_path}:{a.source.line_start}",
                                f"{file_path}:{b.source.line_start}",
                                concept_key,
                            )
                            if pair_key not in seen_pairs:
                                seen_pairs.add(pair_key)
                                raw_findings.append(intra)

            if len(representatives) < 2:
                continue

            # Detect multi-rule joint Z3 UNSAT deadlocks across distinct files
            _append_deadlocks(detect_concept_deadlocks(concept_key, representatives[0].concept_label, representatives))

            # Step 2: Rank representatives by authority
            representatives.sort(key=lambda x: (x.source.path, x.source.line_start))
            representatives.sort(key=auth_key, reverse=True)

            has_cohort_splits = any(bool(r.conditions or r.condition_expr) for r in representatives) and len(
                {_full_cond_sig(r) for r in representatives}
            ) > 1

            def _rep_id(r: AtomicInvariant) -> str:
                return f"{r.source.path}:{r.source.line_start}" if has_cohort_splits else r.source.path

            if has_cohort_splits:
                for idx_a, left in enumerate(representatives):
                    for right in representatives[idx_a + 1 :]:
                        if left.source.path == right.source.path:
                            continue
                        pair_key = tuple(sorted([_rep_id(left), _rep_id(right)])) + (concept_key,)  # type: ignore[assignment]
                        if pair_key in seen_pairs:
                            continue
                        ov = check_invariants_overlap(left, right)
                        if not ov.overlaps:
                            continue
                        canonical_ref = f"{left.source.location_label} ({left.quantity.display_compact()})"
                        finding = self._evaluate_pair(
                            left,
                            right,
                            registry,
                            canonical_hint=canonical_ref,
                            anchor_inv=left,
                            overlap_ctx=ov.witness_context,
                            refinement_policy=ref_policy,
                        )
                        if finding is not None:
                            seen_pairs.add(pair_key)
                            raw_findings.append(finding)
            else:
                anchor = representatives[0]
                canonical_ref = f"{anchor.source.location_label} ({anchor.quantity.display_compact()})"

                for other in representatives[1:]:
                    if other.source.path == anchor.source.path:
                        continue
                    pair_key = tuple(sorted([anchor.source.path, other.source.path])) + (concept_key,)  # type: ignore[assignment]
                    if pair_key in seen_pairs:
                        continue
                    ov = check_invariants_overlap(anchor, other)
                    if not ov.overlaps:
                        continue
                    finding = self._evaluate_pair(
                        anchor,
                        other,
                        registry,
                        canonical_hint=canonical_ref,
                        anchor_inv=anchor,
                        overlap_ctx=ov.witness_context,
                        refinement_policy=ref_policy,
                    )
                    if finding is not None:
                        seen_pairs.add(pair_key)
                        raw_findings.append(finding)

                # Step 3: Always check direct CODE <-> PROMPT runtime alignment
                if anchor.quantity.dimension != "version":
                    code_reps = [r for r in representatives if r.source.medium == MediumType.CODE]
                    prompt_reps = [r for r in representatives if r.source.medium == MediumType.PROMPT]
                    for c_rep in code_reps:
                        for p_rep in prompt_reps:
                            pair_key = tuple(sorted([c_rep.source.path, p_rep.source.path])) + (concept_key,)  # type: ignore[assignment]
                            if pair_key in seen_pairs:
                                continue
                            ov = check_invariants_overlap(c_rep, p_rep)
                            if not ov.overlaps:
                                continue
                            finding = self._evaluate_pair(
                                c_rep,
                                p_rep,
                                registry,
                                canonical_hint=canonical_ref,
                                anchor_inv=anchor,
                                overlap_ctx=ov.witness_context,
                                refinement_policy=ref_policy,
                            )
                            if finding is not None:
                                seen_pairs.add(pair_key)
                                raw_findings.append(finding)

        # Step 4: Tier and assertion checks scoped by the same scope boundary
        for scoped_rules in by_scope.values():
            if policy.check_tier_monotonicity:
                raw_findings.extend(detect_tier_inversions(scoped_rules, registry, authority_key_fn=auth_key))
            if policy.assertions:
                raw_findings.extend(
                    evaluate_cross_concept_assertions(
                        scoped_rules,
                        policy.assertions,
                        authority_key_fn=auth_key,
                        warnings_out=warnings_out,
                    )
                )

        raw_findings.sort(
            key=lambda f: (
                -SEVERITY_RANK[f.severity],
                f.concept_key,
                f.left.source.path,
                f.right.source.path,
            )
        )

        for idx, f in enumerate(raw_findings, start=1):
            f.id = f"DRF-{idx:03d}"
            f.fingerprint = finding_fingerprint(f)

        return raw_findings, deadlocks

    def _evaluate_pair(
        self,
        left: AtomicInvariant,
        right: AtomicInvariant,
        registry: ConceptRegistry,
        canonical_hint: Optional[str],
        anchor_inv: Optional[AtomicInvariant] = None,
        overlap_ctx: Optional[dict[str, Any]] = None,
        refinement_policy: Optional[dict[str, Any]] = None,
    ) -> Optional[ContradictionFinding]:
        qa = left.quantity
        qb = right.quantity
        if qa.dimension != qb.dimension:
            return None

        spec = registry.get(left.concept_key)
        impact = spec.business_impact if spec else "跨介质业务不变量不一致，可能导致业务偏差。"

        conflict_type: Optional[ConflictType] = None
        severity = Severity.MEDIUM
        title = ""
        summary = ""

        # 1. Version drift
        if qa.dimension == "version":
            if qa.version_tuple and qb.version_tuple:
                if compare_version_tuples(qa.version_tuple, qb.version_tuple) != 0:
                    conflict_type = ConflictType.VERSION_DRIFT
                    major_gap = abs(qa.version_tuple[0] - qb.version_tuple[0])
                    severity = Severity.HIGH if major_gap >= 1 else Severity.MEDIUM
                    title = f"{left.concept_label}滞后（{qa.display_compact()} vs {qb.display_compact()}）"
                    summary = (
                        f"{left.source.path} 声明策略基线为 {qa.display_compact()}，"
                        f"但 {right.source.path} 仍停留在 {qb.display_compact()}，存在未同步的规则漂移风险。"
                    )

        # 2. Polarity / deontic / temporal-direction conflict
        elif qa.dimension == "boolean":
            if qa.operator != qb.operator:
                conflict_type = ConflictType.POLARITY_CONFLICT
                severity = Severity.CRITICAL
                title = f"{left.concept_label}极性对立（{qa.display_compact()} vs {qb.display_compact()}）"
                summary = (
                    f"{left.source.path} 规定 {qa.display_compact()}，"
                    f"而 {right.source.path} 表现为 {qb.display_compact()}，属于直接黑白对立的业务规则冲突。"
                )

        elif qa.polarity and qb.polarity and qa.polarity != qb.polarity:
            conflict_type = ConflictType.POLARITY_CONFLICT
            severity = Severity.CRITICAL
            title = f"{left.concept_label}时间方向相反（{qa.display_compact()} vs {qb.display_compact()}）"
            summary = (
                f"{left.source.path} 要求「{qa.display_compact()}」，"
                f"而 {right.source.path} 表述为「{qb.display_compact()}」，提前/延后时间极性完全相反。"
            )

        # 2.5 Currency unit mismatch (e.g. USD vs CNY, EUR vs USD)
        elif qa.dimension == "currency" and qa.canonical_unit != qb.canonical_unit:
            conflict_type = ConflictType.UNIT_BASIS_CONFLICT
            severity = Severity.CRITICAL
            title = (
                f"{left.concept_label}币种口径冲突"
                f"（{qa.canonical_unit.upper()} vs {qb.canonical_unit.upper()}）"
            )
            summary = (
                f"{left.source.path} 按「{qa.display_compact()}」结算，"
                f"而 {right.source.path} 按「{qb.display_compact()}」配置；"
                f"不同币种混用将直接造成汇率量级偏差。"
            )

        # 3. Unit / tax-basis mismatch
        elif qa.basis and qb.basis and qa.basis != qb.basis:
            conflict_type = ConflictType.UNIT_BASIS_CONFLICT
            va = qa.comparable_value if qa.comparable_value is not None else qa.value
            vb = qb.comparable_value if qb.comparable_value is not None else qb.value
            ratio = (
                max(va, vb) / max(min(va, vb), 1e-9)
                if va is not None and vb is not None and min(va, vb) > 0
                else 1.0
            )
            severity = Severity.CRITICAL if ratio >= 2.0 else Severity.HIGH

            if qa.dimension == "rate":
                title = f"{left.concept_label}含税口径冲突（{qa.display_compact()} vs {qb.display_compact()}）"
                summary = (
                    f"{left.source.path} 按「{qa.display_compact()}」计费，"
                    f"而 {right.source.path} 按「{qb.display_compact()}」计算；"
                    f"表面数字相近却因含税/不含税口径不同造成系统性税差。"
                )
            else:
                extra = ""
                if va is not None and vb is not None and abs(va - vb) > 1e-6:
                    extra = f"（折算自然日约 {va:g} 天 vs {vb:g} 天）"
                title = f"{left.concept_label}计量口径与窗口冲突（{qa.display_compact()} vs {qb.display_compact()}）"
                summary = (
                    f"{left.source.path} 采用「{qa.display_compact()}」，"
                    f"而 {right.source.path} 采用「{qb.display_compact()}」{extra}，"
                    f"工作日与自然日混用导致实际执行窗口漂移。"
                )

        # 4. Relational bound polarity / generalized interval / exact & NEQ / numeric value conflict
        else:
            va = qa.comparable_value if qa.comparable_value is not None else qa.value
            vb = qb.comparable_value if qb.comparable_value is not None else qb.value
            tolerance = 1e-9 if qa.dimension == "duration" else 1e-6

            if qa.operator == Operator.BETWEEN or qb.operator == Operator.BETWEEN:
                va_hi = qa.comparable_upper if qa.comparable_upper is not None else qa.upper_value
                vb_hi = qb.comparable_upper if qb.comparable_upper is not None else qb.upper_value
                same_range = False
                if (
                    qa.operator == Operator.BETWEEN
                    and qb.operator == Operator.BETWEEN
                    and va is not None
                    and vb is not None
                    and va_hi is not None
                    and vb_hi is not None
                    and abs(va - vb) <= tolerance
                    and abs(va_hi - vb_hi) <= tolerance
                    and qa.lower_inclusive == qb.lower_inclusive
                    and qa.upper_inclusive == qb.upper_inclusive
                ):
                    same_range = True
                elif should_enforce_non_negative([qa, qb]):
                    # On non-negative domains, BETWEEN [0, hi] is mathematically identical to <= hi (or < hi)
                    btw, single = (qa, qb) if qa.operator == Operator.BETWEEN else (qb, qa)
                    b_lo = btw.comparable_value if btw.comparable_value is not None else btw.value
                    b_hi = btw.comparable_upper if btw.comparable_upper is not None else btw.upper_value
                    s_val = single.comparable_value if single.comparable_value is not None else single.value
                    if (
                        b_lo is not None
                        and b_hi is not None
                        and s_val is not None
                        and abs(b_lo) <= tolerance
                        and btw.lower_inclusive
                        and abs(b_hi - s_val) <= tolerance
                        and (
                            (single.operator == Operator.LTE and btw.upper_inclusive)
                            or (single.operator == Operator.LT and not btw.upper_inclusive)
                        )
                    ):
                        same_range = True

                if not same_range:
                    conflict_type = ConflictType.VALUE_CONFLICT
                    boundary_only_btw = (
                        qa.operator == Operator.BETWEEN
                        and qb.operator == Operator.BETWEEN
                        and va is not None
                        and vb is not None
                        and va_hi is not None
                        and vb_hi is not None
                        and abs(va - vb) <= tolerance
                        and abs(va_hi - vb_hi) <= tolerance
                    )
                    severity = Severity.LOW if boundary_only_btw else Severity.HIGH
                    title = f"{left.concept_label}区间范围冲突（{qa.display_compact()} vs {qb.display_compact()}）"
                    summary = (
                        f"{left.source.path} 允许范围为「{qa.display_compact()}」，"
                        f"而 {right.source.path} 约束为「{qb.display_compact()}」，区间边界存在实质分歧。"
                    )
            elif (_is_upper_bound(qa.operator) and _is_lower_bound(qb.operator)) or (
                _is_lower_bound(qa.operator) and _is_upper_bound(qb.operator)
            ):
                conflict_type = ConflictType.POLARITY_CONFLICT
                severity = Severity.HIGH
                title = f"{left.concept_label}边界方向冲突（{qa.display_compact()} vs {qb.display_compact()}）"
                summary = (
                    f"{left.source.path} 设定为「{qa.display_compact()}」，"
                    f"而 {right.source.path} 设定为「{qb.display_compact()}」，上下界条件方向不一致。"
                )
            elif va is not None and vb is not None and abs(va - vb) > tolerance:
                conflict_type = ConflictType.VALUE_CONFLICT
                ratio = max(abs(va), abs(vb)) / max(min(abs(va), abs(vb)), 1e-9) if min(abs(va), abs(vb)) > 0 else 2.0
                is_runtime_pair = {left.source.medium, right.source.medium} == {
                    MediumType.CODE,
                    MediumType.PROMPT,
                }
                severity = Severity.CRITICAL if (is_runtime_pair or ratio >= 2.0) else Severity.HIGH

                title = f"{left.concept_label}数值阈值冲突（{qa.display_compact()} vs {qb.display_compact()}）"
                if is_runtime_pair:
                    summary = (
                        f"运行时严重错配：{left.source.path} 为「{qa.display_compact()}」，"
                        f"而 {right.source.path} 为「{qb.display_compact()}」；"
                        f"Agent 对外承诺与后端代码校验直接打架。"
                    )
                else:
                    summary = (
                        f"{left.source.path} 归一化值为「{qa.display_compact()}」，"
                        f"与 {right.source.path} 的「{qb.display_compact()}」存在实质性阈值偏差。"
                    )
            elif va is not None and vb is not None and qa.operator != qb.operator:
                op_pair = {qa.operator, qb.operator}
                if op_pair == {Operator.EQ, Operator.NEQ}:
                    conflict_type = ConflictType.POLARITY_CONFLICT
                    severity = Severity.CRITICAL
                    title = f"{left.concept_label}等值互斥冲突（{qa.display_compact()} vs {qb.display_compact()}）"
                    summary = (
                        f"{left.source.path} 规定「{qa.display_compact()}」，"
                        f"而 {right.source.path} 规定「{qb.display_compact()}」，两条约束 100% 逻辑互斥 (UNSAT)。"
                    )
                elif op_pair in ({Operator.EQ, Operator.LT}, {Operator.EQ, Operator.GT}):
                    conflict_type = ConflictType.POLARITY_CONFLICT
                    severity = Severity.CRITICAL
                    title = f"{left.concept_label}边界互斥冲突（{qa.display_compact()} vs {qb.display_compact()}）"
                    summary = (
                        f"{left.source.path} 要求「{qa.display_compact()}」，"
                        f"而 {right.source.path} 要求「{qb.display_compact()}」，交集为空 (UNSAT)。"
                    )
                elif op_pair in ({Operator.LTE, Operator.LT}, {Operator.GTE, Operator.GT}):
                    conflict_type = ConflictType.VALUE_CONFLICT
                    severity = Severity.LOW
                    title = f"{left.concept_label}临界开闭区间不一致（{qa.display_compact()} vs {qb.display_compact()}）"
                    summary = (
                        f"{left.source.path} 使用「{qa.operator.value}」，而 {right.source.path} 使用「{qb.operator.value}」，"
                        f"在恰好等于阈值边界时会产生分歧。"
                    )
                elif Operator.NEQ in op_pair:
                    conflict_type = ConflictType.VALUE_CONFLICT
                    severity = Severity.HIGH
                    title = f"{left.concept_label}不等约束冲突（{qa.display_compact()} vs {qb.display_compact()}）"
                    summary = (
                        f"{left.source.path} 使用「{qa.display_compact()}」，"
                        f"而 {right.source.path} 使用「{qb.display_compact()}」，允许集合存在实质分歧。"
                    )
                else:
                    # e.g. `<= 30` vs `== 30`, `>= 30` vs `== 30`
                    conflict_type = ConflictType.VALUE_CONFLICT
                    severity = Severity.MEDIUM
                    title = f"{left.concept_label}运算符约束不一致（{qa.display_compact()} vs {qb.display_compact()}）"
                    summary = (
                        f"{left.source.path} 约束为「{qa.display_compact()}」，"
                        f"而 {right.source.path} 约束为「{qb.display_compact()}」，两者许可集合不等价。"
                    )

        if conflict_type is None:
            return None

        smt_cmp = solve_smt_conflict(left, right, overlap_ctx=overlap_ctx)
        if smt_cmp is not None and smt_cmp.disjoint and severity != Severity.CRITICAL:
            severity = Severity.CRITICAL

        refinement_rel = (
            smt_cmp.refinement_relation
            if smt_cmp is not None
            else compute_refinement_relation(qa, qb)
        )
        # Optional `.driftradar.yaml` refinement_policy: downgrade defensive edge tightening (`strict_refinement`)
        if (
            refinement_policy
            and refinement_policy.get("allow_stricter_edge")
            and refinement_rel == "strict_refinement"
            and not (smt_cmp.disjoint if smt_cmp else False)
        ):
            target_sev_str = str(refinement_policy.get("stricter_edge_severity", "low")).strip().lower()
            target_sev = Severity(target_sev_str) if target_sev_str in {s.value for s in Severity} else Severity.LOW
            if SEVERITY_RANK[severity] > SEVERITY_RANK[target_sev]:
                severity = target_sev

        patches = self._build_patch_suggestions(left, right, conflict_type, canonical_hint, anchor_inv=anchor_inv)
        finding = ContradictionFinding(
            id="",
            conflict_type=conflict_type,
            severity=severity,
            concept_key=left.concept_key,
            concept_label=left.concept_label,
            title=title,
            summary=summary,
            impact=impact,
            left=left,
            right=right,
            canonical_reference=canonical_hint,
            witness_value=smt_cmp.witness_value if smt_cmp else None,
            witness_summary=smt_cmp.witness_label if smt_cmp else None,
            witness_context=smt_cmp.witness_context if smt_cmp else {},
            interval_disjoint=smt_cmp.disjoint if smt_cmp else False,
            smt_verified=smt_cmp.smt_verified if smt_cmp else False,
            solver_backend=smt_cmp.backend if smt_cmp else "interval",
            refinement_relation=refinement_rel,
            patch_suggestions=patches,
        )
        finding.fingerprint = finding_fingerprint(finding)
        return finding

    def _build_patch_suggestions(
        self,
        left: AtomicInvariant,
        right: AtomicInvariant,
        conflict_type: ConflictType,
        canonical_hint: Optional[str],
        anchor_inv: Optional[AtomicInvariant] = None,
    ) -> list[PatchSuggestion]:
        reference = anchor_inv or left
        target_val = reference.quantity.display_compact()
        is_non_anchor_pair = (
            anchor_inv is not None
            and left.source.location_label != anchor_inv.source.location_label
            and right.source.location_label != anchor_inv.source.location_label
        )

        def _make_patch(target: AtomicInvariant) -> PatchSuggestion:
            if conflict_type == ConflictType.VERSION_DRIFT:
                action = f"同步升级 {target.source.path} 至基线版本 {target_val}，并逐条复核该文件内受影响规则。"
            elif conflict_type == ConflictType.POLARITY_CONFLICT:
                action = f"修正 {target.source.path} 中的规则方向/允许开关，使其与权威基线 {reference.source.location_label}（「{target_val}」）一致。"
            elif conflict_type == ConflictType.UNIT_BASIS_CONFLICT:
                action = f"统一 {target.source.path} 的计量单位或含税口径为权威基线「{target_val}」，并在字段命名或注释中显式标注。"
            else:
                action = f"将 {target.source.path} 中的阈值从「{target.quantity.display_compact()}」对齐至权威基线「{target_val}」（参考 {reference.source.location_label}）。"
            return PatchSuggestion(
                target_path=target.source.path,
                line_start=target.source.line_start,
                medium=target.source.medium,
                current_excerpt=redact_secrets(target.source.excerpt),
                proposed_action=action,
                suggested_value=target_val,
                span=target.source.span,
            )

        if is_non_anchor_pair:
            return [_make_patch(left), _make_patch(right)]
        return [_make_patch(right)]

"""Cross-medium invariant graph and contradiction compiler (v2.0 with Z3 SMT & open discovery)."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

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
from drift_radar.smt_solver import (
    check_conditions_overlap,
    detect_concept_deadlocks,
    detect_tier_inversions,
    evaluate_cross_concept_assertions,
    solve_smt_conflict,
)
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
    ) -> None:
        self.extractor_registry = extractor_registry or ExtractorRegistry.default()
        self.concept_registry = concept_registry
        self.discoverer = discoverer
        self.open_discovery = open_discovery
        self.attach_patches = attach_patches
        self.use_cache = use_cache
        self.respect_gitignore = respect_gitignore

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
            # Prune ignored directories in-place before descending (massive speedup on big repos!)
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

        files = self.discover_files(target_path)
        symbol_table = ProjectSymbolTable.build(files, root_dir)
        all_invariants: list[AtomicInvariant] = []
        artifacts: list[ArtifactSummary] = []
        warnings: list[str] = []
        cache_hits = 0
        cache_misses = 0

        ir_cache: Optional[IncrementalIRCache] = None
        if self.use_cache and self.discoverer is None and target_path.is_dir():
            # Invalidate old extracted operators and cohorts without changing the SQLite schema.
            ctx_fp = compute_context_fingerprint(root_dir, symbol_table.fingerprint(), f"{__version__}:ir2")
            ir_cache = IncrementalIRCache(default_cache_db(root_dir), ctx_fp)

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
                    if ir_cache is not None:
                        ir_cache.put(rel_key, file_meta, extracted)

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
                    extracted.extend(discovered)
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
        finally:
            if ir_cache is not None:
                ir_cache.close()

        # Optional deterministic zero-config open-domain concept clustering across all files
        if self.open_discovery:
            from drift_radar.open_discovery import discover_open_domain_invariants

            open_invs = discover_open_domain_invariants(files, root_dir, all_invariants)
            if open_invs:
                all_invariants.extend(open_invs)
                counts_by_path: dict[str, int] = defaultdict(int)
                for inv in open_invs:
                    counts_by_path[inv.source.path] += 1
                for art in artifacts:
                    art.invariant_count += counts_by_path.get(art.path, 0)

        # Assign deterministic sequential IDs
        all_invariants.sort(
            key=lambda x: (x.source.path, x.source.line_start, x.concept_key, x.extraction_method)
        )
        for idx, inv in enumerate(all_invariants, start=1):
            inv.id = f"INV-{idx:03d}"

        findings, deadlocks = self._compile_contradictions(all_invariants, registry, policy_cfg=policy_cfg)

        # Apply expiring ledger + inline suppressions (expired rules automatically re-trigger!)
        suppression_rules = load_ledger_suppressions(root_dir) + scan_inline_suppressions(files, root_dir)
        findings, suppressed_findings, expired_suppressions = apply_suppressions(findings, suppression_rules)
        for idx, f in enumerate(findings, start=1):
            f.id = f"DRF-{idx:03d}"

        if self.attach_patches and findings:
            try:
                from drift_radar.patcher import enrich_findings_with_patches

                enrich_findings_with_patches(
                    findings, root_dir, all_invariants, authority=policy_cfg.authority
                )
            except ImportError:
                pass

        stats: dict[str, int] = {
            "artifacts_scanned": len(artifacts),
            "invariants_extracted": len(all_invariants),
            "findings_total": len(findings),
            "suppressed_total": len(suppressed_findings),
            "expired_suppressions": len(expired_suppressions),
            "deadlocks_total": len(deadlocks),
            "smt_verified": sum(1 for f in findings if f.smt_verified),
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
            engine_version="2.3.0",
            artifacts=artifacts,
            invariants=all_invariants,
            findings=findings,
            suppressed_findings=suppressed_findings,
            expired_suppressions=expired_suppressions,
            deadlocks=deadlocks,
            warnings=warnings,
            stats=stats,
        )

    def _compile_contradictions(
        self,
        invariants: list[AtomicInvariant],
        registry: ConceptRegistry,
        policy_cfg: Optional[ProjectPolicyConfig] = None,
    ) -> tuple[list[ContradictionFinding], list[dict[str, Any]]]:
        policy = policy_cfg or ProjectPolicyConfig()
        auth_key = lambda inv: _authority_sort_key(inv, policy.authority)
        by_concept: dict[tuple[str, str], list[AtomicInvariant]] = defaultdict(list)
        by_scope: dict[str, list[AtomicInvariant]] = defaultdict(list)
        for inv in invariants:
            by_concept[(inv.concept_key, inv.scope)].append(inv)
            by_scope[inv.scope].append(inv)

        raw_findings: list[ContradictionFinding] = []
        deadlocks: list[dict[str, Any]] = []

        for (concept_key, _scope), group in sorted(by_concept.items()):
            # The same files may disagree independently for several regional scopes.
            seen_pairs: set[tuple[str, str, str]] = set()
            # Step 1: Collapse intra-file assertions per (file_path, condition_signature)
            by_file_cond: dict[tuple[str, tuple[tuple[str, str, str], ...]], list[AtomicInvariant]] = defaultdict(list)
            for inv in group:
                by_file_cond[(inv.source.path, inv.condition_signature())].append(inv)

            representatives: list[AtomicInvariant] = []
            by_file_reps: dict[str, list[AtomicInvariant]] = defaultdict(list)

            for (file_path, _cond_sig), file_invs in sorted(by_file_cond.items()):
                file_invs.sort(
                    key=lambda x: (METHOD_PRIORITY.get(x.extraction_method, 9), x.source.line_start)
                )
                primary = file_invs[0]
                corroborating_lines: list[str] = []

                for secondary in file_invs[1:]:
                    intra = self._evaluate_pair(primary, secondary, registry, canonical_hint=None)
                    if intra is not None:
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

                if corroborating_lines:
                    note = f"同文件佐证: {', '.join(corroborating_lines)}"
                    primary.notes = f"{primary.notes}; {note}" if primary.notes else note
                representatives.append(primary)
                by_file_reps[file_path].append(primary)

            # Also check intra-file overlapping condition branches (disjoint cohorts are skipped by Z3!)
            for file_path, f_reps in sorted(by_file_reps.items()):
                if len(f_reps) < 2:
                    continue
                for i in range(len(f_reps)):
                    for j in range(i + 1, len(f_reps)):
                        a, b = f_reps[i], f_reps[j]
                        ov = check_conditions_overlap(a.conditions, b.conditions)
                        if not ov.overlaps:
                            continue
                        intra = self._evaluate_pair(
                            a, b, registry, canonical_hint=None, overlap_ctx=ov.witness_context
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
            deadlocks.extend(detect_concept_deadlocks(concept_key, representatives[0].concept_label, representatives))

            # Step 2: Rank representatives by authority
            representatives.sort(key=lambda x: (x.source.path, x.source.line_start))
            representatives.sort(key=auth_key, reverse=True)

            # Check whether this concept contains multi-cohort scoped rules
            has_cohort_splits = any(bool(r.conditions) for r in representatives) and len(
                {r.condition_signature() for r in representatives}
            ) > 1

            def _rep_id(r: AtomicInvariant) -> str:
                return f"{r.source.path}:{r.source.line_start}" if has_cohort_splits else r.source.path

            if has_cohort_splits:
                # For each cohort representative, compare against the highest-authority overlapping
                # representative from every other file, skipping disjoint cohorts via Z3 SMT.
                for idx_a, left in enumerate(representatives):
                    for right in representatives[idx_a + 1 :]:
                        if left.source.path == right.source.path:
                            continue
                        pair_key = tuple(sorted([_rep_id(left), _rep_id(right)])) + (concept_key,)  # type: ignore[assignment]
                        if pair_key in seen_pairs:
                            continue
                        ov = check_conditions_overlap(left.conditions, right.conditions)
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
                    ov = check_conditions_overlap(anchor.conditions, other.conditions)
                    if not ov.overlaps:
                        continue
                    finding = self._evaluate_pair(
                        anchor,
                        other,
                        registry,
                        canonical_hint=canonical_ref,
                        anchor_inv=anchor,
                        overlap_ctx=ov.witness_context,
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
                            ov = check_conditions_overlap(c_rep.conditions, p_rep.conditions)
                            if not ov.overlaps:
                                continue
                            finding = self._evaluate_pair(
                                c_rep,
                                p_rep,
                                registry,
                                canonical_hint=canonical_ref,
                                anchor_inv=anchor,
                                overlap_ctx=ov.witness_context,
                            )
                            if finding is not None:
                                seen_pairs.add(pair_key)
                                raw_findings.append(finding)

        # Step 4: Tier and assertion checks must use the same scope boundary as direct pairs.
        for scoped_rules in by_scope.values():
            if policy.check_tier_monotonicity:
                raw_findings.extend(detect_tier_inversions(scoped_rules, registry, authority_key_fn=auth_key))
            if policy.assertions:
                raw_findings.extend(
                    evaluate_cross_concept_assertions(scoped_rules, policy.assertions, authority_key_fn=auth_key)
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

        return raw_findings, deadlocks

    def _evaluate_pair(
        self,
        left: AtomicInvariant,
        right: AtomicInvariant,
        registry: ConceptRegistry,
        canonical_hint: Optional[str],
        anchor_inv: Optional[AtomicInvariant] = None,
        overlap_ctx: Optional[dict[str, Any]] = None,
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

        # 4. Relational bound polarity / closed interval range / numeric value conflict
        else:
            va = qa.comparable_value if qa.comparable_value is not None else qa.value
            vb = qb.comparable_value if qb.comparable_value is not None else qb.value
            # Durations use days internally. 1e-6 day would hide up to 86.4 ms.
            tolerance = 1e-9 if qa.dimension == "duration" else 1e-6

            if qa.operator == Operator.BETWEEN or qb.operator == Operator.BETWEEN:
                va_hi = qa.comparable_upper if qa.comparable_upper is not None else qa.upper_value
                vb_hi = qb.comparable_upper if qb.comparable_upper is not None else qb.upper_value
                same_range = (
                    qa.operator == Operator.BETWEEN
                    and qb.operator == Operator.BETWEEN
                    and va is not None
                    and vb is not None
                    and va_hi is not None
                    and vb_hi is not None
                    and abs(va - vb) <= tolerance
                    and abs(va_hi - vb_hi) <= tolerance
                )
                if not same_range:
                    conflict_type = ConflictType.VALUE_CONFLICT
                    severity = Severity.HIGH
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
                ratio = max(va, vb) / max(min(va, vb), 1e-9) if min(va, vb) > 0 else 2.0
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
            elif qa.operator != qb.operator and {qa.operator, qb.operator} in (
                {Operator.LTE, Operator.LT},
                {Operator.GTE, Operator.GT},
            ):
                conflict_type = ConflictType.VALUE_CONFLICT
                severity = Severity.LOW
                title = f"{left.concept_label}临界开闭区间不一致（{qa.display_compact()} vs {qb.display_compact()}）"
                summary = (
                    f"{left.source.path} 使用「{qa.operator.value}」，而 {right.source.path} 使用「{qb.operator.value}」，"
                    f"在恰好等于阈值边界时会产生分歧。"
                )

        if conflict_type is None:
            return None

        smt_cmp = solve_smt_conflict(left, right, overlap_ctx=overlap_ctx)
        if smt_cmp is not None and smt_cmp.disjoint and severity != Severity.CRITICAL:
            severity = Severity.CRITICAL

        patches = self._build_patch_suggestions(left, right, conflict_type, canonical_hint, anchor_inv=anchor_inv)
        return ContradictionFinding(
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
            patch_suggestions=patches,
        )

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
                current_excerpt=target.source.excerpt,
                proposed_action=action,
                suggested_value=target_val,
            )

        if is_non_anchor_pair:
            return [_make_patch(left), _make_patch(right)]
        return [_make_patch(right)]

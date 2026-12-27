"""WAL-backed SQLite drift history store, trend analyzer, and Drift Ratchet baseline engine (v3.0).

Tracks every recorded scan run in `<project_root>/.driftradar/history.db` using
strict SQLite safety settings (`busy_timeout=10000`, WAL, `BEGIN IMMEDIATE` + retry,
foreign_keys=ON, schema user_version) and computes newly introduced, resolved, and
persisting contradictions across runs. Also implements the Drift Ratchet baseline
snapshot and regression gate (`drift-radar baseline snapshot` / `scan --ratchet`).
"""

from __future__ import annotations

import json
import os
import random
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Optional, TypeVar

from drift_radar.models import ContradictionFinding, ScanReport, Severity, SEVERITY_RANK
from drift_radar.redaction import redact_secrets, redact_structure

SCHEMA_VERSION = 1
DEFAULT_DB_REL = Path(".driftradar") / "history.db"
_RETRY_ATTEMPTS = 14
_T = TypeVar("_T")


def _run_retry(fn: Callable[[], _T]) -> _T:
    delay = 0.01
    for attempt in range(_RETRY_ATTEMPTS):
        try:
            return fn()
        except sqlite3.OperationalError as exc:
            msg = str(exc).lower()
            if ("locked" not in msg and "busy" not in msg) or attempt == _RETRY_ATTEMPTS - 1:
                raise
            time.sleep(delay + random.uniform(0.0, delay * 0.5))
            delay = min(delay * 1.6, 0.25)
    raise RuntimeError("unreachable")


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=10000;")
    _run_retry(lambda: conn.execute("PRAGMA journal_mode=WAL;"))
    conn.execute("PRAGMA foreign_keys=ON;")
    _ensure_schema(conn)
    return conn


def _ensure_schema(conn: sqlite3.Connection) -> None:
    def _init() -> None:
        cur_ver = conn.execute("PRAGMA user_version;").fetchone()[0]
        if cur_ver >= SCHEMA_VERSION:
            return
        conn.execute("BEGIN IMMEDIATE;")
        try:
            cur_ver2 = conn.execute("PRAGMA user_version;").fetchone()[0]
            if cur_ver2 < SCHEMA_VERSION:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scan_runs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        created_at TEXT NOT NULL,
                        project_root TEXT NOT NULL,
                        engine_version TEXT NOT NULL,
                        git_commit TEXT,
                        artifacts_scanned INTEGER NOT NULL,
                        invariants_extracted INTEGER NOT NULL,
                        findings_total INTEGER NOT NULL,
                        suppressed_total INTEGER NOT NULL DEFAULT 0,
                        critical INTEGER NOT NULL,
                        high INTEGER NOT NULL,
                        medium INTEGER NOT NULL,
                        low INTEGER NOT NULL,
                        smt_verified INTEGER NOT NULL DEFAULT 0,
                        deadlocks_total INTEGER NOT NULL DEFAULT 0
                    );
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS run_findings (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        run_id INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE,
                        fingerprint TEXT NOT NULL,
                        finding_id TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        conflict_type TEXT NOT NULL,
                        concept_key TEXT NOT NULL,
                        left_loc TEXT NOT NULL,
                        right_loc TEXT NOT NULL,
                        title TEXT NOT NULL
                    );
                    """
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_run_findings_run ON run_findings(run_id);")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_run_findings_fp ON run_findings(fingerprint);")
                conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION};")
            conn.execute("COMMIT;")
        except Exception:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise

    _run_retry(_init)


def finding_fingerprint(f: ContradictionFinding) -> str:
    """Stable cross-run identity for a contradiction regardless of line-number shifts."""
    if f.fingerprint:
        return f.fingerprint
    pair = sorted([f.left.source.path, f.right.source.path])
    base = f"{f.concept_key}|{f.conflict_type.value}|{pair[0]}|{pair[1]}"
    extras: list[str] = []
    if f.left.scope and f.left.scope != "global":
        extras.append(f"scope={f.left.scope}")
    if f.witness_context:
        ctx_str = ",".join(f"{k}={v}" for k, v in sorted(f.witness_context.items()))
        if ctx_str:
            extras.append(f"ctx={ctx_str}")
    elif f.left.conditions or f.right.conditions:
        conds = sorted({c.canonical_key() for c in (list(f.left.conditions) + list(f.right.conditions))})
        extras.append("cond=" + ",".join(f"{k}{op}{v}" for k, op, v in conds))
    if extras:
        return base + "|" + "|".join(extras)
    return base


def _current_git_commit(project_root: Path) -> Optional[str]:
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(project_root),
            capture_output=True,
            text=True,
            timeout=3,
        )
        if res.returncode == 0:
            return res.stdout.strip() or None
    except Exception:
        pass
    return None


def default_history_db(project_root: Path) -> Path:
    return project_root / DEFAULT_DB_REL


def record_scan_run(
    report: ScanReport,
    db_path: Optional[Path] = None,
) -> int:
    """Persist a ScanReport snapshot into SQLite and return the new run ID."""
    root = Path(report.project_root)
    target_db = db_path or default_history_db(root)
    commit = _current_git_commit(root)

    conn = _connect(target_db)
    try:
        def _insert() -> int:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                cur = conn.execute(
                    """
                    INSERT INTO scan_runs (
                        created_at, project_root, engine_version, git_commit,
                        artifacts_scanned, invariants_extracted, findings_total, suppressed_total,
                        critical, high, medium, low, smt_verified, deadlocks_total
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report.generated_at,
                        report.project_root,
                        report.engine_version,
                        commit,
                        report.stats.get("artifacts_scanned", len(report.artifacts)),
                        report.stats.get("invariants_extracted", len(report.invariants)),
                        report.stats.get("findings_total", len(report.findings)),
                        report.stats.get("suppressed_total", len(report.suppressed_findings)),
                        report.stats.get("critical", 0),
                        report.stats.get("high", 0),
                        report.stats.get("medium", 0),
                        report.stats.get("low", 0),
                        report.stats.get("smt_verified", 0),
                        report.stats.get("deadlocks_total", len(report.deadlocks)),
                    ),
                )
                run_id = int(cur.lastrowid)
                if report.findings:
                    conn.executemany(
                        """
                        INSERT INTO run_findings (
                            run_id, fingerprint, finding_id, severity, conflict_type,
                            concept_key, left_loc, right_loc, title
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                run_id,
                                finding_fingerprint(f),
                                f.id,
                                f.severity.value,
                                f.conflict_type.value,
                                f.concept_key,
                                f.left.source.location_label,
                                f.right.source.location_label,
                                redact_secrets(f.title),
                            )
                            for f in report.findings
                        ],
                    )
                conn.execute("COMMIT;")
                return run_id
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise

        return _run_retry(_insert)
    finally:
        conn.close()


def get_drift_trend(
    db_path: Path,
    *,
    limit: int = 20,
) -> dict[str, Any]:
    """Read historical scan runs and compute delta between the latest two runs."""
    if not db_path.is_file():
        return {
            "exists": False,
            "run_count": 0,
            "runs": [],
            "delta": None,
        }

    conn = _connect(db_path)
    try:
        rows = _run_retry(
            lambda: conn.execute(
                """
                SELECT id, created_at, git_commit, artifacts_scanned, invariants_extracted,
                       findings_total, suppressed_total, critical, high, medium, low,
                       smt_verified, deadlocks_total
                FROM scan_runs
                ORDER BY id DESC
                LIMIT ?
                """,
                (max(1, min(limit, 200)),),
            ).fetchall()
        )
        runs = [dict(r) for r in reversed(rows)]

        delta: Optional[dict[str, Any]] = None
        if len(rows) >= 2:
            latest_id = rows[0]["id"]
            prev_id = rows[1]["id"]
            latest_fps = {
                r["fingerprint"]: dict(r)
                for r in conn.execute("SELECT * FROM run_findings WHERE run_id = ?", (latest_id,)).fetchall()
            }
            prev_fps = {
                r["fingerprint"]: dict(r)
                for r in conn.execute("SELECT * FROM run_findings WHERE run_id = ?", (prev_id,)).fetchall()
            }
            new_keys = sorted(set(latest_fps) - set(prev_fps))
            resolved_keys = sorted(set(prev_fps) - set(latest_fps))
            persisting_keys = sorted(set(latest_fps) & set(prev_fps))

            delta = {
                "from_run_id": prev_id,
                "to_run_id": latest_id,
                "findings_delta": rows[0]["findings_total"] - rows[1]["findings_total"],
                "critical_delta": rows[0]["critical"] - rows[1]["critical"],
                "newly_introduced": [latest_fps[k] for k in new_keys],
                "resolved": [prev_fps[k] for k in resolved_keys],
                "persisting_count": len(persisting_keys),
            }

        total_count = conn.execute("SELECT COUNT(*) FROM scan_runs").fetchone()[0]
        return redact_structure(
            {
                "exists": True,
                "run_count": int(total_count),
                "runs": runs,
                "delta": delta,
            }
        )
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Drift Ratchet (monotonic debt-reduction baseline snapshots)
# ---------------------------------------------------------------------------

def build_ratchet_baseline(report: ScanReport) -> dict[str, Any]:
    """Serialize a scan report into a deterministic `ratchet.v1` baseline snapshot."""
    entries: dict[str, dict[str, Any]] = {}
    for f in report.findings:
        fp = finding_fingerprint(f)
        prev = entries.get(fp)
        if prev is not None:
            prev_sev = Severity(prev["severity"])
            if SEVERITY_RANK[f.severity] <= SEVERITY_RANK[prev_sev]:
                continue
        entries[fp] = {
            "finding_id": f.id,
            "concept_key": f.concept_key,
            "conflict_type": f.conflict_type.value,
            "severity": f.severity.value,
            "refinement_relation": f.refinement_relation,
            "title": redact_secrets(f.title),
            "left": f.left.source.location_label,
            "right": f.right.source.location_label,
        }
    return redact_structure(
        {
            "schema_version": "ratchet.v1",
            "created_at": report.generated_at,
            "engine_version": report.engine_version,
            "project_root": report.project_root,
            "total_findings": len(entries),
            "entries": entries,
        }
    )


def write_ratchet_baseline(report: ScanReport, out_path: Path) -> Path:
    """Atomically write a `ratchet.v1` baseline snapshot JSON file."""
    payload = build_ratchet_baseline(report)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{out_path.name}.", suffix=".tmp", dir=str(out_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, out_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return out_path


def load_ratchet_baseline(baseline_path: Path) -> dict[str, Any]:
    """Load and validate a `ratchet.v1` baseline JSON snapshot."""
    data = json.loads(baseline_path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or data.get("schema_version") != "ratchet.v1":
        raise ValueError(f"无效的 Drift Ratchet 基线文件（需要 schema_version='ratchet.v1'）: {baseline_path}")
    entries = data.get("entries")
    if not isinstance(entries, dict):
        raise ValueError(f"基线文件缺少 entries 映射: {baseline_path}")
    return data


def evaluate_ratchet(
    report: ScanReport,
    baseline: dict[str, Any],
    *,
    baseline_path: Optional[str] = None,
) -> tuple[dict[str, Any], list[ContradictionFinding]]:
    """Compare current findings against a Ratchet baseline; returns `(summary, regression_findings)`.

    Only newly introduced contradictions or severity-escalated contradictions count as regressions.
    """
    base_entries: dict[str, dict[str, Any]] = baseline.get("entries") or {}
    new_findings: list[ContradictionFinding] = []
    upgraded_findings: list[ContradictionFinding] = []
    unchanged_fps: list[str] = []
    current_fps: set[str] = set()

    for f in report.findings:
        fp = finding_fingerprint(f)
        current_fps.add(fp)
        prev = base_entries.get(fp)
        if prev is None:
            new_findings.append(f)
        else:
            prev_sev_str = str(prev.get("severity", "low")).lower()
            prev_sev = Severity(prev_sev_str) if prev_sev_str in {s.value for s in Severity} else Severity.LOW
            if SEVERITY_RANK[f.severity] > SEVERITY_RANK[prev_sev]:
                upgraded_findings.append(f)
            else:
                unchanged_fps.append(fp)

    resolved_fps = sorted(set(base_entries.keys()) - current_fps)
    regressions = new_findings + upgraded_findings

    summary: dict[str, Any] = {
        "schema_version": "ratchet.v1",
        "baseline_path": baseline_path,
        "baseline_total": len(base_entries),
        "current_total": len(report.findings),
        "new_count": len(new_findings),
        "upgraded_count": len(upgraded_findings),
        "resolved_count": len(resolved_fps),
        "unchanged_count": len(unchanged_fps),
        "new_fingerprints": [finding_fingerprint(f) for f in new_findings],
        "upgraded_fingerprints": [finding_fingerprint(f) for f in upgraded_findings],
        "resolved_fingerprints": resolved_fps,
        "ratchet_passed": len(regressions) == 0,
    }
    return summary, regressions

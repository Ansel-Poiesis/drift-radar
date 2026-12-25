"""WAL-backed SQLite drift history store and trend analyzer.

Tracks every recorded scan run in `<project_root>/.driftradar/history.db` using
strict SQLite safety settings (WAL, busy_timeout, foreign_keys=ON, schema user_version)
and computes newly introduced, resolved, and persisting contradictions across runs.
"""

from __future__ import annotations

import sqlite3
import subprocess
from pathlib import Path
from typing import Any, Optional

from drift_radar.models import ContradictionFinding, ScanReport

SCHEMA_VERSION = 1
DEFAULT_DB_REL = Path(".driftradar") / "history.db"


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    _ensure_schema(conn)
    return conn


def _ensure_schema(conn: sqlite3.Connection) -> None:
    cur_ver = conn.execute("PRAGMA user_version;").fetchone()[0]
    if cur_ver >= SCHEMA_VERSION:
        return
    with conn:
        conn.executescript(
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

            CREATE INDEX IF NOT EXISTS idx_run_findings_run ON run_findings(run_id);
            CREATE INDEX IF NOT EXISTS idx_run_findings_fp ON run_findings(fingerprint);
            """
        )
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION};")


def finding_fingerprint(f: ContradictionFinding) -> str:
    """Stable cross-run identity for a contradiction regardless of line-number shifts."""
    pair = sorted([f.left.source.path, f.right.source.path])
    return f"{f.concept_key}|{f.conflict_type.value}|{pair[0]}|{pair[1]}"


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
        with conn:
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
                            f.title,
                        )
                        for f in report.findings
                    ],
                )
        return run_id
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
        rows = conn.execute(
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
        return {
            "exists": True,
            "run_count": int(total_count),
            "runs": runs,
            "delta": delta,
        }
    finally:
        conn.close()

"""Gitignore-aware path filtering and WAL-backed incremental file IR cache.

Accelerates repeat scans on large enterprise repositories by caching per-file
extracted `AtomicInvariant` lists keyed on `(rel_path, size, mtime_ns, sha256,
context_fingerprint)` in `.driftradar/cache.db`. Any change to `.driftradar.yaml`,
cross-file exported symbols, or engine version automatically invalidates cached
entries so results stay 100% identical to a cold full scan.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Callable, Optional

from drift_radar.models import AtomicInvariant

CACHE_SCHEMA_VERSION = 1

EXTRA_IGNORED_DIRS = {
    "target",
    "vendor",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "out",
    ".tox",
    ".eggs",
    ".ruff_cache",
    ".cache",
    "storybook-static",
    "htmlcov",
}


def load_gitignore_matcher(root_dir: Path) -> Callable[[str, bool], bool]:
    """Return a predicate `is_ignored(rel_posix, is_dir)` honoring `.gitignore` rules."""
    gitignore_path = root_dir / ".gitignore"
    if not gitignore_path.is_file():
        return lambda _rel, _is_dir: False

    rules: list[tuple[bool, bool, bool, str]] = []  # (negated, dir_only, anchored, pattern)
    try:
        raw_lines = gitignore_path.read_text(encoding="utf-8-sig", errors="replace").splitlines()
    except OSError:
        return lambda _rel, _is_dir: False

    for line in raw_lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        negated = s.startswith("!")
        if negated:
            s = s[1:].strip()
        if not s:
            continue
        dir_only = s.endswith("/")
        if dir_only:
            s = s.rstrip("/")
        anchored = s.startswith("/")
        if anchored:
            s = s.lstrip("/")
        if not s:
            continue
        rules.append((negated, dir_only, anchored, s))

    if not rules:
        return lambda _rel, _is_dir: False

    def _matches(rel_posix: str, is_dir: bool) -> bool:
        norm = rel_posix.lstrip("./").replace("\\", "/")
        parts = norm.split("/")
        name = parts[-1]
        ignored = False

        for negated, dir_only, anchored, pat in rules:
            if dir_only and not is_dir:
                # A directory-only rule like `logs/` also ignores files nested inside `logs/...`
                matched_parent = any(
                    (fnmatch.fnmatch("/".join(parts[: idx + 1]), pat) if anchored or "/" in pat else fnmatch.fnmatch(parts[idx], pat))
                    for idx in range(len(parts) - 1)
                )
                if matched_parent:
                    ignored = not negated
                continue

            if anchored or "/" in pat:
                hit = fnmatch.fnmatch(norm, pat) or (
                    pat.endswith("/**") and norm.startswith(pat[:-3].rstrip("/") + "/")
                )
                if not hit and not is_dir:
                    # Also check parent directory prefix
                    hit = any(fnmatch.fnmatch("/".join(parts[: idx + 1]), pat) for idx in range(len(parts) - 1))
            else:
                hit = fnmatch.fnmatch(name, pat) or any(fnmatch.fnmatch(p, pat) for p in parts[:-1])

            if hit:
                ignored = not negated

        return ignored

    return _matches


def compute_context_fingerprint(
    root_dir: Path,
    symbol_fingerprint: str,
    engine_version: str,
) -> str:
    """Compute a deterministic fingerprint of project config + symbol table + engine version."""
    h = hashlib.sha256()
    h.update(f"engine:{engine_version}\n".encode("utf-8"))
    h.update(f"symbols:{symbol_fingerprint}\n".encode("utf-8"))
    for name in (".driftradar.yaml", ".driftradar.yml"):
        p = root_dir / name
        if p.is_file():
            try:
                h.update(name.encode("utf-8"))
                h.update(p.read_bytes())
            except OSError:
                pass
            break
    return h.hexdigest()[:24]


def default_cache_db(project_root: Path) -> Path:
    return project_root / ".driftradar" / "cache.db"


class IncrementalIRCache:
    """WAL-backed SQLite cache storing per-file extracted `AtomicInvariant` JSON payloads."""

    def __init__(self, db_path: Path, context_fingerprint: str) -> None:
        self.db_path = db_path
        self.context_fingerprint = context_fingerprint
        self._conn: Optional[sqlite3.Connection] = None

    def _connect(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        ver = conn.execute("PRAGMA user_version;").fetchone()[0]
        if ver != CACHE_SCHEMA_VERSION:
            conn.execute("DROP TABLE IF EXISTS file_ir_cache;")
            conn.execute(
                """
                CREATE TABLE file_ir_cache (
                    rel_path TEXT PRIMARY KEY,
                    size_bytes INTEGER NOT NULL,
                    mtime_ns INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    ctx_fp TEXT NOT NULL,
                    invariants_json TEXT NOT NULL
                );
                """
            )
            conn.execute(f"PRAGMA user_version = {CACHE_SCHEMA_VERSION};")
            conn.commit()
        self._conn = conn
        return conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.commit()
                self._conn.close()
            finally:
                self._conn = None

    def get(self, file_path: Path, rel_path: str) -> tuple[Optional[list[AtomicInvariant]], Optional[tuple[int, int, str]]]:
        """Look up cached invariants; returns `(invariants_or_None, (size, mtime_ns, sha256))`."""
        try:
            st = file_path.stat()
        except OSError:
            return None, None
        size = st.st_size
        mtime_ns = st.st_mtime_ns

        conn = self._connect()
        row = conn.execute(
            "SELECT size_bytes, mtime_ns, sha256, ctx_fp, invariants_json FROM file_ir_cache WHERE rel_path = ?",
            (rel_path,),
        ).fetchone()

        if row is not None and row[3] == self.context_fingerprint and row[0] == size and row[1] == mtime_ns:
            try:
                raw_list = json.loads(row[4])
                return [AtomicInvariant.model_validate(item) for item in raw_list], (size, mtime_ns, row[2])
            except Exception:
                pass

        try:
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()[:24]
        except OSError:
            return None, None

        if row is not None and row[3] == self.context_fingerprint and row[2] == digest:
            # File mtime changed (e.g. git checkout) but content is byte-identical
            try:
                raw_list = json.loads(row[4])
                invs = [AtomicInvariant.model_validate(item) for item in raw_list]
                conn.execute(
                    "UPDATE file_ir_cache SET size_bytes = ?, mtime_ns = ? WHERE rel_path = ?",
                    (size, mtime_ns, rel_path),
                )
                return invs, (size, mtime_ns, digest)
            except Exception:
                pass

        return None, (size, mtime_ns, digest)

    def put(
        self,
        rel_path: str,
        file_meta: Optional[tuple[int, int, str]],
        invariants: list[AtomicInvariant],
    ) -> None:
        if file_meta is None:
            return
        size, mtime_ns, digest = file_meta
        payload = json.dumps([inv.model_dump(mode="json") for inv in invariants], ensure_ascii=False)
        conn = self._connect()
        conn.execute(
            """
            INSERT INTO file_ir_cache (rel_path, size_bytes, mtime_ns, sha256, ctx_fp, invariants_json)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(rel_path) DO UPDATE SET
                size_bytes=excluded.size_bytes,
                mtime_ns=excluded.mtime_ns,
                sha256=excluded.sha256,
                ctx_fp=excluded.ctx_fp,
                invariants_json=excluded.invariants_json
            """,
            (rel_path, size, mtime_ns, digest, self.context_fingerprint, payload),
        )

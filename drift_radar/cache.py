"""Gitignore-aware path filtering and concurrency-safe WAL incremental file IR cache (v3.0).

Accelerates repeat scans on large enterprise repositories by caching per-file
extracted `AtomicInvariant` lists keyed on `(rel_path, sha256, context_fingerprint)`
in SQLite WAL mode with `BEGIN IMMEDIATE` + `busy_timeout=10000` + bounded retry.
Content `sha256` is always verified so same-size, same-mtime edits invalidate cleanly.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import random
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Optional, TypeVar

from drift_radar.models import AtomicInvariant
from drift_radar.redaction import redact_structure

CACHE_SCHEMA_VERSION = 2
_RETRY_ATTEMPTS = 14

_T = TypeVar("_T")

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


def _is_lock_error(exc: BaseException) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def _run_sqlite_retry(fn: Callable[[], _T]) -> _T:
    delay = 0.01
    for attempt in range(_RETRY_ATTEMPTS):
        try:
            return fn()
        except sqlite3.OperationalError as exc:
            if not _is_lock_error(exc) or attempt == _RETRY_ATTEMPTS - 1:
                raise
            time.sleep(delay + random.uniform(0.0, delay * 0.5))
            delay = min(delay * 1.6, 0.25)
    raise RuntimeError("unreachable")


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
    """Concurrency-safe WAL SQLite cache storing per-file extracted `AtomicInvariant` JSON payloads."""

    def __init__(self, db_path: Path, context_fingerprint: str) -> None:
        self.db_path = db_path
        self.context_fingerprint = context_fingerprint
        self._conn: Optional[sqlite3.Connection] = None
        self._pending_puts: list[tuple[str, int, int, str, str, str]] = []
        self._pending_kv: list[tuple[str, str, str]] = []

    def _connect(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)

        # Always set busy_timeout BEFORE journal_mode=WAL so cold-start concurrency never fails immediately
        conn.execute("PRAGMA busy_timeout=10000;")
        _run_sqlite_retry(lambda: conn.execute("PRAGMA journal_mode=WAL;"))
        conn.execute("PRAGMA synchronous=NORMAL;")

        def _ensure_schema() -> None:
            ver = conn.execute("PRAGMA user_version;").fetchone()[0]
            if ver == CACHE_SCHEMA_VERSION:
                return
            conn.execute("BEGIN IMMEDIATE;")
            try:
                ver2 = conn.execute("PRAGMA user_version;").fetchone()[0]
                if ver2 != CACHE_SCHEMA_VERSION:
                    conn.execute("DROP TABLE IF EXISTS file_ir_cache;")
                    conn.execute("DROP TABLE IF EXISTS kv_cache;")
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS file_ir_cache (
                            rel_path TEXT PRIMARY KEY,
                            size_bytes INTEGER NOT NULL,
                            mtime_ns INTEGER NOT NULL,
                            sha256 TEXT NOT NULL,
                            ctx_fp TEXT NOT NULL,
                            invariants_json TEXT NOT NULL
                        );
                        """
                    )
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS kv_cache (
                            cache_key TEXT PRIMARY KEY,
                            ctx_fp TEXT NOT NULL,
                            payload_json TEXT NOT NULL
                        );
                        """
                    )
                    conn.execute(f"PRAGMA user_version = {CACHE_SCHEMA_VERSION};")
                conn.execute("COMMIT;")
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise

        _run_sqlite_retry(_ensure_schema)
        self._conn = conn
        return conn

    def flush(self) -> None:
        """Atomically flush all buffered writes inside a single short `BEGIN IMMEDIATE` transaction."""
        if not self._pending_puts and not self._pending_kv:
            return
        conn = self._connect()
        puts = list(self._pending_puts)
        kvs = list(self._pending_kv)

        def _commit_batch() -> None:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                if puts:
                    conn.executemany(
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
                        puts,
                    )
                if kvs:
                    conn.executemany(
                        """
                        INSERT INTO kv_cache (cache_key, ctx_fp, payload_json)
                        VALUES (?, ?, ?)
                        ON CONFLICT(cache_key) DO UPDATE SET
                            ctx_fp=excluded.ctx_fp,
                            payload_json=excluded.payload_json
                        """,
                        kvs,
                    )
                conn.execute("COMMIT;")
            except Exception:
                try:
                    conn.execute("ROLLBACK;")
                except sqlite3.Error:
                    pass
                raise

        _run_sqlite_retry(_commit_batch)
        self._pending_puts.clear()
        self._pending_kv.clear()

    def close(self) -> None:
        if self._conn is not None:
            try:
                self.flush()
            finally:
                try:
                    self._conn.close()
                finally:
                    self._conn = None
        else:
            self._pending_puts.clear()
            self._pending_kv.clear()

    def get(
        self,
        file_path: Path,
        rel_path: str,
    ) -> tuple[Optional[list[AtomicInvariant]], Optional[tuple[int, int, str]]]:
        """Look up cached invariants using content `sha256` + `context_fingerprint` verification."""
        try:
            st = file_path.stat()
            raw_bytes = file_path.read_bytes()
        except OSError:
            return None, None
        size = st.st_size
        mtime_ns = st.st_mtime_ns
        digest = hashlib.sha256(raw_bytes).hexdigest()[:24]

        conn = self._connect()
        row = _run_sqlite_retry(
            lambda: conn.execute(
                "SELECT size_bytes, mtime_ns, sha256, ctx_fp, invariants_json FROM file_ir_cache WHERE rel_path = ?",
                (rel_path,),
            ).fetchone()
        )

        # Always require matching content sha256 AND context_fingerprint (immune to same-size/same-mtime mutations!)
        if row is not None and row[3] == self.context_fingerprint and row[2] == digest:
            try:
                raw_list = json.loads(row[4])
                invs = [AtomicInvariant.model_validate(item) for item in raw_list]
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
        dumped = redact_structure([inv.model_dump(mode="json") for inv in invariants])
        payload = json.dumps(dumped, ensure_ascii=False)
        self._pending_puts.append((rel_path, size, mtime_ns, digest, self.context_fingerprint, payload))

    def get_blob(self, cache_key: str, expected_fp: str) -> Optional[Any]:
        """Retrieve a cached JSON blob (e.g. open-discovery candidates) if fingerprint matches."""
        conn = self._connect()
        row = _run_sqlite_retry(
            lambda: conn.execute(
                "SELECT ctx_fp, payload_json FROM kv_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
        )
        if row is not None and row[0] == expected_fp:
            try:
                return json.loads(row[1])
            except Exception:
                return None
        return None

    def put_blob(self, cache_key: str, expected_fp: str, payload: Any) -> None:
        """Buffer a JSON blob write (redacted) for atomic commit on flush/close."""
        safe = redact_structure(payload)
        self._pending_kv.append((cache_key, expected_fp, json.dumps(safe, ensure_ascii=False)))

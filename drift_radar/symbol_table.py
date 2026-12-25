"""Lightweight cross-file project symbol table for constant & env-var propagation.

Collects scalar constants exported across Python, TypeScript/JS, Go, Java, and `.env*`
files before per-file invariant extraction so guards such as:
  - `if customer_tier == "vip" and days_since_purchase <= VIP_REFUND_DAYS:` (imported)
  - `z.number().max(MAX_REFUND_DAYS)` (imported from `./constants`)
  - `int(os.getenv("MAX_REFUND_WINDOW_DAYS", "14"))` / `Number(process.env.X ?? 14)`
resolve to concrete values with exact provenance.
"""

from __future__ import annotations

import ast
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from drift_radar.extractors.base import rel_posix_path

_TS_EXPORT_CONST_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)"
    r"(?:\s*:\s*[^=]+)?\s*=\s*(?P<val>true|false|'[^']*'|\"[^\"]*\"|-?\d+(?:[_\d]*)(?:\.\d+)?)\s*;?"
)
_TS_OBJ_PROP_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*(?P<val>true|false|'[^']*'|\"[^\"]*\"|-?\d+(?:[_\d]*)(?:\.\d+)?)\s*,?"
)
_GO_CONST_RE = re.compile(
    r"^\s*(?:const\s+|var\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:[A-Za-z0-9_]+)?\s*=\s*"
    r"(?P<val>true|false|\"[^\"]*\"|-?\d+(?:[_\d]*)(?:\.\d+)?)\s*(?://.*)?$"
)
_JAVA_CONST_RE = re.compile(
    r"\b(?:(?:public|private|protected)\s+)?(?:static\s+)?final\s+[A-Za-z0-9_<>\[\]]+\s+"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
    r"(?P<val>true|false|\"[^\"]*\"|-?\d+(?:[_\d]*)(?:\.\d+)?)[LlfFdD]?\s*;"
)
_PROP_KV_RE = re.compile(
    r"^\s*(?P<key>[A-Za-z0-9_.\-]+)\s*(?:=|:)\s*(?P<val>[^#!\n]*?)\s*(?:(?:#|!).*)?$"
)
_ENV_KV_RE = re.compile(
    r"^\s*(?:export\s+)?(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<val>[^#\n]*?)\s*(?:#.*)?$"
)


@dataclass(frozen=True)
class SymbolEntry:
    """Resolved cross-file constant or environment variable value with provenance."""

    name: str
    value: bool | float | int | str
    source_path: str
    line_start: int
    module_stem: str


def _parse_scalar_str(raw: str) -> Optional[bool | float | int | str]:
    s = raw.strip()
    if not s:
        return None
    if s.lower() == "true":
        return True
    if s.lower() == "false":
        return False
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        return s[1:-1]
    try:
        cleaned = s.replace("_", "")
        if "." in cleaned:
            return float(cleaned)
        return int(cleaned)
    except ValueError:
        return None


def _py_literal(node: ast.AST) -> Any:
    if isinstance(node, ast.Constant) and isinstance(node.value, (bool, int, float, str)):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        if isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, (int, float)):
            return -node.operand.value
    return None


class ProjectSymbolTable:
    """Read-only index of scalar constants and `.env` definitions across a repository."""

    def __init__(self) -> None:
        self._by_module: dict[tuple[str, str], SymbolEntry] = {}
        self._by_name: dict[str, list[SymbolEntry]] = {}
        self._env_vars: dict[str, SymbolEntry] = {}

    @classmethod
    def build(cls, files: list[Path], root_dir: Path) -> "ProjectSymbolTable":
        table = cls()
        for fp in files:
            rel = rel_posix_path(fp, root_dir)
            suf = fp.suffix.lower()
            fname = fp.name.lower()

            if fname == ".env" or fname.startswith(".env.") or fname.endswith(".env"):
                table._index_env(fp, rel)
            elif suf == ".py":
                table._index_python(fp, rel)
            elif suf in {".ts", ".tsx", ".js", ".mjs", ".cjs"}:
                table._index_ts_js(fp, rel)
            elif suf == ".go":
                table._index_go(fp, rel)
            elif suf == ".java":
                table._index_java(fp, rel)
            elif suf == ".toml" and fname != "pyproject.toml":
                table._index_toml(fp, rel)
            elif suf == ".properties":
                table._index_properties(fp, rel)
        return table

    def _register(self, entry: SymbolEntry) -> None:
        self._by_module[(entry.module_stem.lower(), entry.name)] = entry
        self._by_name.setdefault(entry.name, []).append(entry)

    def _index_env(self, fp: Path, rel: str) -> None:
        try:
            lines = fp.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        except OSError:
            return
        for lno, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            m = _ENV_KV_RE.match(raw)
            if not m:
                continue
            val = _parse_scalar_str(m.group("val"))
            if val is None:
                val = m.group("val").strip().strip("'\"")
            key = m.group("key")
            self._env_vars[key] = SymbolEntry(
                name=key,
                value=val,
                source_path=rel,
                line_start=lno,
                module_stem=".env",
            )

    def _index_python(self, fp: Path, rel: str) -> None:
        try:
            src = fp.read_text(encoding="utf-8-sig", errors="replace")
            tree = ast.parse(src, filename=rel)
        except (OSError, SyntaxError):
            return
        stem = fp.stem
        for node in tree.body:
            target_name: Optional[str] = None
            val_node: Optional[ast.AST] = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                target_name = node.targets[0].id
                val_node = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                target_name = node.target.id
                val_node = node.value
            if not target_name or val_node is None:
                continue
            lit = _py_literal(val_node)
            if lit is not None:
                self._register(
                    SymbolEntry(
                        name=target_name,
                        value=lit,
                        source_path=rel,
                        line_start=getattr(node, "lineno", 1),
                        module_stem=stem,
                    )
                )
            elif isinstance(val_node, ast.Dict):
                for k_node, v_node in zip(val_node.keys, val_node.values):
                    if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                        v_lit = _py_literal(v_node)
                        if v_lit is not None:
                            self._register(
                                SymbolEntry(
                                    name=k_node.value,
                                    value=v_lit,
                                    source_path=rel,
                                    line_start=getattr(k_node, "lineno", getattr(node, "lineno", 1)),
                                    module_stem=stem,
                                )
                            )

    def _index_ts_js(self, fp: Path, rel: str) -> None:
        try:
            lines = fp.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        except OSError:
            return
        stem = fp.stem
        for lno, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith(("//", "/*", "*")):
                continue
            m = _TS_EXPORT_CONST_RE.match(raw) or _TS_OBJ_PROP_RE.match(raw)
            if not m:
                continue
            val = _parse_scalar_str(m.group("val"))
            if val is not None:
                self._register(
                    SymbolEntry(
                        name=m.group("name"),
                        value=val,
                        source_path=rel,
                        line_start=lno,
                        module_stem=stem,
                    )
                )

    def _index_go(self, fp: Path, rel: str) -> None:
        try:
            lines = fp.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        except OSError:
            return
        stem = fp.stem
        in_const_block = False
        for lno, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith("//"):
                continue
            if stripped.startswith("const ("):
                in_const_block = True
                continue
            if in_const_block and stripped == ")":
                in_const_block = False
                continue
            if not (in_const_block or stripped.startswith(("const ", "var "))):
                continue
            m = _GO_CONST_RE.match(raw)
            if not m:
                continue
            val = _parse_scalar_str(m.group("val"))
            if val is not None:
                self._register(
                    SymbolEntry(
                        name=m.group("name"),
                        value=val,
                        source_path=rel,
                        line_start=lno,
                        module_stem=stem,
                    )
                )

    def _index_java(self, fp: Path, rel: str) -> None:
        try:
            lines = fp.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        except OSError:
            return
        stem = fp.stem
        for lno, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith(("//", "/*", "*")):
                continue
            for m in _JAVA_CONST_RE.finditer(raw):
                val = _parse_scalar_str(m.group("val"))
                if val is not None:
                    self._register(
                        SymbolEntry(
                            name=m.group("name"),
                            value=val,
                            source_path=rel,
                            line_start=lno,
                            module_stem=stem,
                        )
                    )

    def _index_toml(self, fp: Path, rel: str) -> None:
        try:
            data = tomllib.loads(fp.read_text(encoding="utf-8-sig", errors="replace"))
        except Exception:
            return
        stem = fp.stem

        def _walk(obj: Any) -> None:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if isinstance(v, dict):
                        _walk(v)
                    elif isinstance(v, (bool, int, float, str)):
                        self._register(
                            SymbolEntry(
                                name=str(k),
                                value=v,
                                source_path=rel,
                                line_start=1,
                                module_stem=stem,
                            )
                        )

        _walk(data)

    def _index_properties(self, fp: Path, rel: str) -> None:
        try:
            lines = fp.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        except OSError:
            return
        stem = fp.stem
        for lno, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith(("#", "!")):
                continue
            m = _PROP_KV_RE.match(raw)
            if not m:
                continue
            val = _parse_scalar_str(m.group("val"))
            if val is not None:
                key = m.group("key").strip()
                leaf = key.split(".")[-1].replace("-", "_")
                self._register(
                    SymbolEntry(
                        name=leaf,
                        value=val,
                        source_path=rel,
                        line_start=lno,
                        module_stem=stem,
                    )
                )

    def lookup(
        self,
        name: str,
        *,
        preferred_module: Optional[str] = None,
        exclude_path: Optional[str] = None,
    ) -> Optional[SymbolEntry]:
        """Resolve an imported/referenced symbol to a concrete scalar constant."""
        if preferred_module:
            mod_stem = Path(preferred_module).stem.lower()
            hit = self._by_module.get((mod_stem, name))
            if hit is not None and hit.source_path != exclude_path:
                return hit

        entries = [e for e in self._by_name.get(name, []) if e.source_path != exclude_path]
        if len(entries) == 1:
            return entries[0]
        # When multiple modules share the same constant name, require unambiguous module hint
        if entries and preferred_module:
            mod_low = preferred_module.lower()
            for e in entries:
                if mod_low in e.source_path.lower():
                    return e
        return None

    def lookup_env(self, key: str) -> Optional[SymbolEntry]:
        return self._env_vars.get(key)

    def fingerprint(self) -> str:
        """Deterministic digest of all indexed cross-file symbols & env vars for cache invalidation."""
        import hashlib

        h = hashlib.sha256()
        for (_, name), entry in sorted(self._by_module.items()):
            h.update(f"{entry.source_path}:{name}={entry.value!r}\n".encode("utf-8"))
        for key, entry in sorted(self._env_vars.items()):
            h.update(f"env:{key}={entry.value!r}\n".encode("utf-8"))
        return h.hexdigest()[:20]

"""Multi-language AST symbol graph & bounded-depth constant folding for DriftRadar v3.0.

Collects scalar constants, enums, duration/decimal constructors, and non-sensitive `.env`
definitions across Python, TypeScript/JS, Go, Java, TOML, and `.properties` files before
per-file invariant extraction so guards and derived expressions such as:
  - `7 * 24 * 3600`, `BASE_DAYS * 2`, `2_000 * 100`, `10_000 / 2`
  - Python `timedelta(days=14)` / `Decimal("0.05")` / `IntEnum`
  - TypeScript `14 as const` / `3000 satisfies number` / `enum`
  - Go `14 * 24 * time.Hour`
  - Java `Duration.ofDays(14)` / `BigDecimal.valueOf(0.05)`
  - Config env defaults `${TIMEOUT:-30}` / `${REFUND_DAYS:21}`
resolve deterministically with bounded recursion depth (max depth 8) and cycle detection.
"""

from __future__ import annotations

import ast
import hashlib
import re
try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:
    try:
        import tomli as tomllib  # type: ignore[import-not-found]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

from drift_radar.extractors.base import rel_posix_path
from drift_radar.redaction import is_sensitive_key

MAX_FOLD_DEPTH = 8

_ENV_PLACEHOLDER_RE = re.compile(
    r"^\s*['\"]?\$\{(?P<var>[A-Za-z_][A-Za-z0-9_]*)\s*(?::-|:|-)\s*(?P<default>[^}]*)\}['\"]?\s*$"
)
_TS_DECL_RE = re.compile(
    r"^\s*(?:export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)"
    r"(?:\s*:\s*[^=]+)?\s*=\s*(?P<expr>.+?)\s*;?\s*(?://.*)?$"
)
_TS_OBJ_PROP_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*(?P<expr>true|false|'[^']*'|\"[^\"]*\"|[^,\n{}()\[\]]+?)\s*,?\s*(?://.*)?$"
)
_TS_ENUM_START_RE = re.compile(r"^\s*(?:export\s+)?(?:const\s+)?enum\s+(?P<ename>[A-Za-z_$][A-Za-z0-9_$]*)\s*\{")
_TS_ENUM_MEMBER_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?P<expr>[^,}]+?)\s*,?\s*(?://.*)?$"
)
_GO_CONST_RE = re.compile(
    r"^\s*(?:const\s+|var\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:[A-Za-z0-9_.*]+)?\s*=\s*"
    r"(?P<expr>.+?)\s*(?://.*)?$"
)
_JAVA_CONST_RE = re.compile(
    r"\b(?:(?:public|private|protected)\s+)?(?:static\s+)?final\s+[A-Za-z0-9_<>\[\].]+\s+"
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<expr>[^;]+?)\s*;"
)
_PROP_KV_RE = re.compile(
    r"^\s*(?P<key>[A-Za-z0-9_.\-]+)\s*(?:=|:)\s*(?P<val>[^#!\n]*?)\s*(?:(?:#|!).*)?$"
)
_ENV_KV_RE = re.compile(
    r"^\s*(?:export\s+)?(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<val>[^#\n]*?)\s*(?:#.*)?$"
)

_GO_TIME_UNITS: dict[str, tuple[float, str]] = {
    "Nanosecond": (1e-9, "ms"),
    "Microsecond": (1e-6, "ms"),
    "Millisecond": (1e-3, "ms"),
    "Second": (1.0, "秒"),
    "Minute": (60.0, "分钟"),
    "Hour": (3600.0, "小时"),
}

_JAVA_DURATION_CALL_RE = re.compile(
    r"^(?:java\.time\.)?Duration\.of(Days|Hours|Minutes|Seconds|Millis)\s*\((.+)\)$"
)
_JAVA_PERIOD_CALL_RE = re.compile(
    r"^(?:java\.time\.)?Period\.of(Days|Weeks|Months|Years)\s*\((.+)\)$"
)
_JAVA_BIGDEC_CALL_RE = re.compile(
    r"^(?:(?:java\.math\.)?BigDecimal\.valueOf|new\s+(?:java\.math\.)?BigDecimal)\s*\((.+)\)$"
)
_GO_DURATION_CAST_RE = re.compile(r"^time\.Duration\s*\((.+)\)$")
_TS_TYPE_ASSERT_TAIL_RE = re.compile(
    r"\s+(?:as\s+(?:const|number|string|boolean|bigint|any|unknown|[A-Za-z_$][A-Za-z0-9_$.<>|\s]*)"
    r"|satisfies\s+[A-Za-z_$][A-Za-z0-9_$.<>|\s{}]*)\s*$"
)
_JAVA_NUM_SUFFIX_RE = re.compile(r"(?<![A-Za-z0-9_])(\d[\d_]*(?:\.\d[\d_]*)?)[LlfFdD]\b")


@dataclass(frozen=True)
class SymbolEntry:
    """Resolved cross-file constant or environment variable value with provenance."""

    name: str
    value: bool | float | int | str
    source_path: str
    line_start: int
    module_stem: str
    unit_hint: Optional[str] = None


def parse_env_placeholder(raw: str) -> Optional[tuple[str, str]]:
    """Extract `(var_name, default_value)` from `${VAR:-default}` / `${VAR:default}` placeholders.

    Returns None for sensitive credential variables (e.g. `${DB_PASSWORD:-...}`).
    """
    if not raw or "${" not in raw:
        return None
    m = _ENV_PLACEHOLDER_RE.match(raw.strip())
    if not m:
        return None
    var_name = m.group("var").strip()
    if is_sensitive_key(var_name):
        return None
    default_val = m.group("default").strip()
    if not default_val:
        return None
    return var_name, default_val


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
    if s.endswith(("L", "l", "F", "f", "D", "d")) and len(s) > 1:
        core = s[:-1].replace("_", "")
        if re.fullmatch(r"-?\d+(?:\.\d+)?", core):
            s = core
    try:
        cleaned = s.replace("_", "")
        if "." in cleaned:
            return float(cleaned)
        return int(cleaned)
    except ValueError:
        return None


def _seconds_to_val_and_unit(
    total_secs: float,
    *,
    prefer_days: bool = False,
    prefer_hours: bool = False,
    prefer_minutes: bool = False,
    prefer_ms: bool = False,
) -> tuple[float, str]:
    """Convert total seconds from a duration constructor into a human-friendly `(value, unit_hint)`."""
    if total_secs != 0 and abs(total_secs) >= 86400.0 and abs(total_secs % 86400.0) < 1e-6:
        return round(total_secs / 86400.0, 6), "天"
    if prefer_days and abs(total_secs) >= 1.0:
        return round(total_secs / 86400.0, 6), "天"
    if prefer_hours and abs(total_secs % 3600.0) < 1e-6:
        return round(total_secs / 3600.0, 6), "小时"
    if prefer_minutes and abs(total_secs % 60.0) < 1e-6:
        return round(total_secs / 60.0, 6), "分钟"
    if prefer_ms and abs(total_secs) < 10.0:
        return round(total_secs * 1000.0, 6), "ms"
    return round(total_secs, 6), "秒"


def _py_dotted_name(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _py_dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return None


def _py_literal(node: ast.AST) -> Any:
    if isinstance(node, ast.Constant) and isinstance(node.value, (bool, int, float, str)):
        return node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        if isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, (int, float)) and not isinstance(node.operand.value, bool):
            return -node.operand.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.UAdd):
        if isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, (int, float)) and not isinstance(node.operand.value, bool):
            return +node.operand.value
    return None


def eval_python_const_expr(
    node: ast.AST,
    lookup_fn: Optional[Callable[[str], Any]] = None,
    *,
    max_depth: int = MAX_FOLD_DEPTH,
    _depth: int = 0,
    _visiting: Optional[frozenset[str]] = None,
) -> tuple[Any, Optional[str]]:
    """Safely evaluate a Python constant expression with bounded depth and cycle detection.

    Supports:
      - Scalar literals and unary +/-
      - Arithmetic `+`, `-`, `*`, `/`, `//` (e.g. `7 * 24 * 3600`, `BASE_DAYS * 2`, `2_000 * 100`, `10_000 / 2`)
      - `timedelta(...)` / `datetime.timedelta(...)` -> `(val, unit_hint)`
      - `Decimal("0.05")` / `int(...)` / `float(...)`
      - Local/imported constant & `IntEnum` references via `lookup_fn`
    """
    if _depth > max_depth or node is None:
        return None, None
    visiting = _visiting or frozenset()

    if isinstance(node, ast.Constant) and isinstance(node.value, (bool, int, float, str)):
        return node.value, None

    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        val, unit = eval_python_const_expr(
            node.operand, lookup_fn, max_depth=max_depth, _depth=_depth + 1, _visiting=visiting
        )
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return (-val if isinstance(node.op, ast.USub) else +val), unit
        return None, None

    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv)):
        lv, lu = eval_python_const_expr(
            node.left, lookup_fn, max_depth=max_depth, _depth=_depth + 1, _visiting=visiting
        )
        rv, ru = eval_python_const_expr(
            node.right, lookup_fn, max_depth=max_depth, _depth=_depth + 1, _visiting=visiting
        )
        if not (
            isinstance(lv, (int, float))
            and not isinstance(lv, bool)
            and isinstance(rv, (int, float))
            and not isinstance(rv, bool)
        ):
            return None, None
        unit = lu or ru
        if isinstance(node.op, ast.Add):
            return lv + rv, unit
        if isinstance(node.op, ast.Sub):
            return lv - rv, unit
        if isinstance(node.op, ast.Mult):
            return lv * rv, unit
        if isinstance(node.op, ast.Div):
            if rv == 0:
                return None, None
            return lv / rv, unit
        if isinstance(node.op, ast.FloorDiv):
            if rv == 0:
                return None, None
            return lv // rv, unit
        return None, None

    if isinstance(node, (ast.Name, ast.Attribute)) and lookup_fn is not None:
        dotted = _py_dotted_name(node)
        if not dotted or dotted in visiting:
            return None, None
        res = lookup_fn(dotted)
        if res is None:
            return None, None
        if isinstance(res, ast.AST):
            return eval_python_const_expr(
                res,
                lookup_fn,
                max_depth=max_depth,
                _depth=_depth + 1,
                _visiting=visiting | {dotted},
            )
        if isinstance(res, tuple) and len(res) == 2:
            v, u = res
            if isinstance(v, ast.AST):
                return eval_python_const_expr(
                    v,
                    lookup_fn,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                    _visiting=visiting | {dotted},
                )
            return v, u
        return res, None

    if isinstance(node, ast.Call):
        fn_dotted = _py_dotted_name(node.func) or ""
        fn_leaf = fn_dotted.split(".")[-1]

        if fn_leaf == "Decimal" and len(node.args) == 1:
            inner, _ = eval_python_const_expr(
                node.args[0], lookup_fn, max_depth=max_depth, _depth=_depth + 1, _visiting=visiting
            )
            if isinstance(inner, (int, float)) and not isinstance(inner, bool):
                return float(inner), None
            if isinstance(inner, str):
                try:
                    return float(inner.strip().replace("_", "")), None
                except ValueError:
                    return None, None
            return None, None

        if fn_leaf in {"int", "float"} and len(node.args) == 1:
            inner, unit = eval_python_const_expr(
                node.args[0], lookup_fn, max_depth=max_depth, _depth=_depth + 1, _visiting=visiting
            )
            if isinstance(inner, (int, float)) and not isinstance(inner, bool):
                return (int(inner) if fn_leaf == "int" else float(inner)), unit
            if isinstance(inner, str):
                try:
                    cleaned = inner.strip().replace("_", "")
                    return (int(float(cleaned)) if fn_leaf == "int" else float(cleaned)), unit
                except ValueError:
                    return None, None
            return None, None

        if fn_leaf == "timedelta":
            pos_order = ("days", "seconds", "microseconds", "milliseconds", "minutes", "hours", "weeks")
            vals: dict[str, float] = {}
            for idx, arg in enumerate(node.args):
                if idx >= len(pos_order):
                    return None, None
                v, _ = eval_python_const_expr(
                    arg, lookup_fn, max_depth=max_depth, _depth=_depth + 1, _visiting=visiting
                )
                if not isinstance(v, (int, float)) or isinstance(v, bool):
                    return None, None
                vals[pos_order[idx]] = float(v)
            for kw in node.keywords:
                if kw.arg not in pos_order:
                    return None, None
                v, _ = eval_python_const_expr(
                    kw.value, lookup_fn, max_depth=max_depth, _depth=_depth + 1, _visiting=visiting
                )
                if not isinstance(v, (int, float)) or isinstance(v, bool):
                    return None, None
                vals[kw.arg] = float(v)
            if not vals:
                return None, None
            total_secs = (
                vals.get("weeks", 0.0) * 604800.0
                + vals.get("days", 0.0) * 86400.0
                + vals.get("hours", 0.0) * 3600.0
                + vals.get("minutes", 0.0) * 60.0
                + vals.get("seconds", 0.0)
                + vals.get("milliseconds", 0.0) / 1000.0
                + vals.get("microseconds", 0.0) / 1_000_000.0
            )
            return _seconds_to_val_and_unit(
                total_secs,
                prefer_days=bool(vals.get("days") or vals.get("weeks")),
                prefer_hours=bool(vals.get("hours") and not vals.get("minutes") and not vals.get("seconds")),
                prefer_minutes=bool(vals.get("minutes") and not vals.get("seconds")),
                prefer_ms=bool(vals.get("milliseconds") and not vals.get("seconds")),
            )

    return None, None


def _strip_ts_type_assertions(expr: str) -> str:
    s = expr.strip().rstrip(";,")
    # Iteratively strip outer parens + trailing `as const` / `satisfies number`
    for _ in range(4):
        prev = s
        if s.startswith("(") and s.endswith(")"):
            # Only strip balanced wrapping parens
            depth = 0
            balanced = True
            for i, ch in enumerate(s):
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0 and i < len(s) - 1:
                        balanced = False
                        break
            if balanced:
                s = s[1:-1].strip()
        s = _TS_TYPE_ASSERT_TAIL_RE.sub("", s).strip()
        if s == prev:
            break
    return s


def eval_text_const_expr(
    expr: str,
    lookup_fn: Optional[Callable[[str], Any]] = None,
    *,
    lang: str = "generic",
    max_depth: int = MAX_FOLD_DEPTH,
    _depth: int = 0,
    _visiting: Optional[frozenset[str]] = None,
) -> tuple[Any, Optional[str]]:
    """Safely evaluate a TS/JS/Go/Java/generic scalar or constant arithmetic/constructor expression.

    Supports:
      - Arithmetic: `7 * 24 * 3600`, `BASE_DAYS * 2`, `2_000 * 100`, `10_000 / 2`
      - TypeScript: `14 as const`, `3000 satisfies number`
      - Go: `14 * 24 * time.Hour`, `30 * time.Minute`, `time.Duration(10) * time.Second`
      - Java: `Duration.ofDays(14)`, `Period.ofWeeks(2)`, `BigDecimal.valueOf(0.05)`, `new BigDecimal("0.05")`
    """
    if _depth > max_depth or not expr:
        return None, None
    visiting = _visiting or frozenset()

    s = expr.strip().rstrip(";,")
    if not s:
        return None, None

    if lang in {"ts", "js", "generic"}:
        s = _strip_ts_type_assertions(s)

    # Direct scalar fast-path
    lit = _parse_scalar_str(s)
    if lit is not None:
        return lit, None

    # Java Duration / Period / BigDecimal constructors
    if lang in {"java", "generic"}:
        if s in {"BigDecimal.ZERO", "java.math.BigDecimal.ZERO"}:
            return 0.0, None
        if s in {"BigDecimal.ONE", "java.math.BigDecimal.ONE"}:
            return 1.0, None
        if s in {"BigDecimal.TEN", "java.math.BigDecimal.TEN"}:
            return 10.0, None
        m_dur = _JAVA_DURATION_CALL_RE.match(s)
        if m_dur:
            kind, inner_s = m_dur.group(1), m_dur.group(2).strip()
            iv, _ = eval_text_const_expr(
                inner_s, lookup_fn, lang=lang, max_depth=max_depth, _depth=_depth + 1, _visiting=visiting
            )
            if isinstance(iv, (int, float)) and not isinstance(iv, bool):
                unit_map = {
                    "Days": "天",
                    "Hours": "小时",
                    "Minutes": "分钟",
                    "Seconds": "秒",
                    "Millis": "ms",
                }
                return float(iv), unit_map[kind]
            return None, None
        m_per = _JAVA_PERIOD_CALL_RE.match(s)
        if m_per:
            kind, inner_s = m_per.group(1), m_per.group(2).strip()
            iv, _ = eval_text_const_expr(
                inner_s, lookup_fn, lang=lang, max_depth=max_depth, _depth=_depth + 1, _visiting=visiting
            )
            if isinstance(iv, (int, float)) and not isinstance(iv, bool):
                unit_map = {"Days": "天", "Weeks": "周", "Months": "月", "Years": "年"}
                return float(iv), unit_map[kind]
            return None, None
        m_bd = _JAVA_BIGDEC_CALL_RE.match(s)
        if m_bd:
            inner_s = m_bd.group(1).strip()
            iv, _ = eval_text_const_expr(
                inner_s, lookup_fn, lang=lang, max_depth=max_depth, _depth=_depth + 1, _visiting=visiting
            )
            if isinstance(iv, (int, float)) and not isinstance(iv, bool):
                return float(iv), None
            if isinstance(iv, str):
                try:
                    return float(iv.strip().replace("_", "")), None
                except ValueError:
                    return None, None
            return None, None

    # Go `time.Duration(x)` wrapper
    if lang in {"go", "generic"}:
        m_gd = _GO_DURATION_CAST_RE.match(s)
        if m_gd:
            return eval_text_const_expr(
                m_gd.group(1).strip(), lookup_fn, lang=lang, max_depth=max_depth, _depth=_depth + 1, _visiting=visiting
            )

    # Normalize Go `time.<Unit>` inside arithmetic expressions (e.g. `14 * 24 * time.Hour`)
    has_go_time_unit = False
    go_time_unit_kind: Optional[str] = None
    py_expr = s
    if lang in {"go", "generic"} and "time." in py_expr:
        def _sub_go_time(m: re.Match[str]) -> str:
            nonlocal has_go_time_unit, go_time_unit_kind
            uname = m.group(1)
            if uname in _GO_TIME_UNITS:
                has_go_time_unit = True
                go_time_unit_kind = uname
                return str(_GO_TIME_UNITS[uname][0])
            return m.group(0)

        py_expr = re.sub(r"\btime\.(Nanosecond|Microsecond|Millisecond|Second|Minute|Hour)\b", _sub_go_time, py_expr)
        # Unwrap nested `time.Duration(N)` inside expressions like `time.Duration(14) * 24 * time.Hour`
        py_expr = re.sub(r"\btime\.Duration\s*\(", "(", py_expr)

    # Normalize Java/Go/TS numeric literal suffixes (e.g. `10_000L`, `0.05d`, `2.5f`) and booleans
    if lang in {"java", "go", "ts", "js", "generic"}:
        py_expr = _JAVA_NUM_SUFFIX_RE.sub(r"\1", py_expr)
    py_expr = re.sub(r"\btrue\b", "True", py_expr)
    py_expr = re.sub(r"\bfalse\b", "False", py_expr)

    # Fast-reject anything with function calls/subscripts/control syntax before calling ast.parse
    if len(py_expr) > 240 or any(
        ch in py_expr for ch in ("{", "}", "[", "]", ";", "\n", "\r", "`", ":", "?", "<", ">", "=", ",", "!", "&", "|")
    ):
        return None, None

    try:
        parsed = ast.parse(py_expr, mode="eval")
    except SyntaxError:
        return None, None

    def _wrapped_lookup(name: str) -> Any:
        if lookup_fn is None or name in visiting:
            return None
        res = lookup_fn(name)
        if isinstance(res, str):
            # Could be a raw deferred expression string; guard against treating plain string literals as expr
            return eval_text_const_expr(
                res,
                lookup_fn,
                lang=lang,
                max_depth=max_depth,
                _depth=_depth + 1,
                _visiting=visiting | {name},
            )
        return res

    val, unit = eval_python_const_expr(
        parsed.body,
        _wrapped_lookup,
        max_depth=max_depth,
        _depth=_depth + 1,
        _visiting=visiting,
    )
    if val is None:
        return None, None
    if has_go_time_unit and isinstance(val, (int, float)) and not isinstance(val, bool):
        return _seconds_to_val_and_unit(
            float(val),
            prefer_hours=(go_time_unit_kind == "Hour"),
            prefer_minutes=(go_time_unit_kind == "Minute"),
            prefer_ms=(go_time_unit_kind in {"Millisecond", "Microsecond", "Nanosecond"}),
        )
    return val, unit


@dataclass
class _DeferredSymbol:
    name: str
    expr: Any  # ast.AST for Python or str for TS/Go/Java
    lang: str
    source_path: str
    line_start: int
    module_stem: str


class ProjectSymbolTable:
    """Read-only index of scalar constants, folded expressions, enums, and non-sensitive `.env` definitions."""

    def __init__(self) -> None:
        self._by_module: dict[tuple[str, str], SymbolEntry] = {}
        self._by_name: dict[str, list[SymbolEntry]] = {}
        self._env_vars: dict[str, SymbolEntry] = {}
        self._deferred: list[_DeferredSymbol] = []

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

        table._resolve_deferred()
        return table

    def _register(self, entry: SymbolEntry) -> None:
        key = (entry.module_stem.lower(), entry.name)
        if key in self._by_module:
            return
        self._by_module[key] = entry
        self._by_name.setdefault(entry.name, []).append(entry)

    def _resolve_deferred(self) -> None:
        """Resolve multi-file derived constant expressions up to MAX_FOLD_DEPTH iterations."""
        if not self._deferred:
            return
        pending = list(self._deferred)
        self._deferred.clear()

        for _ in range(MAX_FOLD_DEPTH):
            if not pending:
                break
            next_pending: list[_DeferredSymbol] = []
            progressed = False
            for item in pending:
                def _lookup(sym: str, _stem: str = item.module_stem, _path: str = item.source_path) -> Any:
                    # 1. Same-module hit first
                    hit = self._by_module.get((_stem.lower(), sym))
                    if hit is not None:
                        return (hit.value, hit.unit_hint)
                    # 2. Dotted `Mod.CONST`
                    if "." in sym:
                        mod_part, attr_part = sym.rsplit(".", 1)
                        hit2 = self._by_module.get((mod_part.lower(), attr_part))
                        if hit2 is not None:
                            return (hit2.value, hit2.unit_hint)
                        entry2 = self.lookup(attr_part, preferred_module=mod_part)
                        if entry2 is not None:
                            return (entry2.value, entry2.unit_hint)
                    # 3. Unambiguous global hit
                    entry = self.lookup(sym)
                    if entry is not None:
                        return (entry.value, entry.unit_hint)
                    return None

                if item.lang == "py" and isinstance(item.expr, ast.AST):
                    val, unit = eval_python_const_expr(item.expr, _lookup, max_depth=MAX_FOLD_DEPTH)
                else:
                    val, unit = eval_text_const_expr(
                        str(item.expr), _lookup, lang=item.lang, max_depth=MAX_FOLD_DEPTH
                    )
                if val is not None and isinstance(val, (bool, int, float, str)):
                    self._register(
                        SymbolEntry(
                            name=item.name,
                            value=val,
                            source_path=item.source_path,
                            line_start=item.line_start,
                            module_stem=item.module_stem,
                            unit_hint=unit,
                        )
                    )
                    progressed = True
                else:
                    next_pending.append(item)
            pending = next_pending
            if not progressed:
                break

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
            key = m.group("key")
            # P0-2 Iron Rule: NEVER store sensitive secrets in the symbol table
            if is_sensitive_key(key):
                continue
            raw_v = m.group("val").strip()
            ph = parse_env_placeholder(raw_v)
            if ph is not None:
                raw_v = ph[1]
            val = _parse_scalar_str(raw_v)
            if val is None:
                val = raw_v.strip("'\"")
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
        local_asts: dict[str, ast.AST] = {}

        def _local_lookup(name: str) -> Any:
            hit = self._by_module.get((stem.lower(), name))
            if hit is not None:
                return (hit.value, hit.unit_hint)
            return local_asts.get(name)

        for node in tree.body:
            # Index IntEnum / Enum / StrEnum class members
            if isinstance(node, ast.ClassDef):
                base_names = {(_py_dotted_name(b) or "").split(".")[-1] for b in node.bases}
                if base_names & {"IntEnum", "Enum", "StrEnum", "IntFlag"}:
                    for item in node.body:
                        t_name: Optional[str] = None
                        v_node: Optional[ast.AST] = None
                        if isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
                            t_name, v_node = item.targets[0].id, item.value
                        elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name) and item.value is not None:
                            t_name, v_node = item.target.id, item.value
                        if not t_name or v_node is None or t_name.startswith("_"):
                            continue
                        val, unit = eval_python_const_expr(v_node, _local_lookup)
                        if val is not None:
                            lno = getattr(item, "lineno", 1)
                            self._register(SymbolEntry(name=t_name, value=val, source_path=rel, line_start=lno, module_stem=stem, unit_hint=unit))
                            self._register(SymbolEntry(name=f"{node.name}.{t_name}", value=val, source_path=rel, line_start=lno, module_stem=stem, unit_hint=unit))
                continue

            target_name: Optional[str] = None
            val_node: Optional[ast.AST] = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                target_name = node.targets[0].id
                val_node = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
                target_name = node.target.id
                val_node = node.value
            if not target_name or val_node is None or is_sensitive_key(target_name):
                continue

            local_asts[target_name] = val_node
            lno = getattr(node, "lineno", 1)
            val, unit = eval_python_const_expr(val_node, _local_lookup)
            if val is not None:
                self._register(
                    SymbolEntry(
                        name=target_name,
                        value=val,
                        source_path=rel,
                        line_start=lno,
                        module_stem=stem,
                        unit_hint=unit,
                    )
                )
            elif isinstance(val_node, ast.Dict):
                for k_node, v_node in zip(val_node.keys, val_node.values):
                    if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str) and not is_sensitive_key(k_node.value):
                        v_val, v_unit = eval_python_const_expr(v_node, _local_lookup)
                        if v_val is not None:
                            self._register(
                                SymbolEntry(
                                    name=k_node.value,
                                    value=v_val,
                                    source_path=rel,
                                    line_start=getattr(k_node, "lineno", lno),
                                    module_stem=stem,
                                    unit_hint=v_unit,
                                )
                            )
            elif isinstance(val_node, (ast.BinOp, ast.UnaryOp, ast.Name, ast.Attribute, ast.Call)):
                self._deferred.append(
                    _DeferredSymbol(
                        name=target_name,
                        expr=val_node,
                        lang="py",
                        source_path=rel,
                        line_start=lno,
                        module_stem=stem,
                    )
                )

    def _index_ts_js(self, fp: Path, rel: str) -> None:
        try:
            lines = fp.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        except OSError:
            return
        stem = fp.stem
        local_vals: dict[str, tuple[Any, Optional[str]]] = {}
        current_enum: Optional[str] = None

        for lno, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith(("//", "/*", "*")):
                continue

            em = _TS_ENUM_START_RE.match(raw)
            if em:
                current_enum = em.group("ename")
                continue
            if current_enum is not None:
                if stripped.startswith("}"):
                    current_enum = None
                    continue
                mm = _TS_ENUM_MEMBER_RE.match(raw)
                if mm:
                    mname = mm.group("name")
                    mexpr = mm.group("expr").strip()
                    val, unit = eval_text_const_expr(mexpr, lambda n: local_vals.get(n), lang="ts")
                    if val is not None:
                        local_vals[mname] = (val, unit)
                        local_vals[f"{current_enum}.{mname}"] = (val, unit)
                        self._register(SymbolEntry(name=mname, value=val, source_path=rel, line_start=lno, module_stem=stem, unit_hint=unit))
                        self._register(SymbolEntry(name=f"{current_enum}.{mname}", value=val, source_path=rel, line_start=lno, module_stem=stem, unit_hint=unit))
                continue

            m = _TS_DECL_RE.match(raw) or _TS_OBJ_PROP_RE.match(raw)
            if not m:
                continue
            name = m.group("name")
            if is_sensitive_key(name):
                continue
            expr_s = m.group("expr").strip()
            val, unit = eval_text_const_expr(expr_s, lambda n: local_vals.get(n), lang="ts")
            if val is not None:
                local_vals[name] = (val, unit)
                self._register(
                    SymbolEntry(
                        name=name,
                        value=val,
                        source_path=rel,
                        line_start=lno,
                        module_stem=stem,
                        unit_hint=unit,
                    )
                )
            elif re.search(r"[A-Za-z_]", expr_s) and not any(ch in expr_s for ch in ("(", "{", "[", "=>")):
                self._deferred.append(
                    _DeferredSymbol(name=name, expr=expr_s, lang="ts", source_path=rel, line_start=lno, module_stem=stem)
                )

    def _index_go(self, fp: Path, rel: str) -> None:
        try:
            lines = fp.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        except OSError:
            return
        stem = fp.stem
        local_vals: dict[str, tuple[Any, Optional[str]]] = {}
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
            name = m.group("name")
            if is_sensitive_key(name):
                continue
            expr_s = m.group("expr").strip()
            val, unit = eval_text_const_expr(expr_s, lambda n: local_vals.get(n), lang="go")
            if val is not None:
                local_vals[name] = (val, unit)
                self._register(
                    SymbolEntry(
                        name=name,
                        value=val,
                        source_path=rel,
                        line_start=lno,
                        module_stem=stem,
                        unit_hint=unit,
                    )
                )
            elif re.search(r"[A-Za-z_]", expr_s) and not any(ch in expr_s for ch in ("{", "}", "func")):
                self._deferred.append(
                    _DeferredSymbol(name=name, expr=expr_s, lang="go", source_path=rel, line_start=lno, module_stem=stem)
                )

    def _index_java(self, fp: Path, rel: str) -> None:
        try:
            lines = fp.read_text(encoding="utf-8-sig", errors="replace").splitlines()
        except OSError:
            return
        stem = fp.stem
        local_vals: dict[str, tuple[Any, Optional[str]]] = {}
        for lno, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith(("//", "/*", "*")):
                continue
            for m in _JAVA_CONST_RE.finditer(raw):
                name = m.group("name")
                if is_sensitive_key(name):
                    continue
                expr_s = m.group("expr").strip()
                val, unit = eval_text_const_expr(expr_s, lambda n: local_vals.get(n), lang="java")
                if val is not None:
                    local_vals[name] = (val, unit)
                    self._register(
                        SymbolEntry(
                            name=name,
                            value=val,
                            source_path=rel,
                            line_start=lno,
                            module_stem=stem,
                            unit_hint=unit,
                        )
                    )
                elif re.search(r"[A-Za-z_]", expr_s):
                    self._deferred.append(
                        _DeferredSymbol(name=name, expr=expr_s, lang="java", source_path=rel, line_start=lno, module_stem=stem)
                    )

    def _index_toml(self, fp: Path, rel: str) -> None:
        if tomllib is None:
            return
        try:
            data = tomllib.loads(fp.read_text(encoding="utf-8-sig", errors="replace"))
        except Exception:
            return
        stem = fp.stem

        def _walk(obj: Any) -> None:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if is_sensitive_key(str(k)):
                        continue
                    if isinstance(v, dict):
                        _walk(v)
                    elif isinstance(v, (bool, int, float, str)):
                        val_use = v
                        if isinstance(v, str):
                            ph = parse_env_placeholder(v)
                            if ph is not None:
                                parsed = _parse_scalar_str(ph[1])
                                val_use = parsed if parsed is not None else ph[1]
                        self._register(
                            SymbolEntry(
                                name=str(k),
                                value=val_use,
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
            key = m.group("key").strip()
            if is_sensitive_key(key):
                continue
            raw_v = m.group("val").strip()
            ph = parse_env_placeholder(raw_v)
            if ph is not None:
                raw_v = ph[1]
            val = _parse_scalar_str(raw_v)
            if val is not None:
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
        if entries and preferred_module:
            mod_low = preferred_module.lower()
            for e in entries:
                if mod_low in e.source_path.lower():
                    return e
        return None

    def lookup_env(self, key: str) -> Optional[SymbolEntry]:
        if is_sensitive_key(key):
            return None
        return self._env_vars.get(key)

    def fingerprint(self) -> str:
        """Deterministic digest of all indexed cross-file symbols & env vars for cache invalidation."""
        h = hashlib.sha256()
        for (_, name), entry in sorted(self._by_module.items()):
            h.update(f"{entry.source_path}:{name}={entry.value!r}:{entry.unit_hint or ''}\n".encode("utf-8"))
        for key, entry in sorted(self._env_vars.items()):
            h.update(f"env:{key}={entry.value!r}\n".encode("utf-8"))
        return h.hexdigest()[:20]

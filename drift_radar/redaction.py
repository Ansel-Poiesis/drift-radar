"""Shared zero-dependency credential and secret redaction for DriftRadar v3.0.

Prevents API keys, passwords, tokens, private keys, and connection strings from
leaking into extracted excerpts, unified diffs, HTML/SARIF/JSON reports,
GitHub PR comments, Web API responses, MCP outputs, or WAL caches.
"""

from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:^|_|-|\.)(?:"
    r"password|passwd|pwd|passphrase|"
    r"secret|api_?key|access_?key|private_?key|signing_?key|encryption_?key|master_?key|client_?secret|"
    r"access_?token|refresh_?token|auth_?token|bearer_?token|id_?token|session_?token|csrf_?token|token|"
    r"credential|credentials|authorization|auth_?header|cookie|dsn|database_?url|db_?url|redis_?url|conn_?str"
    r")(?:$|_|-|\.)"
)
_NON_SECRET_KEY_SUFFIX_RE = re.compile(
    r"(?i)(?:_count|_len|_length|_size|_limit|_max|_min|_ttl|_timeout|_seconds|_days|_hours|_minutes|_expiry|_expire|_window|_valid|_enabled|_required|_retries|_attempts|_rate|_threshold)$"
)

_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_OPENAI_RE = re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b")
_STRIPE_RE = re.compile(r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{14,}\b")
_GITHUB_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
_AWS_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_SLACK_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")
_BEARER_RE = re.compile(
    r"(?i)\b(Bearer\s+)([A-Za-z0-9\-_=]{12,}(?:\.[A-Za-z0-9\-_=]+){0,2})\b"
)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{8,}\.[A-Za-z0-9\-_]{6,}\b"
)
_URL_CREDS_RE = re.compile(r"(://[^/\s:@]{1,64}:)([^/\s@]{3,})(@)")

_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_SENSITIVE_KEY_TOKEN = (
    r"(?:PASSWORD|PASSWD|PWD|PASSPHRASE|SECRET|"
    r"API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|SIGNING_?KEY|ENCRYPTION_?KEY|MASTER_?KEY|CLIENT_?SECRET|"
    r"AUTH_?TOKEN|ACCESS_?TOKEN|REFRESH_?TOKEN|BEARER_?TOKEN|ID_?TOKEN|SESSION_?TOKEN|CSRF_?TOKEN|TOKEN|"
    r"CREDENTIAL|CREDENTIALS|AUTHORIZATION|AUTH_?HEADER|DSN|DATABASE_?URL|DB_?URL|REDIS_?URL|CONN_?STR)"
)
_ASSIGN_KEY_PREFIX = (
    r"(?:(?P<kq>['\"])(?=[A-Za-z0-9_.\-])|(?<![A-Za-z0-9_.\-]))"
    r"[A-Za-z0-9_.\-]{0,48}"
    + _SENSITIVE_KEY_TOKEN
    + r"[A-Za-z0-9_.\-]{0,48}"
    r"(?(kq)(?P=kq))"
    r"\s*[:=]\s*"
)

# Matches .env, export, inline comments, single-line JSON, YAML flow, TOML, Python kwargs,
# TS, multi-var lines, and diff-context assignments anywhere on a line:
# DB_PASSWORD=SuperSecret123! | export DB_PASSWORD=... | {"db_password": "..."} | foo(api_key="...")
_ASSIGN_QUOTED_RE = re.compile(
    r"(?i)(?P<prefix>" + _ASSIGN_KEY_PREFIX + r")(?P<quote>['\"])(?P<val>(?:\\.|(?!(?P=quote)).){3,})(?P=quote)"
)
_ASSIGN_UNQUOTED_RE = re.compile(
    r"(?i)(?P<prefix>" + _ASSIGN_KEY_PREFIX + r")(?P<val>(?:\[REDACTED\]|[^\s#'\",;)\]}])+)"
)

_BENIGN_VALUES = frozenset({
    "true",
    "false",
    "none",
    "null",
    "undefined",
    "redacted",
    "[redacted]",
    "***",
    "placeholder",
    "changeme",
    "your_key_here",
})


def is_sensitive_key(key: str) -> bool:
    """Return True if an env var, config key, or symbol name holds a credential."""
    if not key or not isinstance(key, str):
        return False
    clean = key.strip()
    normalized = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", clean)
    if _NON_SECRET_KEY_SUFFIX_RE.search(normalized):
        return False
    return bool(_SENSITIVE_KEY_RE.search(normalized))


def _key_from_prefix(prefix: str) -> str:
    m = re.search(r"[A-Za-z0-9_.\-]+(?=['\"]?\s*[:=]\s*$)", prefix)
    return m.group(0) if m else ""


def _sub_quoted(match: re.Match[str]) -> str:
    prefix, quote, val = match.group("prefix"), match.group("quote"), match.group("val")
    key = _key_from_prefix(prefix)
    if key and not is_sensitive_key(key):
        return match.group(0)
    val_low = val.strip().lower()
    if val_low in _BENIGN_VALUES or val_low == "[redacted]":
        return match.group(0)
    return f"{prefix}{quote}{REDACTED}{quote}"


def _sub_unquoted(match: re.Match[str]) -> str:
    prefix, val = match.group("prefix"), match.group("val")
    if len(val) < 3:
        return match.group(0)
    key = _key_from_prefix(prefix)
    if key and not is_sensitive_key(key):
        return match.group(0)
    val_low = val.strip().lower()
    if val_low in _BENIGN_VALUES or val_low.startswith("[redacted") or val.strip().isdigit():
        return match.group(0)
    return f"{prefix}{REDACTED}"


def redact_secrets(text: str) -> str:
    """Redact credentials and sensitive env/config assignments from arbitrary text."""
    if not text or not isinstance(text, str):
        return text
    s = text
    s = _PEM_RE.sub("[REDACTED_PRIVATE_KEY]", s)
    s = _OPENAI_RE.sub(REDACTED, s)
    s = _STRIPE_RE.sub(REDACTED, s)
    s = _GITHUB_RE.sub(REDACTED, s)
    s = _AWS_RE.sub(REDACTED, s)
    s = _SLACK_RE.sub(REDACTED, s)
    s = _BEARER_RE.sub(rf"\1{REDACTED}", s)
    s = _JWT_RE.sub(REDACTED, s)
    s = _URL_CREDS_RE.sub(rf"\1{REDACTED}\3", s)
    s = _ASSIGN_QUOTED_RE.sub(_sub_quoted, s)
    s = _ASSIGN_UNQUOTED_RE.sub(_sub_unquoted, s)
    return s


def redact_diff(diff_text: str) -> str:
    """Redact secrets across every line of a unified diff (including ±3 context lines)."""
    if not diff_text or not isinstance(diff_text, str):
        return diff_text
    lines = diff_text.splitlines(keepends=True)
    out: list[str] = []
    for line in lines:
        if line.startswith(("--- ", "+++ ", "@@ ")):
            out.append(line)
        else:
            out.append(redact_secrets(line))
    return "".join(out)


def redact_structure(obj: Any, _depth: int = 0) -> Any:
    """Recursively redact secrets inside JSON-serializable payloads."""
    if _depth > 8:
        return obj
    if isinstance(obj, str):
        return redact_secrets(obj)
    if isinstance(obj, dict):
        return {
            k: (
                REDACTED
                if isinstance(k, str)
                and is_sensitive_key(k)
                and isinstance(v, str)
                and v.strip()
                and v.strip().lower() not in _BENIGN_VALUES
                else redact_structure(v, _depth + 1)
            )
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_structure(item, _depth + 1) for item in obj]
    if isinstance(obj, tuple):
        return tuple(redact_structure(item, _depth + 1) for item in obj)
    return obj

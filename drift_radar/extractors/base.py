"""Base extractor contract and path-based registry (inspired by conftest/parser)."""

from __future__ import annotations

from abc import ABC, abstractmethod
import ast
import bisect
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Optional

from drift_radar.concepts import ConceptRegistry
from drift_radar.models import AtomicInvariant, MediumType


class LineOffsetIndex:
    """Fast line-start character offset index for converting AST/Tree-sitter positions to exact char spans."""

    def __init__(self, text: str) -> None:
        self._lines = text.splitlines(keepends=True)
        offsets: list[int] = []
        pos = 0
        for line in self._lines:
            offsets.append(pos)
            pos += len(line)
        self._offsets = offsets
        self._text_len = len(text)

    def char_offset_from_line_byte_col(self, lineno: int, byte_col: int) -> int:
        """Convert 1-indexed line number + UTF-8 byte column offset to 0-indexed char offset."""
        if not self._lines:
            return 0
        idx = max(0, min(lineno - 1, len(self._lines) - 1))
        line_str = self._lines[idx]
        if byte_col <= 0:
            return self._offsets[idx]
        if line_str.isascii():
            return min(self._offsets[idx] + byte_col, self._text_len)
        char_col = len(line_str.encode("utf-8")[:byte_col].decode("utf-8", errors="replace"))
        return min(self._offsets[idx] + char_col, self._text_len)

    def line_of_char(self, char_pos: int) -> int:
        """Return 1-indexed line number for a 0-indexed char offset."""
        if not self._offsets:
            return 1
        return max(1, bisect.bisect_right(self._offsets, max(0, char_pos)))

    def ast_span(self, node: ast.AST) -> Optional[tuple[int, int]]:
        """Return exact `(start_char, end_char)` span for a Python AST node."""
        s_line = getattr(node, "lineno", None)
        s_col = getattr(node, "col_offset", None)
        e_line = getattr(node, "end_lineno", None)
        e_col = getattr(node, "end_col_offset", None)
        if s_line is None or s_col is None or e_line is None or e_col is None:
            return None
        start = self.char_offset_from_line_byte_col(s_line, s_col)
        end = self.char_offset_from_line_byte_col(e_line, e_col)
        if end < start:
            return None
        return (start, end)

    def ts_span(self, node: Any) -> Optional[tuple[int, int]]:
        """Return exact `(start_char, end_char)` span for a Tree-sitter node."""
        if node is None:
            return None
        sp = getattr(node, "start_point", None)
        ep = getattr(node, "end_point", None)
        if sp is None or ep is None:
            return None
        start = self.char_offset_from_line_byte_col(sp[0] + 1, sp[1])
        end = self.char_offset_from_line_byte_col(ep[0] + 1, ep[1])
        if end < start:
            return None
        return (start, end)


@dataclass
class JsonSpanNode:
    """Parsed JSON value paired with exact 1-indexed line bounds and 0-indexed char span."""

    value: Any
    line_start: int
    line_end: int
    span: tuple[int, int]
    # For objects: list of (key_str, key_node, val_node); for arrays: list of JsonSpanNode
    items: Any = None


def parse_json_with_spans(text: str) -> Optional[JsonSpanNode]:
    """Parse JSON with exact per-node line numbers and character spans using stdlib JSONDecoder."""
    idx_map = LineOffsetIndex(text)
    dec = json.JSONDecoder()
    n = len(text)

    def _skip_ws(pos: int) -> int:
        while pos < n and text[pos] in " \t\r\n":
            pos += 1
        return pos

    def _parse(pos: int) -> tuple[JsonSpanNode, int]:
        pos = _skip_ws(pos)
        if pos >= n:
            raise ValueError("unexpected EOF")
        ch = text[pos]
        if ch == "{":
            start = pos
            pos += 1
            pairs: list[tuple[str, JsonSpanNode, JsonSpanNode]] = []
            obj: dict[str, Any] = {}
            pos = _skip_ws(pos)
            if pos < n and text[pos] == "}":
                end = pos + 1
                return JsonSpanNode(obj, idx_map.line_of_char(start), idx_map.line_of_char(end - 1), (start, end), pairs), end
            while True:
                pos = _skip_ws(pos)
                if pos >= n or text[pos] != '"':
                    raise ValueError("expected string key")
                k_start = pos
                key_str, k_end = dec.raw_decode(text, pos)
                k_node = JsonSpanNode(key_str, idx_map.line_of_char(k_start), idx_map.line_of_char(k_end - 1), (k_start, k_end))
                pos = _skip_ws(k_end)
                if pos >= n or text[pos] != ":":
                    raise ValueError("expected ':'")
                val_node, pos = _parse(pos + 1)
                pairs.append((key_str, k_node, val_node))
                obj[key_str] = val_node.value
                pos = _skip_ws(pos)
                if pos < n and text[pos] == ",":
                    pos += 1
                    continue
                if pos < n and text[pos] == "}":
                    end = pos + 1
                    return JsonSpanNode(obj, idx_map.line_of_char(start), idx_map.line_of_char(end - 1), (start, end), pairs), end
                raise ValueError("expected ',' or '}'")
        if ch == "[":
            start = pos
            pos += 1
            elems: list[JsonSpanNode] = []
            arr: list[Any] = []
            pos = _skip_ws(pos)
            if pos < n and text[pos] == "]":
                end = pos + 1
                return JsonSpanNode(arr, idx_map.line_of_char(start), idx_map.line_of_char(end - 1), (start, end), elems), end
            while True:
                el_node, pos = _parse(pos)
                elems.append(el_node)
                arr.append(el_node.value)
                pos = _skip_ws(pos)
                if pos < n and text[pos] == ",":
                    pos += 1
                    continue
                if pos < n and text[pos] == "]":
                    end = pos + 1
                    return JsonSpanNode(arr, idx_map.line_of_char(start), idx_map.line_of_char(end - 1), (start, end), elems), end
                raise ValueError("expected ',' or ']'")
        start = pos
        val, end = dec.raw_decode(text, pos)
        return JsonSpanNode(val, idx_map.line_of_char(start), idx_map.line_of_char(end - 1), (start, end)), end

    try:
        root, _ = _parse(0)
        return root
    except Exception:
        return None


def rel_posix_path(path: Path, root_dir: Path) -> str:
    """Return a clean POSIX-formatted relative path when inside root_dir."""
    try:
        return path.resolve().relative_to(root_dir.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


class BaseExtractor(ABC):
    """Unified interface for all heterogeneous medium extractors."""

    medium: MediumType
    supported_extensions: tuple[str, ...] = ()

    def can_handle(self, path: Path) -> bool:
        return path.suffix.lower() in self.supported_extensions

    @abstractmethod
    def extract(
        self,
        path: Path,
        root_dir: Path,
        registry: ConceptRegistry,
    ) -> list[AtomicInvariant]:
        """Extract all AtomicInvariant assertions from a single artifact."""


class ExtractorRegistry:
    """Dispatches files to the matching medium extractor."""

    def __init__(self, extractors: Optional[list[BaseExtractor]] = None) -> None:
        self._extractors: list[BaseExtractor] = list(extractors or [])

    @classmethod
    def default(cls) -> "ExtractorRegistry":
        from drift_radar.extractors.code_ast import CodeASTExtractor
        from drift_radar.extractors.config_files import PropertiesConfigExtractor, TomlConfigExtractor
        from drift_radar.extractors.doc_policy import DocPolicyExtractor
        from drift_radar.extractors.openapi_env import EnvConfigExtractor, OpenAPIExtractor
        from drift_radar.extractors.polyglot_ast import GoCodeExtractor, JavaCodeExtractor
        from drift_radar.extractors.prompt_rules import PromptRulesExtractor
        from drift_radar.extractors.sql_schema import SQLSchemaExtractor
        from drift_radar.extractors.table_csv import TableCSVExtractor
        from drift_radar.extractors.table_excel import TableExcelExtractor
        from drift_radar.extractors.ts_js import TypeScriptCodeExtractor

        return cls(
            [
                CodeASTExtractor(),
                TypeScriptCodeExtractor(),
                GoCodeExtractor(),
                JavaCodeExtractor(),
                SQLSchemaExtractor(),
                EnvConfigExtractor(),
                TomlConfigExtractor(),
                PropertiesConfigExtractor(),
                OpenAPIExtractor(),
                DocPolicyExtractor(),
                PromptRulesExtractor(),
                TableCSVExtractor(),
                TableExcelExtractor(),
            ]
        )

    def find_extractor(self, path: Path) -> Optional[BaseExtractor]:
        for extractor in self._extractors:
            if extractor.can_handle(path):
                return extractor
        return None

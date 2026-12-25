"""Base extractor contract and path-based registry (inspired by conftest/parser)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Optional

from drift_radar.concepts import ConceptRegistry
from drift_radar.models import AtomicInvariant, MediumType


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

"""Parser registry."""
from __future__ import annotations

from typing import Any

from directory_extractor.parsers.base import Extractor


class ParserRegistry:
    def __init__(self) -> None:
        self._parsers: dict[str, Any] = {}

    def register(self, extractor: Extractor) -> None:
        self._parsers[extractor.name] = extractor

    def get(self, name: str) -> Extractor:
        try:
            return self._parsers[name]
        except KeyError as exc:
            raise KeyError(f"unknown parser '{name}'; available: {', '.join(self.names())}") from exc

    def names(self) -> list[str]:
        return sorted(self._parsers)

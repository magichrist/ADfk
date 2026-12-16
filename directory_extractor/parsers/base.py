"""Common parser contract."""
from __future__ import annotations

from collections.abc import Iterator
from typing import Protocol

from directory_extractor.core.detection import DetectionResult
from directory_extractor.core.models import (
    DirectoryObject,
    DnsRecord,
    ParseIssue,
    Source,
)


class Extractor(Protocol):
    name: str

    def detect(self, source: Source) -> DetectionResult: ...

    def validate(self, source: Source) -> list[ParseIssue]: ...

    def extract(self, source: Source, options: dict) -> Iterator[DirectoryObject | DnsRecord]: ...

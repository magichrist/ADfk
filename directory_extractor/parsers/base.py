"""Common parser contract."""
from __future__ import annotations

from typing import Iterator, Protocol, Union

from directory_extractor.core.detection import DetectionResult
from directory_extractor.core.models import DnsRecord, DirectoryObject, ParseIssue, Source


class Extractor(Protocol):
    name: str

    def detect(self, source: Source) -> DetectionResult: ...

    def validate(self, source: Source) -> list[ParseIssue]: ...

    def extract(self, source: Source, options: dict) -> Iterator[Union[DirectoryObject, DnsRecord]]: ...

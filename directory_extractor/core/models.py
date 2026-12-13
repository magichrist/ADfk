"""Shared normalized data model for all parsers."""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Union

Source = Union[Path, str]


def _json_safe(value: Any) -> Any:
    """Make decoded values JSON-serializable; undecodable bytes become base64+digest."""
    if isinstance(value, bytes):
        return {"base64": base64.b64encode(value).decode("ascii"),
                "sha256": hashlib.sha256(value).hexdigest()}
    if isinstance(value, list):
        return [_json_safe(item) for item in value]
    if isinstance(value, dict):
        return {key: _json_safe(item) for key, item in value.items()}
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


@dataclass
class SourceRef:
    source_type: str
    source_name: str
    source_sha256: str
    source_path: str | None = None
    artifact_time: str | None = None
    collection_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "collection_id": self.collection_id,
            "source_type": self.source_type,
            "source_name": self.source_name,
            "source_sha256": self.source_sha256,
            "source_path": self.source_path,
            "artifact_time": self.artifact_time,
        }


@dataclass
class CollectionMetadata:
    collection_id: str
    source_type: str
    source_name: str
    source_sha256: str
    collected_at: str
    parser_name: str
    parser_version: str
    schema_version: str = "1"
    artifact_time: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "collection_id": self.collection_id,
            "source_type": self.source_type,
            "source_name": self.source_name,
            "source_sha256": self.source_sha256,
            "collected_at": self.collected_at,
            "artifact_time": self.artifact_time,
            "parser_name": self.parser_name,
            "parser_version": self.parser_version,
            "schema_version": self.schema_version,
        }


@dataclass
class AttributeValue:
    name: str
    options: tuple[str, ...] = ()
    raw: list[bytes | str] = field(default_factory=list)
    decoded: list[Any] = field(default_factory=list)
    binary: bool = False
    digests: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return ";".join((self.name,) + self.options)


@dataclass
class Relationship:
    source: str
    kind: str
    target: str
    evidence: str = "observed"

    def to_dict(self) -> dict[str, Any]:
        return {"source": self.source, "kind": self.kind,
                "target": self.target, "evidence": self.evidence}


@dataclass
class DirectoryObject:
    dn: str
    object_classes: list[str]
    attributes: dict[str, AttributeValue]
    source: SourceRef
    object_type: str = "unknown"
    object_guid: str | None = None
    object_sid: str | None = None
    relationships: list[Relationship] = field(default_factory=list)
    raw_offset: int | None = None

    def to_dict(self) -> dict[str, Any]:
        decoded: dict[str, list[Any]] = {}
        raw: dict[str, list[Any]] = {}
        for key, value in self.attributes.items():
            decoded[key] = _json_safe(list(value.decoded))
            encoded: list[Any] = []
            for index, item in enumerate(value.raw):
                if isinstance(item, bytes):
                    encoded.append({
                        "base64": base64.b64encode(item).decode("ascii"),
                        "sha256": value.digests[index] if index < len(value.digests)
                                  else hashlib.sha256(item).hexdigest(),
                    })
                elif isinstance(item, str):
                    encoded.append({"text": item})
                else:
                    encoded.append({"value": item})
            raw[key] = encoded
        return {
            "object_type": self.object_type,
            "dn": self.dn,
            "object_guid": self.object_guid,
            "object_sid": self.object_sid,
            "object_classes": list(self.object_classes),
            "attributes": decoded,
            "raw_attributes": raw,
            "relationships": [r.to_dict() for r in self.relationships],
            "source": self.source.to_dict(),
            "raw_offset": self.raw_offset,
        }


@dataclass
class DnsRecord:
    zone: str
    owner: str
    type: str
    klass: str
    ttl: int
    rdata: dict[str, Any]
    source_type: str
    raw_data_sha256: str
    timestamp: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "zone": self.zone, "owner": self.owner, "type": self.type,
            "class": self.klass, "ttl": self.ttl, "rdata": _json_safe(dict(self.rdata)),
            "source_type": self.source_type,
            "raw_data_sha256": self.raw_data_sha256,
            "timestamp": self.timestamp,
        }


@dataclass
class EventRecord:
    timestamp: str | None = None
    channel: str | None = None
    provider: str | None = None
    event_id: int | str | None = None
    computer: str | None = None
    level: int | str | None = None
    task: int | str | None = None
    opcode: int | str | None = None
    keywords: Any = None
    record_id: int | str | None = None
    data: dict[str, Any] = field(default_factory=dict)
    source: SourceRef | None = None
    raw_xml_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "channel": self.channel,
            "provider": self.provider,
            "event_id": self.event_id,
            "computer": self.computer,
            "level": self.level,
            "task": self.task,
            "opcode": self.opcode,
            "keywords": _json_safe(self.keywords),
            "record_id": self.record_id,
            "data": _json_safe(dict(self.data)),
            "source": self.source.to_dict() if self.source is not None else None,
            "raw_xml_sha256": self.raw_xml_sha256,
        }


@dataclass
class ParseIssue:
    severity: str
    code: str
    message: str
    context: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"severity": self.severity, "code": self.code,
                "message": self.message, "context": self.context}


@dataclass
class ExtractionStats:
    objects_discovered: int = 0
    objects_extracted: int = 0
    objects_skipped: int = 0
    attributes_extracted: int = 0
    binary_attributes_decoded: int = 0
    unknown_attributes: int = 0
    parsing_failures: int = 0
    warnings: int = 0
    events_discovered: int = 0
    events_extracted: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "objects_discovered": self.objects_discovered,
            "objects_extracted": self.objects_extracted,
            "objects_skipped": self.objects_skipped,
            "attributes_extracted": self.attributes_extracted,
            "binary_attributes_decoded": self.binary_attributes_decoded,
            "unknown_attributes": self.unknown_attributes,
            "parsing_failures": self.parsing_failures,
            "warnings": self.warnings,
            "events_discovered": self.events_discovered,
            "events_extracted": self.events_extracted,
        }


@dataclass
class ExtractionResult:
    metadata: CollectionMetadata
    objects: list[DirectoryObject]
    dns_records: list[DnsRecord]
    relationships: list[Relationship]
    stats: ExtractionStats
    issues: list[ParseIssue]
    # Keyword-only so legacy positional construction keeps working.
    events: list[EventRecord] = field(default_factory=list, kw_only=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "metadata": self.metadata.to_dict(),
            "objects": [o.to_dict() for o in self.objects],
            "dns_records": [r.to_dict() for r in self.dns_records],
            "events": [e.to_dict() for e in self.events],
            "relationships": [r.to_dict() for r in self.relationships],
            "stats": self.stats.to_dict(),
            "issues": [i.to_dict() for i in self.issues],
        }

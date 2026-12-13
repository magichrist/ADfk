"""RFC 2849 LDIF parser. Read-only: change records are represented, never applied."""
from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from directory_extractor.core.detection import DetectionResult, detect_source
from directory_extractor.core.models import (
    AttributeValue, DirectoryObject, ParseIssue, Relationship, Source, SourceRef,
)
from directory_extractor.core.metadata import source_ref
from directory_extractor.decoders.binary import decode_attribute

CLASS_TYPE_MAP = {
    "user": "user", "person": "user", "inetorgperson": "user", "computer": "computer",
    "group": "group", "organizationalunit": "ou", "domain": "domain",
    "domaindns": "domain", "server": "domain_controller", "dnsnode": "dns_node",
    "foreignsecurityprincipal": "foreign_security_principal",
    "pkie_certificatetemplate": "certificate_template",
}


@dataclass
class LdifRecord:
    dn: str
    lines: list[tuple[str, str, str]] = field(default_factory=list)  # (key, op, value)
    issues: list[str] = field(default_factory=list)


def _unfold(text: str) -> list[str]:
    physical = text.splitlines()
    logical: list[str] = []
    for line in physical:
        if line.startswith(" ") and logical:
            logical[-1] += line[1:]
        else:
            logical.append(line)
    return logical


def parse_ldif(text: str) -> Iterator[LdifRecord]:
    current: LdifRecord | None = None
    for raw in _unfold(text):
        line = raw.rstrip("\r")
        if not line or line.startswith("#"):
            if not line and current is not None:
                yield current
                current = None
            continue
        if ":" not in line:
            if current is None:
                current = LdifRecord(dn="")
            current.issues.append(f"unparsable line: {line[:80]}")
            continue
        key, value = line.split(":", 1)
        operation = ""
        # After the first colon, a leading ':' means base64 (::) and a
        # leading '<' means URL (:</) style values per RFC 2849.
        if value.startswith(":"):
            operation, value = "base64", value[1:]
        elif value.startswith("<"):
            operation, value = "url", value[1:]
        if key.lower() == "dn" and operation == "":
            if current is not None:
                yield current
            current = LdifRecord(dn=value.lstrip())
            continue
        if current is None:
            current = LdifRecord(dn="")
            current.issues.append("attribute before dn")
        current.lines.append((key, operation, value.lstrip()))
    if current is not None:
        yield current


def _classify(classes: list[str]) -> str:
    lowered = [c.lower() for c in classes]
    for name in ("computer", "user", "person", "inetorgperson", "group",
                 "organizationalunit", "dnsnode", "foreignsecurityprincipal",
                 "domain", "server"):
        if name in lowered:
            return CLASS_TYPE_MAP.get(name, name)
    return "unknown"


def normalize_record(record: LdifRecord, ref: SourceRef) -> DirectoryObject:
    groups: dict[str, AttributeValue] = {}
    classes: list[str] = []
    relationships: list[Relationship] = []
    for key, operation, value in record.lines:
        name, *options = key.split(";")
        option_tuple = tuple(options)
        attribute = groups.setdefault(
            key, AttributeValue(name=name, options=option_tuple)
        )
        if operation == "base64":
            try:
                raw: bytes | str = base64.b64decode(value, validate=True)
            except (ValueError, binascii.Error):
                raw = value
                attribute.decoded.append(None)
            else:
                attribute.decoded.append(decode_attribute(name, raw))
        elif operation == "url":
            raw = value
            attribute.decoded.append(value)  # never fetched
        else:
            raw = value
            attribute.decoded.append(decode_attribute(name, value))
        attribute.raw.append(raw)
        attribute.binary = attribute.binary or isinstance(raw, bytes)
        attribute.digests.append(
            hashlib.sha256(raw).hexdigest() if isinstance(raw, bytes) else ""
        )
        if name.lower() == "objectclass":
            classes.append(value)
        if name.lower() == "memberof":
            relationships.append(Relationship(record.dn, "MemberOf", value, "observed"))

    obj = DirectoryObject(
        dn=record.dn,
        object_classes=classes,
        attributes=groups,
        source=ref,
        object_type=_classify(classes),
        relationships=relationships,
    )
    for key, attribute in groups.items():
        lowered = key.lower()
        if lowered == "objectguid" and attribute.decoded:
            obj.object_guid = str(attribute.decoded[0])
        if lowered == "objectsid" and attribute.decoded:
            obj.object_sid = str(attribute.decoded[0])
    return obj


class LdifExtractor:
    name = "ldif"
    version = "1.0.0"

    def detect(self, source: Source) -> DetectionResult:
        return detect_source(Path(source))

    def validate(self, source: Source) -> list[ParseIssue]:
        issues: list[ParseIssue] = []
        text = Path(source).read_text(encoding="utf-8", errors="replace")
        for record in parse_ldif(text):
            if not record.dn or "=" not in record.dn:
                issues.append(ParseIssue("warning", "invalid_dn",
                                         "entry has no DN or no RDN attribute",
                                         record.dn or "<empty>"))
            for message in record.issues:
                issues.append(ParseIssue("warning", "ldif_syntax", message, record.dn))
        return issues

    def extract(self, source: Source, options: dict) -> Iterator[DirectoryObject]:
        path = Path(source)
        text = path.read_text(encoding="utf-8", errors="replace")
        artifact_time = options.get("artifact_time")
        ref = source_ref(path, "ldif", artifact_time)
        for record in parse_ldif(text):
            if not record.dn:
                continue
            yield normalize_record(record, ref)

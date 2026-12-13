"""BloodHound JSON collection (``{data, meta}``) importer.

Each ``data`` entry becomes a ``DirectoryObject`` of the type mapped from
``meta.type``. ``Properties`` are flattened one level into attributes,
``ObjectIdentifier`` is kept as a raw attribute and typed as SID/GUID, group
``Members`` and ``PrimaryGroupSID`` become relationships, and ``Aces`` /
``MatchesRules`` are preserved as a count plus raw JSON text without
expanding ACL semantics. Read-only: the source file is never modified.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterator

from directory_extractor.core.detection import (
    BLOODHOUND_META_TYPES,
    DetectionResult,
    detect_source,
)
from directory_extractor.core.metadata import source_ref
from directory_extractor.core.models import (
    AttributeValue,
    DirectoryObject,
    ParseIssue,
    Relationship,
    Source,
)

COLLECTION_TYPE_MAP = {
    "users": "user",
    "groups": "group",
    "computers": "computer",
    "ous": "ou",
    "domains": "domain",
    "gpos": "gpo",
    "containers": "container",
}

_SID_RE = re.compile(r"^S-\d+-\d+")
_GUID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
    r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$"
)

_MISSING = object()
_BLOB_ATTRIBUTES = frozenset({"aces", "matchesrules"})


def _ci_get(mapping, *names):
    """Case-insensitive ``mapping[name]`` for the first matching name."""
    if not isinstance(mapping, dict):
        return _MISSING
    for wanted in names:
        for key, value in mapping.items():
            if isinstance(key, str) and key.lower() == wanted.lower():
                return value
    return _MISSING


def _json_text(value) -> str:
    return json.dumps(value, sort_keys=True, default=str)


def _raw_item(value):
    """Raw form of one value: scalars as-is, containers as JSON text."""
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return _json_text(value)


def _attribute(name: str, value) -> AttributeValue:
    """Flatten one JSON value into an AttributeValue.

    Lists become multivalued attributes (elements as-is); dicts are kept as
    the single decoded value (``_json_safe`` serializes them) with their
    JSON text as raw; scalars/``None`` are kept as-is in both views.
    """
    if isinstance(value, list):
        raw = [_raw_item(item) for item in value]
        decoded = list(value)
    elif isinstance(value, dict):
        raw = [_json_text(value)]
        decoded = [value]
    else:
        raw = [_raw_item(value)]
        decoded = [value]
    return AttributeValue(
        name=name,
        raw=raw,
        decoded=decoded,
        digests=[""] * len(raw),
    )


def _blob_attribute(name: str, value) -> AttributeValue:
    """Preserve Aces/MatchesRules as a count decoded plus raw JSON text."""
    count = len(value) if isinstance(value, (list, dict)) else value
    return AttributeValue(
        name=name,
        raw=[_json_text(value)],
        decoded=[count],
        digests=[""],
    )


def _load_collection(path: Path) -> tuple[str, list]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"invalid BloodHound JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("invalid BloodHound JSON: top level is not an object")
    data = payload.get("data")
    meta = payload.get("meta")
    meta_type = meta.get("type") if isinstance(meta, dict) else None
    if not isinstance(data, list):
        raise ValueError("invalid BloodHound JSON: 'data' is not a list")
    if meta_type not in BLOODHOUND_META_TYPES:
        raise ValueError(
            f"invalid BloodHound JSON: unknown meta.type {meta_type!r}")
    return meta_type, data


def _object_identifier(item: dict, properties: dict):
    oid = _ci_get(item, "ObjectIdentifier", "ObjectId")
    if oid is _MISSING or oid is None or oid == "":
        oid = _ci_get(properties, "ObjectIdentifier", "ObjectId",
                      "ObjectSid", "objectid")
    return oid


def _normalize(item: dict, meta_type: str, ref, index: int) -> DirectoryObject:
    object_type = COLLECTION_TYPE_MAP[meta_type]
    properties = _ci_get(item, "Properties")
    if not isinstance(properties, dict):
        properties = {}

    oid = _object_identifier(item, properties)
    oid_text = str(oid) if oid is not _MISSING and oid not in (None, "") else None

    dn = None
    for candidate in (
        _ci_get(properties, "distinguishedname"),
        _ci_get(properties, "name"),
    ):
        if isinstance(candidate, str) and candidate:
            dn = candidate
            break
    if dn is None:
        dn = oid_text or f"bloodhound_json:{object_type}:{index}"

    attributes: dict[str, AttributeValue] = {}
    for key, value in properties.items():
        attributes[key] = _attribute(key, value)
    if oid_text is not None:
        attributes["ObjectIdentifier"] = _attribute("ObjectIdentifier", oid)

    for key, value in item.items():
        lowered = key.lower() if isinstance(key, str) else ""
        if lowered == "properties" or lowered in ("objectidentifier", "objectid"):
            continue
        if lowered in _BLOB_ATTRIBUTES:
            attributes[key] = _blob_attribute(key, value)
        elif key not in attributes:
            attributes[key] = _attribute(key, value)

    object_sid = oid_text if oid_text and _SID_RE.match(oid_text) else None
    object_guid = None
    if oid_text and object_sid is None and _GUID_RE.match(oid_text):
        object_guid = oid_text

    relationships: list[Relationship] = []
    members = _ci_get(item, "Members")
    if isinstance(members, list):
        for member in members:
            if isinstance(member, dict):
                target = _ci_get(member, "ObjectIdentifier", "ObjectId")
            elif isinstance(member, str):
                target = member
            else:
                target = _MISSING
            if target is not _MISSING and target not in (None, ""):
                relationships.append(
                    Relationship(dn, "HasMember", str(target), "observed"))

    primary_group = _ci_get(item, "PrimaryGroupSID")
    if primary_group is _MISSING:
        primary_group = _ci_get(properties, "PrimaryGroupSID")
    if primary_group is not _MISSING and primary_group not in (None, ""):
        relationships.append(
            Relationship(dn, "PrimaryGroupOf", str(primary_group), "observed"))

    return DirectoryObject(
        dn=dn,
        object_classes=[object_type],
        attributes=attributes,
        source=ref,
        object_type=object_type,
        object_guid=object_guid,
        object_sid=object_sid,
        relationships=relationships,
    )


class BloodHoundJsonExtractor:
    name = "bloodhound_json"
    version = "1.0.0"

    def detect(self, source: Source) -> DetectionResult:
        return detect_source(Path(source))

    def validate(self, source: Source) -> list[ParseIssue]:
        try:
            meta_type, data = _load_collection(Path(source))
        except ValueError as exc:
            return [ParseIssue("error", "invalid_bloodhound_json", str(exc))]
        issues: list[ParseIssue] = []
        for index, item in enumerate(data):
            if not isinstance(item, dict):
                issues.append(ParseIssue(
                    "warning", "invalid_entry",
                    f"data[{index}] is not an object"))
                continue
            properties = _ci_get(item, "Properties")
            if not isinstance(properties, dict):
                properties = {}
            oid = _object_identifier(item, properties)
            if oid is _MISSING or oid in (None, ""):
                issues.append(ParseIssue(
                    "warning", "missing_identifier",
                    f"data[{index}] has no ObjectIdentifier",
                    f"{meta_type}[{index}]"))
        return issues

    def extract(self, source: Source, options: dict) -> Iterator[DirectoryObject]:
        path = Path(source)
        meta_type, data = _load_collection(path)
        options = options if isinstance(options, dict) else {}
        ref = source_ref(path, "bloodhound_json", options.get("artifact_time"))
        for index, item in enumerate(data):
            if not isinstance(item, dict):
                continue
            yield _normalize(item, meta_type, ref, index)

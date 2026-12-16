"""Correlate directory computers with DNS records by exact hostname.

Only observed field equality counts: a computer's ``dNSHostName`` value
must equal (case-insensitively, ignoring a trailing root dot) an A/AAAA
record owner, or an SRV record's rdata target. Correlated relationships
are ``inferred`` evidence, appended to each object's ``relationships``,
and also returned. Duplicates (including case-only variants of the
target) are emitted once.
"""
from __future__ import annotations

from collections.abc import Iterable

from directory_extractor.core.models import DirectoryObject, DnsRecord, Relationship


def _normalize_name(value) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    if normalized.endswith(".") and not normalized.endswith(".."):
        normalized = normalized[:-1]  # single trailing root dot only
    normalized = normalized.lower()
    return normalized or None


def _relationship_key(relationship: Relationship) -> tuple:
    target = relationship.target
    normalized_target = _normalize_name(target) if isinstance(target, str) else target
    return (
        relationship.source,
        relationship.kind,
        normalized_target,
        relationship.evidence,
    )


def _hostnames_for(obj: DirectoryObject) -> list[str]:
    hostnames: list[str] = []
    seen: set[str] = set()
    for attr_key, attribute in (getattr(obj, "attributes", None) or {}).items():
        names = {str(attr_key).lower()}
        attr_name = getattr(attribute, "name", None)
        if isinstance(attr_name, str):
            names.add(attr_name.lower())
        key = getattr(attribute, "key", None)
        if isinstance(key, str):
            names.add(key.split(";", 1)[0].lower())
        if "dnshostname" not in names:
            continue
        decoded = getattr(attribute, "decoded", None) or []
        if isinstance(decoded, str):
            decoded = [decoded]
        for value in decoded:
            if isinstance(value, (bytes, bytearray)):
                # e.g. base64 LDIF values stay bytes in decoded (see
                # decoders.binary.decode_attribute); hostnames are text.
                try:
                    value = bytes(value).decode("utf-8")
                except UnicodeDecodeError:
                    continue
            normalized = _normalize_name(value)
            if normalized and normalized not in seen:
                seen.add(normalized)
                hostnames.append(normalized)
    return hostnames


def _index_records(records: list[DnsRecord]):
    by_owner: dict[str, list[DnsRecord]] = {}
    srv_by_target: dict[str, list[DnsRecord]] = {}
    for record in records:
        type_name = getattr(record, "type", "")
        type_name = type_name.upper() if isinstance(type_name, str) else ""
        if type_name in ("A", "AAAA"):
            owner = _normalize_name(getattr(record, "owner", None))
            if owner:
                by_owner.setdefault(owner, []).append(record)
        elif type_name == "SRV":
            rdata = getattr(record, "rdata", None)
            if not isinstance(rdata, dict):
                continue
            # The SRV owner becomes the advertisedBy target, so a record
            # without a usable owner must not be indexed either.
            if not _normalize_name(getattr(record, "owner", None)):
                continue
            target = _normalize_name(rdata.get("target"))
            if target:
                srv_by_target.setdefault(target, []).append(record)
    return by_owner, srv_by_target


def correlate(
    objects: Iterable[DirectoryObject],
    dns_records: Iterable[DnsRecord],
) -> list[Relationship]:
    """Link objects to DNS records sharing their ``dNSHostName``.

    Returns the correlated (deduped) relationships and appends each to
    its object's ``relationships`` when not already present there.
    """
    by_owner, srv_by_target = _index_records(list(dns_records or []))
    correlated: list[Relationship] = []
    seen: set[tuple] = set()
    for obj in list(objects or []):
        if not isinstance(getattr(obj, "dn", None), str) or not obj.dn.strip():
            continue
        hostnames = _hostnames_for(obj)
        if not hostnames:
            continue
        source = obj.dn
        if getattr(obj, "relationships", None) is None:
            obj.relationships = []
        existing = {_relationship_key(rel) for rel in obj.relationships}
        for hostname in hostnames:
            candidates = [
                Relationship(source, "ResolvesTo", record.owner, "inferred")
                for record in by_owner.get(hostname, ())
            ]
            candidates.extend(
                Relationship(source, "advertisedBy", record.owner, "inferred")
                for record in srv_by_target.get(hostname, ())
            )
            for relationship in candidates:
                key = _relationship_key(relationship)
                if key not in existing:
                    obj.relationships.append(relationship)
                    existing.add(key)
                if key in seen:
                    continue
                seen.add(key)
                correlated.append(relationship)
    return correlated

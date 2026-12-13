"""AD Explorer snapshot (.dat) adapter over the standalone stdlib extractor.

The proprietary format is parsed by ``AD/extract-ad-snapshot.py``, loaded by
path and reused unchanged; this module only normalizes its output into the
shared ``DirectoryObject`` model. Read-only: the source snapshot is never
modified.
"""
from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path
from typing import Iterator

from directory_extractor.core.detection import DetectionResult, detect_source
from directory_extractor.core.models import (
    AttributeValue, DirectoryObject, DnsRecord, ParseIssue, Relationship, Source,
)
from directory_extractor.core.metadata import source_ref
from directory_extractor.decoders.dns_record import decode_dns_record

_STANDALONE = Path(__file__).resolve().parents[2] / "extract-ad-snapshot.py"
_STANDALONE_MOD = None
_READER_CLASS = None


def _make_reader_class(mod):
    class _Reader(mod.Reader):
        """Standalone reader with its odd-offset string terminator probe corrected.

        The standalone probes UTF-16 terminators at absolute odd offsets, which
        drops the final character of strings stored at odd file offsets (e.g.
        ``top`` -> ``to``, ``user`` -> ``use``). Probing must be relative to the
        string start. The standalone file itself is not modified.
        """

        def utf16_z(self, offset: int, what: str = "string") -> str:
            end = min(self.size, offset + mod.MAX_STR_CHARS * 2)
            chunk = self.bytes(offset, end - offset, what)
            stop = None
            for i in range(0, len(chunk) - 1, 2):
                if chunk[i] == 0 and chunk[i + 1] == 0:
                    stop = i
                    break
            if stop is not None:
                chunk = chunk[:stop]
            if len(chunk) % 2:
                chunk = chunk[:-1]
            return chunk.decode("utf-16-le", "replace")

    return _Reader


def _load_standalone():
    """Load (once, cached) the standalone extractor and its Reader subclass."""
    global _STANDALONE_MOD, _READER_CLASS
    if _STANDALONE_MOD is None:
        spec = importlib.util.spec_from_file_location(
            "ad_snapshot_standalone", _STANDALONE)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _STANDALONE_MOD = mod
        _READER_CLASS = _make_reader_class(mod)
    return _STANDALONE_MOD, _READER_CLASS


def __getattr__(name: str):
    # Backwards-compatible lazy access: adapter_mod._Reader / ._mod load
    # the standalone on first attribute access, not at import time.
    if name in ("_Reader", "_mod"):
        mod, reader_class = _load_standalone()
        value = reader_class if name == "_Reader" else mod
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


_CLASSIFY_ORDER = (
    ("computer", "computer"),
    ("user", "user"),
    ("group", "group"),
    ("organizationalunit", "ou"),
    ("dnsnode", "dns_node"),
    ("foreignsecurityprincipal", "foreign_security_principal"),
    ("classschema", "schema_class"),
    ("attributeschema", "schema_attribute"),
    ("grouppolicycontainer", "gpo"),
    ("pkicertificatetemplate", "certificate_template"),
    ("trusteddomain", "trust"),
    ("domaindns", "domain"),
    ("domain", "domain"),
    ("server", "domain_controller"),
    ("ntdssettings", "domain_controller"),
    ("ntdsdsa", "domain_controller"),
    ("subnet", "subnet"),
    ("site", "site"),
)

_RELATIONSHIPS = (
    ("memberof", "MemberOf"),
    ("member", "HasMember"),
    ("gplink", "LinkedTo"),
    ("trustpartner", "Trusts"),
)


def classify(classes: list[str]) -> str:
    lowered = {str(c).lower() for c in classes}
    for name, kind in _CLASSIFY_ORDER:
        if name in lowered:
            return kind
    return "unknown"


def _decoded_values(decoded: dict, lowered_name: str) -> list:
    for key, values in decoded.items():
        if key.lower() == lowered_name:
            return list(values)
    return []


def _first_text(decoded: dict, lowered_name: str) -> str | None:
    for value in _decoded_values(decoded, lowered_name):
        if isinstance(value, str) and value:
            return value
    return None


ROOT_DNS_ZONE = ""

_ZONE_MARKERS = {"domaindnszones", "forestdnszones", "rootdnsservers"}
_ROOT_MARKER = "rootdnsservers"


def _parse_rdns(dn: str) -> list[tuple[str, str]]:
    """Split a DN into (type, value) RDN components in leaf-to-root order."""
    components: list[str] = []
    current: list[str] = []
    escaped = False
    for char in dn or "":
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char in ",+":
            components.append("".join(current))
            current = []
        else:
            current.append(char)
    if current:
        components.append("".join(current))
    rdns: list[tuple[str, str]] = []
    for component in components:
        if "=" not in component:
            continue
        attr_type, value = component.split("=", 1)
        rdns.append((attr_type.strip().lower(), value.strip()))
    return rdns


def _marker_index(rdns: list[tuple[str, str]]) -> int | None:
    for index, (attr_type, value) in enumerate(rdns):
        if attr_type == "dc" and value.lower() in _ZONE_MARKERS:
            return index
    return None


def _microsoft_dns_index(
    rdns: list[tuple[str, str]], before: int | None = None
) -> int | None:
    limit = len(rdns) if before is None else before
    for index, (attr_type, value) in enumerate(rdns[:limit]):
        if attr_type == "cn" and value.lower() == "microsoftdns":
            return index
    return None


def _dc_values(
    rdns: list[tuple[str, str]], start: int = 0, stop: int | None = None
) -> list[str]:
    return [
        value
        for attr_type, value in rdns[start:stop]
        if attr_type == "dc" and value
    ]


def derive_zone(dn: str) -> str:
    """Derive the DNS zone for a dnsNode DN.

    With a ``DomainDnsZones``/``ForestDnsZones`` partition marker, the zone
    is the DC node between ``CN=MicrosoftDNS`` and the marker when present,
    otherwise the DC suffix after the marker (the partition suffix, which
    is the zone in the common single-domain case). ``RootDNSServers`` maps
    to ``ROOT_DNS_ZONE`` (``""``) regardless of the suffix after it.
    Without any marker, the DCs after ``CN=MicrosoftDNS`` (or all DCs)
    form the zone.
    """
    rdns = _parse_rdns(dn)
    marker = _marker_index(rdns)
    if marker is not None:
        if rdns[marker][1].lower() == _ROOT_MARKER:
            return ROOT_DNS_ZONE
        cn_index = _microsoft_dns_index(rdns, before=marker)
        if cn_index is not None:
            zone_node = _dc_values(rdns, cn_index + 1, marker)
            if zone_node:
                return ".".join(zone_node)
        suffix = _dc_values(rdns, marker + 1)
        return ".".join(suffix)
    cn_index = _microsoft_dns_index(rdns)
    if cn_index is not None:
        suffix = _dc_values(rdns, cn_index + 1)
        if suffix:
            return ".".join(suffix)
        return ".".join(_dc_values(rdns, 0, cn_index))
    return ".".join(_dc_values(rdns))


def derive_owner(dn: str, zone: str) -> str:
    """Derive the DNS owner name for a dnsNode DN given its zone.

    DC labels in a DN run leaf-to-root (specific-to-general), which is
    already DNS left-to-right order, so they are joined as-is rather than
    reversed. Labels already ending with the zone have that suffix
    stripped before the zone is appended once. ``DC=@`` denotes the apex:
    the zone itself, or ``@`` for the root zone.
    """
    rdns = _parse_rdns(dn)
    marker = _marker_index(rdns)
    cn_index = _microsoft_dns_index(rdns, before=marker)
    if cn_index is not None:
        host_values = _dc_values(rdns, 0, cn_index)
    elif marker is not None:
        host_values = _dc_values(rdns, 0, marker)
    else:
        any_cn = _microsoft_dns_index(rdns)
        host_values = (
            _dc_values(rdns, 0, any_cn) if any_cn is not None else _dc_values(rdns)
        )

    labels: list[str] = []
    for value in host_values:
        labels.extend(part for part in value.split(".") if part)
    if labels and labels[0] == "@":
        # Apex marker: sole label (root) or leading label in a full chain
        # (DC=@,DC=example,DC=com,...) — drop it and let the zone-suffix
        # logic below resolve the owner to the zone itself.
        labels = labels[1:]
    if labels == ["@"]:
        return zone or "@"
    if not labels:
        return zone or "@"
    zone_labels = zone.split(".") if zone else []
    if (
        zone_labels
        and len(labels) >= len(zone_labels)
        and [label.lower() for label in labels[-len(zone_labels):]]
        == [label.lower() for label in zone_labels]
    ):
        labels = labels[:-len(zone_labels)]
    if not labels:
        return zone
    return ".".join(labels + zone_labels) if zone_labels else ".".join(labels)


def _dns_records_from_values(dn: str, raw_values) -> Iterator[DnsRecord]:
    """Yield DnsRecords for decodable dnsRecord bytes; skip malformed ones."""
    zone = derive_zone(dn)
    owner = derive_owner(dn, zone)
    for raw in raw_values:
        if not isinstance(raw, bytes):
            continue
        try:
            decoded = decode_dns_record(raw)
        except ValueError:
            continue
        yield DnsRecord(
            zone=zone,
            owner=owner,
            type=decoded.type_name,
            klass="IN",
            ttl=decoded.ttl,
            rdata=decoded.rdata,
            source_type="ad_integrated_dns",
            raw_data_sha256=decoded.raw_sha256,
        )


class AdExplorerExtractor:
    name = "adexplorer_snapshot"
    version = "1.0.0"

    def detect(self, source: Source) -> DetectionResult:
        return detect_source(Path(source))

    def validate(self, source: Source) -> list[ParseIssue]:
        mod, reader_class = _load_standalone()
        try:
            data = Path(source).read_bytes()
            mod.parse_header(reader_class(data))
        except mod.SnapshotError as exc:
            return [ParseIssue("error", "invalid_snapshot", str(exc))]
        except OSError as exc:
            return [ParseIssue("error", "invalid_snapshot", f"unreadable snapshot: {exc}")]
        return []

    def extract(
        self, source: Source, options: dict
    ) -> Iterator[DirectoryObject | DnsRecord]:
        mod, reader_class = _load_standalone()
        path = Path(source)
        data = path.read_bytes()
        reader = reader_class(data)
        header = mod.parse_header(reader)
        snapshot_objects, _ = mod.parse_objects(reader, header)
        properties, metadata_end = mod.parse_properties(reader, header["metadata_offset"])
        mod.parse_classes(reader, metadata_end)

        ref = source_ref(path, "adexplorer_snapshot", header["filetime_iso"])
        # Standalone decoder warnings (unhandled ADS types etc.) have no channel
        # in the Extractor generator interface yet; they are intentionally not
        # surfaced here (values are still preserved via raw attributes).
        warnings: list[str] = []
        for obj in snapshot_objects:
            raw_attrs = mod.iter_attributes(reader, obj, properties, warnings, raw=True)
            decoded_attrs = mod.iter_attributes(reader, obj, properties, warnings, raw=False)

            attributes: dict[str, AttributeValue] = {}
            for attr_name, decoded_values in decoded_attrs.items():
                raw_values = list(raw_attrs.get(attr_name, []))
                attributes[attr_name] = AttributeValue(
                    name=attr_name,
                    raw=raw_values,
                    decoded=list(decoded_values),
                    binary=any(isinstance(v, bytes) for v in raw_values),
                    digests=[
                        hashlib.sha256(v).hexdigest() if isinstance(v, bytes) else ""
                        for v in raw_values
                    ],
                )

            dn = _first_text(decoded_attrs, "distinguishedname") or ""
            classes = [
                str(c) for c in _decoded_values(decoded_attrs, "objectclass") if c is not None
            ]
            relationships = [
                Relationship(dn, kind, value, "observed")
                for lowered_name, kind in _RELATIONSHIPS
                for value in _decoded_values(decoded_attrs, lowered_name)
                if isinstance(value, str)
            ]
            object_type = classify(classes)
            yield DirectoryObject(
                dn=dn,
                object_classes=classes,
                attributes=attributes,
                source=ref,
                object_type=object_type,
                object_guid=_first_text(decoded_attrs, "objectguid"),
                object_sid=_first_text(decoded_attrs, "objectsid"),
                relationships=relationships,
                raw_offset=obj["offset"],
            )
            if object_type == "dns_node":
                for attribute in attributes.values():
                    if attribute.name.lower() == "dnsrecord":
                        yield from _dns_records_from_values(dn, attribute.raw)

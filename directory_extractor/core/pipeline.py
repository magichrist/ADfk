"""Identification -> validation -> extraction -> normalization -> stats."""
from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from directory_extractor.core.correlation import correlate
from directory_extractor.core.detection import detect_source
from directory_extractor.core.metadata import new_metadata, source_ref
from directory_extractor.core.models import (
    DirectoryObject,
    DnsRecord,
    EventRecord,
    ExtractionResult,
    ExtractionStats,
    ParseIssue,
    Relationship,
    Source,
)
from directory_extractor.core.registry import ParserRegistry


class ExtractionError(Exception):
    pass


class ExtractionPipeline:
    def __init__(
        self,
        registry: ParserRegistry,
        *,
        max_file_size: int = 2 * 1024 ** 3,
        max_records: int = 1_000_000,
        max_attribute_values: int = 100_000,
        validation_level: str = "standard",
        attribute_filter: Iterable[str] | None = None,
    ) -> None:
        self.registry = registry
        self.max_file_size = max_file_size
        self.max_records = max_records
        self.max_attribute_values = max_attribute_values
        self.validation_level = validation_level
        self.attribute_filter = {name.lower() for name in attribute_filter} if attribute_filter else None

    def run(self, source: Source, parser_name: str | None = None, options: dict | None = None) -> ExtractionResult:
        options = dict(options or {})
        issues: list[ParseIssue] = []
        if parser_name is None:
            detection = detect_source(Path(source))
            parser_name = detection.format_id
            if parser_name == "unknown":
                raise ExtractionError("could not identify source format; use --parser to override")
            issues.append(ParseIssue("info", "detection", f"detected {parser_name}",
                                     ", ".join(detection.evidence)))
        try:
            parser = self.registry.get(parser_name)
        except KeyError as exc:
            raise ExtractionError(str(exc)) from exc

        if isinstance(source, Path) and source.is_file():
            size = source.stat().st_size
            if size > self.max_file_size:
                raise ExtractionError(f"source size {size} exceeds max_file_size {self.max_file_size}")
        issues.extend(parser.validate(source))

        artifact_time = options.get("artifact_time")

        metadata = new_metadata(source, parser_name, parser.name,
                                 getattr(parser, "version", "1.0.0"), artifact_time)
        ref = source_ref(source, parser_name, artifact_time)
        ref.collection_id = metadata.collection_id
        stats = ExtractionStats()
        objects: list[DirectoryObject] = []
        dns_records: list[DnsRecord] = []
        events: list[EventRecord] = []
        relationships: list[Relationship] = []
        emitted = 0
        seen_first_object = False
        try:
            for item in parser.extract(source, options):
                if emitted >= self.max_records:
                    issues.append(ParseIssue("warning", "record_limit",
                                             f"stopped after {self.max_records} records"))
                    break
                emitted += 1
                if isinstance(item, DirectoryObject):
                    stats.objects_discovered += 1
                    if self.attribute_filter is not None:
                        item.attributes = {
                            k: v for k, v in item.attributes.items()
                            if v.name.lower() in self.attribute_filter
                        }
                    for value in item.attributes.values():
                        stats.attributes_extracted += len(value.decoded)
                        if value.binary:
                            stats.binary_attributes_decoded += 1
                        if value.name.lower() not in KNOWN_ATTRIBUTES:
                            stats.unknown_attributes += 1
                    if not seen_first_object:
                        seen_first_object = True
                        if artifact_time is None:
                            # Preserve the first adapter object's
                            # artifact_time (e.g. the AD Explorer snapshot
                            # header time) when the caller supplied none,
                            # instead of overwriting it with None below.
                            adapter_time = getattr(item.source, "artifact_time", None)
                            if adapter_time:
                                artifact_time = adapter_time
                                metadata.artifact_time = artifact_time
                                ref.artifact_time = artifact_time
                    item.source = ref
                    objects.append(item)
                    relationships.extend(item.relationships)
                    stats.objects_extracted += 1
                elif isinstance(item, EventRecord):
                    # emitted (above) already counts objects+events
                    # combined toward max_records.
                    stats.events_discovered += 1
                    if item.source is None:
                        item.source = ref
                    else:
                        item.source.collection_id = metadata.collection_id
                    events.append(item)
                    stats.events_extracted += 1
                elif isinstance(item, DnsRecord):
                    dns_records.append(item)
                else:
                    raise ExtractionError(f"parser emitted unsupported type {type(item)!r}")
        except ExtractionError:
            raise
        except Exception as exc:  # parser faults are captured, not silently ignored
            stats.parsing_failures += 1
            issues.append(ParseIssue("error", "parser_failure", repr(exc)))

        if options.get("correlate", True):
            # Object-internal relationships were already collected above;
            # only append correlated ones not already present.
            def _rel_key(rel):
                return (rel.source, rel.kind,
                        rel.target.lower() if isinstance(rel.target, str) else rel.target,
                        rel.evidence)

            seen_relationships = {_rel_key(rel) for rel in relationships}
            for rel in correlate(objects, dns_records):
                key = _rel_key(rel)
                if key not in seen_relationships:
                    relationships.append(rel)
                    seen_relationships.add(key)

        stats.warnings = sum(1 for i in issues if i.severity == "warning")
        return ExtractionResult(metadata, objects, dns_records, relationships, stats, issues,
                              events=events)


KNOWN_ATTRIBUTES = {
    "objectclass", "cn", "sn", "distinguishedname", "objectsid", "objectguid",
    "samaccountname", "userprincipalname", "displayname", "mail", "member",
    "memberof", "grouptype", "useraccountcontrol", "dnshostname", "operatingsystem",
    "operatingsystemversion", "serviceprincipalname", "ou", "gplink", "gpoptions",
    "trustpartner", "trustdirection", "trusttype", "trustattributes",
    "whencreated", "whenchanged", "lastlogon", "lastlogontimestamp", "pwdlastset",
    "accountexpires", "dnsrecord", "dnstombstoned", "pkiextendedkeyusage",
    "pkienrollmentflag", "description", "name", "serverreference",
}

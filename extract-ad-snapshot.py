#!/usr/bin/env python3
"""Offline extractor for Sysinternals AD Explorer snapshot (.dat) files.

Reads a snapshot produced by AD Explorer (File -> Create Snapshot) without
contacting a domain, starting any service, or modifying the source evidence.
Pure Python standard library.

Usage:
    extract-ad-snapshot.py [--mode MODE] [--output DIR] [--force] SNAPSHOT.dat

Output modes:
    objects    objects.jsonl + objects-summary.csv (all decoded LDAP attributes)
    bofhound   <server>_<filetime>_bofhound.log (BOFHound-ingestible format)
    full       everything above plus header/properties/classes/raw-objects/
               treeview dumps and a report (default)

AD Explorer snapshot layout (validated against a real sample):
    header      0x0000            magic 'win-ad-ob\\0', filetime, description,
                                 server, object/attribute counts, section offsets
    objects     0x043e            length-prefixed objects; each object has a
                                 table of (attribute index, attribute offset)
                                 pairs pointing at encoded ADS attribute values
    metadata    header offset     property definitions (names, DN, ADS type,
                                 schema GUIDs) followed by class definitions
    treeview    header offset     AD Explorer UI cache (raw dump kept in full mode)

Attribute decoding follows the ADSI ADSTYPE values stored in the property
table: strings, booleans, integers, large integers, UTC SYSTEMTIME, octet
strings (GUID/SID conversion), and NT security descriptors.

Format was cross-checked against the public, MIT-licensed parser at
github.com/c3c/ADExplorerSnapshot (010 Editor template by the same author).
"""
from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import hashlib
import json
import os
import re
import struct
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

VERSION = "1.0.0"

MAGIC = b"win-ad-ob\x00"
HEADER_SIZE = 0x43E  # first object starts here
MAX_STR_CHARS = 65536
MAX_WARNINGS = 1000

# ADSI ADSTYPE_* values (see iads.h / ADSTYPE enum)
ADSTYPE_DN_STRING = 1
ADSTYPE_CASE_EXACT_STRING = 2
ADSTYPE_CASE_IGNORE_STRING = 3
ADSTYPE_PRINTABLE_STRING = 4
ADSTYPE_NUMERIC_STRING = 5
ADSTYPE_BOOLEAN = 6
ADSTYPE_INTEGER = 7
ADSTYPE_OCTET_STRING = 8
ADSTYPE_UTC_TIME = 9
ADSTYPE_LARGE_INTEGER = 10
ADSTYPE_OBJECT_CLASS = 12
ADSTYPE_NT_SECURITY_DESCRIPTOR = 25

STRING_TYPES = {
    ADSTYPE_DN_STRING,
    ADSTYPE_CASE_EXACT_STRING,
    ADSTYPE_CASE_IGNORE_STRING,
    ADSTYPE_PRINTABLE_STRING,
    ADSTYPE_NUMERIC_STRING,
    ADSTYPE_OBJECT_CLASS,
}
TYPE_NAMES = {
    0: "INVALID", 1: "DN_STRING", 2: "CASE_EXACT_STRING", 3: "CASE_IGNORE_STRING",
    4: "PRINTABLE_STRING", 5: "NUMERIC_STRING", 6: "BOOLEAN", 7: "INTEGER",
    8: "OCTET_STRING", 9: "UTC_TIME", 10: "LARGE_INTEGER", 11: "PROV_SPECIFIC",
    12: "OBJECT_CLASS", 13: "CASEIGNORE_LIST", 14: "OCTET_LIST", 15: "PATH",
    16: "POSTALADDRESS", 17: "TIMESTAMP", 18: "BACKLINK", 19: "TYPEDNAME",
    20: "HOLD", 21: "NETADDRESS", 22: "REPLICAPOINTER", 23: "FAXNUMBER",
    24: "EMAIL", 25: "NT_SECURITY_DESCRIPTOR", 26: "UNKNOWN",
    27: "DN_WITH_BINARY", 28: "DN_WITH_STRING",
}
TIMESTAMP_ATTRS = {"whencreated", "whenchanged", "dscorepropagationdata"}
SID_ATTRS = {"objectsid", "securityidentifier"}


def stamp() -> str:
    return dt.datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")


def safe_name(value: str, limit: int = 80) -> str:
    value = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip()).strip("._-")
    return (value or "unnamed")[:limit]


def log(message: str) -> None:
    print(f"[{dt.datetime.now().astimezone().isoformat(timespec='seconds')}] {message}", flush=True)


def die(message: str, code: int = 2) -> "NoReturn":
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(code)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class SnapshotError(Exception):
    """Raised when the snapshot structure is invalid or inconsistent."""


class Reader:
    """Bounds-checked little-endian reader over an in-memory snapshot."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.size = len(data)

    def need(self, offset: int, length: int, what: str) -> None:
        if offset < 0 or length < 0 or offset + length > self.size:
            raise SnapshotError(
                f"{what}: read of {length} bytes at 0x{offset:x} is outside the "
                f"file (size 0x{self.size:x})"
            )

    def bytes(self, offset: int, length: int, what: str = "data") -> bytes:
        self.need(offset, length, what)
        return self.data[offset:offset + length]

    def u16(self, offset: int, what: str = "u16") -> int:
        self.need(offset, 2, what)
        return struct.unpack_from("<H", self.data, offset)[0]

    def u32(self, offset: int, what: str = "u32") -> int:
        self.need(offset, 4, what)
        return struct.unpack_from("<I", self.data, offset)[0]

    def i32(self, offset: int, what: str = "i32") -> int:
        self.need(offset, 4, what)
        return struct.unpack_from("<i", self.data, offset)[0]

    def u64(self, offset: int, what: str = "u64") -> int:
        self.need(offset, 8, what)
        return struct.unpack_from("<Q", self.data, offset)[0]

    def i64(self, offset: int, what: str = "i64") -> int:
        self.need(offset, 8, what)
        return struct.unpack_from("<q", self.data, offset)[0]

    def count(self, offset: int, what: str, maximum: int = 50_000_000) -> int:
        value = self.u32(offset, what)
        if value > maximum:
            raise SnapshotError(f"{what}: implausible count {value}")
        return value

    def utf16_fixed(self, offset: int, length: int, what: str = "string") -> str:
        if length % 2:
            raise SnapshotError(f"{what}: odd UTF-16 byte length {length}")
        return self.bytes(offset, length, what).decode("utf-16-le", "replace").rstrip("\x00")

    def utf16_z(self, offset: int, what: str = "string") -> str:
        end = min(self.size, offset + MAX_STR_CHARS * 2)
        chunk = self.bytes(offset, end - offset, what)
        # The terminator must be probed on 2-byte boundaries relative to the
        # string start; an unaligned find() matches the high zero byte of the
        # final character and silently truncates it.
        start = 1 if offset % 2 else 0
        stop: Optional[int] = None
        for i in range(start, len(chunk) - 1, 2):
            if chunk[i] == 0 and chunk[i + 1] == 0:
                stop = i
                break
        if stop is not None:
            chunk = chunk[:stop]
        if len(chunk) % 2:
            chunk = chunk[:-1]
        return chunk.decode("utf-16-le", "replace")


def filetime_to_iso(value: int) -> Optional[str]:
    try:
        moment = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=value // 10)
        return moment.isoformat(timespec="milliseconds")
    except (OverflowError, ValueError):
        return None


def decode_sid(blob: bytes) -> str:
    if len(blob) < 8:
        return blob.hex()
    revision = blob[0]
    sub_authorities = blob[1]
    authority = int.from_bytes(blob[2:8], "big")
    parts = [f"S-{revision}-{authority}"]
    for index in range(sub_authorities):
        start = 8 + index * 4
        if start + 4 > len(blob):
            break
        parts.append(str(struct.unpack_from("<I", blob, start)[0]))
    return "-".join(parts)


def parse_header(r: Reader) -> Dict[str, Any]:
    if r.bytes(0, 10, "magic") != MAGIC:
        raise SnapshotError("not an AD Explorer snapshot (expected 'win-ad-ob\\0' magic)")
    return {
        "magic": MAGIC.decode("ascii"),
        "marker": r.u32(10, "marker"),
        "filetime": r.u64(14, "filetime"),
        "filetime_iso": filetime_to_iso(r.u64(14, "filetime")),
        "description": r.utf16_fixed(22, 520, "optionalDescription"),
        "server": r.utf16_fixed(542, 520, "server"),
        "num_objects": r.count(1062, "numObjects"),
        "num_attributes": r.count(1066, "numAttributes"),
        "metadata_offset": r.u64(1070, "metadataOffset"),
        "treeview_offset": r.u64(1078, "treeviewOffset"),
    }


def parse_objects(r: Reader, header: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], int]:
    objects: List[Dict[str, Any]] = []
    pos = HEADER_SIZE
    for index in range(header["num_objects"]):
        size = r.u32(pos, f"object[{index}].objSize")
        table_size = r.count(pos + 4, f"object[{index}].tableSize")
        if size < 8 + table_size * 8:
            raise SnapshotError(f"object[{index}]: objSize {size} cannot hold its mapping table")
        r.need(pos, size, f"object[{index}]")
        entries: List[Dict[str, Any]] = []
        for j in range(table_size):
            entry_off = pos + 8 + j * 8
            entries.append({
                "attr_index": r.u32(entry_off, f"object[{index}].mapping[{j}]"),
                "attr_offset": r.i32(entry_off + 4, f"object[{index}].mapping[{j}]"),
            })
        objects.append({"index": index, "offset": pos, "size": size, "entries": entries})
        pos += size
    return objects, pos


def parse_properties(r: Reader, offset: int) -> Tuple[List[Dict[str, Any]], int]:
    count = r.count(offset, "numProperties")
    pos = offset + 4
    properties: List[Dict[str, Any]] = []
    for index in range(count):
        name_len = r.count(pos, f"property[{index}].lenPropName")
        name = r.utf16_fixed(pos + 4, name_len, f"property[{index}].name")
        pos += 4 + name_len
        unknown = r.i32(pos, f"property[{index}].unk1")
        ads_type = r.u32(pos + 4, f"property[{index}].adsType")
        dn_len = r.count(pos + 8, f"property[{index}].lenDN")
        dn = r.utf16_fixed(pos + 12, dn_len, f"property[{index}].DN")
        pos += 12 + dn_len
        schema_guid = uuid.UUID(bytes_le=r.bytes(pos, 16, f"property[{index}].schemaIDGUID"))
        security_guid = uuid.UUID(bytes_le=r.bytes(pos + 16, 16, f"property[{index}].attributeSecurityGUID"))
        blob = r.bytes(pos + 32, 4, f"property[{index}].blob")
        pos += 36
        properties.append({
            "index": index,
            "name": name,
            "dn": dn,
            "ads_type": ads_type,
            "ads_type_name": TYPE_NAMES.get(ads_type, f"UNKNOWN({ads_type})"),
            "unknown": unknown,
            "schema_id_guid": str(schema_guid),
            "attribute_security_guid": str(security_guid),
            "blob_hex": blob.hex(),
        })
    return properties, pos


def _skip_string(r: Reader, pos: int, index: int, label: str) -> Tuple[str, int]:
    length = r.count(pos, f"class[{index}].{label} len")
    return r.utf16_fixed(pos + 4, length, f"class[{index}].{label}"), pos + 4 + length


def parse_classes(r: Reader, offset: int) -> Tuple[List[Dict[str, Any]], int]:
    count = r.count(offset, "numClasses")
    pos = offset + 4
    classes: List[Dict[str, Any]] = []
    for index in range(count):
        name, pos = _skip_string(r, pos, index, "className")
        dn, pos = _skip_string(r, pos, index, "DN")
        common, pos = _skip_string(r, pos, index, "commonClassName")
        subclass, pos = _skip_string(r, pos, index, "subClassOf")
        schema_guid = uuid.UUID(bytes_le=r.bytes(pos, 16, f"class[{index}].schemaIDGUID"))
        pos += 16
        unknown_bytes = r.count(pos, f"class[{index}].offsetToNumBlocks")
        unknown_blob = r.bytes(pos + 4, unknown_bytes, f"class[{index}].unknown bytes")
        pos += 4 + unknown_bytes
        num_blocks = r.count(pos, f"class[{index}].numBlocks")
        pos += 4
        blocks: List[Dict[str, Any]] = []
        for j in range(num_blocks):
            unk1 = r.u32(pos, f"class[{index}].block[{j}].unk1")
            length = r.count(pos + 4, f"class[{index}].block[{j}].unk2")
            pos += 8
            blocks.append({
                "unk1": unk1,
                "text": r.utf16_fixed(pos, length, f"class[{index}].block[{j}]"),
            })
            pos += length
        extra = r.count(pos, f"class[{index}].numExtraShiz")
        pos += 4 + extra * 16
        r.need(pos, 0, f"class[{index}] extra block")
        num_super = r.count(pos, f"class[{index}].numSystemPossSuperiors")
        pos += 4
        superior: List[str] = []
        for _ in range(num_super):
            value, pos = _skip_string(r, pos, index, "systemPossSuperior")
            superior.append(value)
        num_aux = r.count(pos, f"class[{index}].numAuxiliaryClasses")
        pos += 4
        auxiliary: List[str] = []
        for _ in range(num_aux):
            value, pos = _skip_string(r, pos, index, "auxiliaryClass")
            auxiliary.append(value)
        classes.append({
            "index": index,
            "class_name": name,
            "dn": dn,
            "common_class_name": common,
            "subclass_of": subclass,
            "schema_id_guid": str(schema_guid),
            "unknown_bytes_hex": unknown_blob.hex(),
            "blocks": blocks,
            "system_possible_superiors": superior,
            "auxiliary_classes": auxiliary,
        })
    return classes, pos


def decode_attribute(
    r: Reader,
    prop: Dict[str, Any],
    file_offset: int,
    warnings: List[str],
    raw: bool = False,
) -> List[Any]:
    """Decode one ADSI attribute value list at an absolute file offset."""
    name = prop["name"]
    ads_type = prop["ads_type"]
    count = r.count(file_offset, f"value count for {name}")
    cursor = file_offset + 4

    if ads_type in STRING_TYPES:
        offsets = [r.u32(cursor + i * 4, f"{name} value offset") for i in range(count)]
        values: List[Any] = []
        for stored in offsets:
            target = file_offset + stored
            if not (0 <= target < r.size):
                # Some snapshots store the offset as a signed displacement.
                signed = stored - 0x100000000 if stored >= 0x80000000 else stored
                target = file_offset + signed
            values.append(r.utf16_z(target, name))
        return values

    if ads_type == ADSTYPE_OCTET_STRING:
        lengths = [r.u32(cursor + i * 4, f"{name} value length") for i in range(count)]
        cursor += 4 * count
        values = []
        for length in lengths:
            blob = r.bytes(cursor, length, name)
            cursor += length
            lowered = name.lower()
            if not raw and length == 16 and lowered.endswith("guid"):
                values.append(str(uuid.UUID(bytes_le=blob)))
            elif not raw and lowered in SID_ATTRS:
                values.append(decode_sid(blob))
            else:
                values.append(blob)
        return values

    if ads_type == ADSTYPE_BOOLEAN:
        values = []
        for i in range(count):
            values.append(bool(r.u32(cursor + i * 4, f"{name} boolean")))
        return values

    if ads_type == ADSTYPE_INTEGER:
        return [r.u32(cursor + i * 4, f"{name} integer") for i in range(count)]

    if ads_type == ADSTYPE_LARGE_INTEGER:
        return [r.i64(cursor + i * 8, f"{name} large integer") for i in range(count)]

    if ads_type == ADSTYPE_UTC_TIME:
        values = []
        for i in range(count):
            fields = [r.u16(cursor + i * 16 + j * 2, f"{name} SYSTEMTIME") for j in range(8)]
            try:
                year, month, _dow, day, hour, minute, second, millis = fields
                moment = dt.datetime(
                    year, month, day, hour, minute, second, millis * 1000,
                    tzinfo=dt.timezone.utc,
                )
                values.append(moment.isoformat(timespec="milliseconds"))
            except ValueError:
                values.append(None)
        return values

    if ads_type == ADSTYPE_NT_SECURITY_DESCRIPTOR:
        values = []
        for i in range(count):
            length = r.u32(cursor, f"{name} descriptor length")
            cursor += 4
            values.append(r.bytes(cursor, length, name))
            cursor += length
        return values

    if len(warnings) < MAX_WARNINGS:
        warnings.append(
            f"unhandled ADS type {ads_type} ({TYPE_NAMES.get(ads_type, 'unknown')}) "
            f"for attribute '{name}'"
        )
    return []


def iter_attributes(
    r: Reader,
    obj: Dict[str, Any],
    properties: Sequence[Dict[str, Any]],
    warnings: List[str],
    raw: bool = False,
) -> Dict[str, List[Any]]:
    attributes: Dict[str, List[Any]] = {}
    for entry in obj["entries"]:
        index = entry["attr_index"]
        if index >= len(properties):
            if len(warnings) < MAX_WARNINGS:
                warnings.append(
                    f"object[{obj['index']}]: attribute index {index} is outside the "
                    f"property table ({len(properties)} entries)"
                )
            continue
        prop = properties[index]
        target = obj["offset"] + entry["attr_offset"]
        try:
            attributes[prop["name"]] = decode_attribute(r, prop, target, warnings, raw=raw)
        except SnapshotError as exc:
            if len(warnings) < MAX_WARNINGS:
                warnings.append(f"object[{obj['index']}] attribute '{prop['name']}': {exc}")
            attributes[prop["name"]] = []
    return attributes


class JsonEncoder(json.JSONEncoder):
    def default(self, obj: Any) -> Any:
        if isinstance(obj, bytes):
            return base64.b64encode(obj).decode("ascii")
        if isinstance(obj, uuid.UUID):
            return str(obj)
        if isinstance(obj, (dt.datetime, dt.date)):
            return obj.isoformat()
        return super().default(obj)


def dump_json(path: Path, value: Any) -> None:
    with path.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, cls=JsonEncoder, ensure_ascii=False, indent=2)
        stream.write("\n")


def dump_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8") as stream:
        for row in rows:
            stream.write(json.dumps(row, cls=JsonEncoder, ensure_ascii=False) + "\n")


def lower_attrs(attributes: Dict[str, List[Any]]) -> Dict[str, List[Any]]:
    return {name.lower(): values for name, values in attributes.items()}


def first(attributes: Dict[str, List[Any]], key: str) -> Any:
    values = attributes.get(key, [])
    return values[0] if values else None


def summarize(obj: Dict[str, Any], attributes: Dict[str, List[Any]]) -> Dict[str, Any]:
    attrs = lower_attrs(attributes)
    uac = first(attrs, "useraccountcontrol")
    dn = first(attrs, "distinguishedname") or ""
    classes = [str(c) for c in attrs.get("objectclass", [])]
    return {
        "index": obj["index"],
        "distinguishedName": str(dn),
        "objectClass": ";".join(classes),
        "objectSid": str(first(attrs, "objectsid") or ""),
        "sAMAccountName": str(first(attrs, "samaccountname") or ""),
        "enabled": "" if uac is None else str((int(uac) & 2) == 0).lower(),
        "whenCreated": str(first(attrs, "whencreated") or ""),
        "whenChanged": str(first(attrs, "whenchanged") or ""),
        "parentDN": dn.split(",", 1)[1] if "," in str(dn) else "",
        "attributeCount": len(attributes),
        "sourceOffset": obj["offset"],
        "sourceSize": obj["size"],
    }


SUMMARY_FIELDS = [
    "index", "distinguishedName", "objectClass", "objectSid", "sAMAccountName",
    "enabled", "whenCreated", "whenChanged", "parentDN", "attributeCount",
    "sourceOffset", "sourceSize",
]


def bofhound_encode(value: Any) -> str:
    if isinstance(value, dict):
        return bofhound_encode_dict(value)
    if isinstance(value, list):
        return ", ".join(bofhound_encode(item) for item in value)
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value if value < 0x80000000 else value - 0x100000000)
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    return str(value)


def bofhound_timestamp(value: Any) -> str:
    try:
        if isinstance(value, list):
            value = value[0] if value else 0
        if isinstance(value, str):
            value = int(dt.datetime.fromisoformat(value).timestamp())
        value = int(value) & 0xFFFFFFFF
        return dt.datetime.fromtimestamp(value, dt.timezone.utc).strftime("%Y%m%d%H%M%S.0Z")
    except (ValueError, TypeError, OverflowError, OSError):
        return "0"


def bofhound_encode_dict(attributes: Dict[str, Any]) -> str:
    lines: List[str] = []
    for key in sorted(attributes.keys()):
        if key.lower() in TIMESTAMP_ATTRS:
            encoded = bofhound_timestamp(attributes[key])
        else:
            encoded = bofhound_encode(attributes[key])
        lines.append(f"{key}: {encoded}")
    if lines:
        lines.append("")
    return "\n".join(lines)


def parse_treeview(r: Reader, header: Dict[str, Any]) -> Dict[str, Any]:
    start = header["treeview_offset"]
    if not (0 <= start < r.size):
        return {"offset": start, "size": 0, "offset_table_count": 0, "offset_table": []}
    table: List[int] = []
    pos = r.size
    while pos >= 8:
        value = struct.unpack_from("<Q", r.data, pos - 8)[0]
        # Entries are absolute file offsets and commonly point back into the
        # object region, so only require them to be within the file.
        if not (0 <= value < r.size):
            break
        table.append(value)
        pos -= 8
    table.reverse()
    return {
        "offset": start,
        "size": r.size - start,
        "offset_table_start": pos,
        "offset_table_count": len(table),
        "offset_table": table,
    }


def write_readme(path: Path, report: Dict[str, Any], mode: str) -> None:
    lines = [
        "AD Explorer snapshot extraction",
        "================================",
        "",
        f"Generated: {report['generated_at']}",
        f"Extractor: v{VERSION} (offline, read-only)",
        f"Mode: {mode}",
        "",
        "Files:",
        "  objects.jsonl          one JSON object per AD object with decoded attributes",
        "  objects-summary.csv    DN, class, SID, account, status and source offsets",
        "  *_bofhound.log         BOFHound-ingestible object dump",
        "  header.json            snapshot header and provenance (SHA-256 of source)",
        "  properties.jsonl       attribute/property definitions from the schema",
        "  classes.jsonl          class definitions from the schema",
        "  raw-objects.jsonl      mapping tables, raw blobs and undecorated values",
        "  treeview.json/bin      AD Explorer UI cache region (raw, unparsed)",
        "  report.json            counts, warnings and timing",
        "",
        "Notes:",
        "  * Binary attribute values (e.g. security descriptors) are base64-encoded in JSON.",
        "  * Negative attribute offsets point into a preceding object and are resolved directly.",
        "  * The source .dat file is never modified. No domain or network access is performed.",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def extract_one(source: Path, output_root: Path, mode: str, force: bool) -> Path:
    if not source.is_file():
        die(f"snapshot not found: {source}")
    raw_bytes = source.read_bytes()
    r = Reader(raw_bytes)
    header = parse_header(r)
    log(f"header: server={header['server']!r} objects={header['num_objects']} "
        f"attributes={header['num_attributes']} snapshot={header['filetime_iso']}")

    started = time.monotonic()
    warnings: List[str] = []
    objects, objects_end = parse_objects(r, header)
    log(f"parsed {len(objects)} objects (end at 0x{objects_end:x})")

    output = output_root / f"{safe_name(source.stem)}-ad-extracted-{stamp()}"
    if output.exists() and any(output.iterdir()) and not force:
        die(f"output directory is not empty: {output} (use --force)")
    output.mkdir(parents=True, exist_ok=True)

    properties: List[Dict[str, Any]] = []
    classes: List[Dict[str, Any]] = []
    try:
        properties, meta_end = parse_properties(r, header["metadata_offset"])
        classes, _ = parse_classes(r, meta_end)
        log(f"parsed {len(properties)} properties and {len(classes)} classes")
    except SnapshotError as exc:
        warnings.append(f"metadata parse failed: {exc}")
        log(f"WARNING: metadata parse failed: {exc}")

    hasher = hashlib.sha256(raw_bytes)
    report: Dict[str, Any] = {
        "tool": "extract-ad-snapshot.py",
        "version": VERSION,
        "generated_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "mode": mode,
        "source": str(source.resolve()),
        "source_size": len(raw_bytes),
        "source_sha256": hasher.hexdigest(),
        "header": header,
        "counts": {
            "objects": len(objects),
            "properties": len(properties),
            "classes": len(classes),
        },
        "sections": {
            "objects_start": HEADER_SIZE,
            "objects_end": objects_end,
            "metadata_offset": header["metadata_offset"],
        },
        "warnings": warnings,
    }

    if mode in ("objects", "full"):
        rows: List[Dict[str, Any]] = []
        for obj in objects:
            try:
                attributes = iter_attributes(r, obj, properties, warnings)
            except SnapshotError as exc:
                if len(warnings) < MAX_WARNINGS:
                    warnings.append(f"object[{obj['index']}]: {exc}")
                attributes = {}
            rows.append({
                "index": obj["index"],
                "dn": first(lower_attrs(attributes), "distinguishedname"),
                "objectClass": lower_attrs(attributes).get("objectclass", []),
                "attributes": attributes,
                "sourceOffset": obj["offset"],
                "sourceSize": obj["size"],
            })
        log(f"decoded attributes for {len(rows)} objects")
        dump_jsonl(output / "objects.jsonl", rows)
        with (output / "objects-summary.csv").open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=SUMMARY_FIELDS)
            writer.writeheader()
            for obj, row in zip(objects, rows):
                writer.writerow(summarize(obj, row["attributes"]))

    if mode in ("bofhound", "full"):
        name = f"{safe_name(header['server'])}_{header['filetime']}_{safe_name('bofhound')}.log"
        log_path = output / name
        with log_path.open("w", encoding="utf-8") as stream:
            for index, obj in enumerate(objects):
                attributes = iter_attributes(r, obj, properties, warnings)
                if index:
                    stream.write("--------------------\n")
                stream.write(bofhound_encode_dict(attributes))
        report["bofhound_file"] = log_path.name

    if mode == "full":
        dump_json(output / "header.json", report)
        dump_jsonl(output / "properties.jsonl", properties)
        dump_jsonl(output / "classes.jsonl", classes)
        raw_rows: List[Dict[str, Any]] = []
        for obj in objects:
            blob = r.bytes(
                obj["offset"] + 8 + len(obj["entries"]) * 8,
                obj["size"] - 8 - len(obj["entries"]) * 8,
                f"object[{obj['index']}].blob",
            )
            raw_attrs = iter_attributes(r, obj, properties, warnings, raw=True)
            raw_rows.append({
                "index": obj["index"],
                "offset": obj["offset"],
                "size": obj["size"],
                "mapping_table": obj["entries"],
                "blob_hex": blob.hex(),
                "raw_attributes": raw_attrs,
            })
        dump_jsonl(output / "raw-objects.jsonl", raw_rows)
        treeview = parse_treeview(r, header)
        dump_json(output / "treeview.json", treeview)
        if treeview["size"]:
            (output / "treeview.bin").write_bytes(
                r.bytes(treeview["offset"], treeview["size"], "treeview")
            )

    report["warnings"] = warnings
    report["elapsed_seconds"] = round(time.monotonic() - started, 2)
    dump_json(output / "report.json", report)
    write_readme(output / "README.txt", report, mode)
    log(f"done: {len(objects)} objects, {len(warnings)} warnings, {report['elapsed_seconds']}s")
    log(f"output: {output}")
    return output


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Offline extractor for Sysinternals AD Explorer snapshot (.dat) files.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  extract-ad-snapshot.py AD/File/Domain.dat\n"
            "  extract-ad-snapshot.py -m objects -o ./out snapshot.dat\n"
            "  extract-ad-snapshot.py -m bofhound snapshot.dat\n"
        ),
    )
    parser.add_argument("snapshot", help="Path to the AD Explorer .dat snapshot")
    parser.add_argument(
        "-m", "--mode", choices=("objects", "bofhound", "full"), default="full",
        help="Output mode (default: full = all artifacts)",
    )
    parser.add_argument(
        "-o", "--output", default=".", help="Root directory for timestamped output folders (default: .)"
    )
    parser.add_argument(
        "--force", action="store_true", help="Allow writing into a non-empty output directory"
    )
    args = parser.parse_args()

    source = Path(args.snapshot).expanduser()
    output_root = Path(args.output).expanduser()
    try:
        extract_one(source, output_root, args.mode, args.force)
    except SnapshotError as exc:
        die(f"invalid snapshot: {exc}")
    except OSError as exc:
        die(f"I/O error: {exc}")


if __name__ == "__main__":
    main()

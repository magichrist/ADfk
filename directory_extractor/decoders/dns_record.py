"""MS-DNSP ``dnsRecord`` binary decoder.

Header (24 bytes): DataLength/Type u16le, Version/Rank u8, Flags u16le,
Serial u32le, TtlSeconds u32be (per MS-DNSP spec; all-zero in the sample,
so this is synthetic-tested), Reserved/TimeStamp u32le, then ``Data``.

Name RDATA (NS/CNAME/PTR/MX/SRV/SOA) in AD-integrated zones carries a
2-byte prefix -- total label-section length, label count -- before the
length-prefixed labels, e.g. ``14 03 01 'M' 0c 'ROOT-SERVERS' 03 'NET' 00``.
Plain label sequences are also accepted.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import struct
from dataclasses import dataclass
from typing import Any

TYPE_NAMES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    41: "OPT",
    43: "DS",
    46: "RRSIG",
    47: "NSEC",
    48: "DNSKEY",
    257: "CAA",
}

_NAME_TYPES = {2, 5, 12}


@dataclass
class DecodedRecord:
    type_code: int
    type_name: str
    ttl: int
    serial: int
    timestamp: int
    flags: int
    rank: int
    version: int
    rdata: dict[str, Any]
    raw_sha256: str


def _parse_labels(data: bytes, offset: int) -> tuple[list[str], int]:
    labels: list[str] = []
    pos = offset
    while True:
        if pos >= len(data):
            raise ValueError("truncated DNS name")
        length = data[pos]
        if length == 0:
            return labels, pos + 1
        if length > 63:
            raise ValueError(f"invalid DNS label length {length}")
        pos += 1
        if pos + length > len(data):
            raise ValueError("truncated DNS label")
        raw_label = data[pos:pos + length]
        try:
            labels.append(raw_label.decode("utf-8"))
        except UnicodeDecodeError:
            labels.append(raw_label.decode("latin-1"))
        pos += length


def decode_dns_name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS name at ``offset``; return ``(name, next_offset)``.

    Handles the 2-byte (total-length, label-count) prefix observed in
    AD-integrated dnsRecord names in addition to plain label sequences.
    The prefixed form is accepted only when parsing the labels after the
    prefix terminates at ``0``, yields exactly the prefixed label count,
    and its section length matches the total-length byte (within one byte,
    covering the prefix-counting variants); otherwise plain parsing applies.
    """
    if offset < 0 or offset >= len(data):
        raise ValueError("DNS name offset out of range")
    if offset + 1 < len(data):
        total, count = data[offset], data[offset + 1]
        if total > 0:
            try:
                labels, nxt = _parse_labels(data, offset + 2)
            except ValueError:
                pass
            else:
                if len(labels) == count and abs((nxt - (offset + 2)) - total) <= 1:
                    return ".".join(labels), nxt
    labels, nxt = _parse_labels(data, offset)
    return ".".join(labels), nxt


def _decode_name_exact(data: bytes, offset: int = 0) -> str:
    name, nxt = decode_dns_name(data, offset)
    if nxt != len(data):
        raise ValueError("trailing bytes after DNS name in RDATA")
    return name


def _decode_rdata(type_code: int, data: bytes) -> dict[str, Any]:
    if type_code == 1:
        if len(data) != 4:
            raise ValueError(f"A RDATA must be 4 bytes, got {len(data)}")
        return {"address": str(ipaddress.IPv4Address(data))}
    if type_code == 28:
        if len(data) != 16:
            raise ValueError(f"AAAA RDATA must be 16 bytes, got {len(data)}")
        return {"address": str(ipaddress.IPv6Address(data))}
    if type_code in _NAME_TYPES:
        return {"target": _decode_name_exact(data)}
    if type_code == 15:
        if len(data) < 2:
            raise ValueError("MX RDATA too short")
        (preference,) = struct.unpack_from(">H", data, 0)
        return {"preference": preference,
                "exchange": _decode_name_exact(data, 2)}
    if type_code == 33:
        if len(data) < 6:
            raise ValueError("SRV RDATA too short")
        priority, weight, port = struct.unpack_from(">HHH", data, 0)
        return {"priority": priority, "weight": weight, "port": port,
                "target": _decode_name_exact(data, 6)}
    if type_code == 6:
        mname, nxt = decode_dns_name(data, 0)
        rname, nxt = decode_dns_name(data, nxt)
        if len(data) - nxt != 20:
            raise ValueError("SOA RDATA must end with five u32 values")
        serial, refresh, retry, expire, minimum = struct.unpack_from(
            ">IIIII", data, nxt)
        return {"mname": mname, "rname": rname, "serial": serial,
                "refresh": refresh, "retry": retry, "expire": expire,
                "minimum": minimum}
    if type_code == 16:
        strings: list[str] = []
        pos = 0
        while pos < len(data):
            length = data[pos]
            pos += 1
            if pos + length > len(data):
                raise ValueError("truncated TXT string")
            raw_string = data[pos:pos + length]
            try:
                strings.append(raw_string.decode("utf-8"))
            except UnicodeDecodeError:
                strings.append(raw_string.decode("latin-1"))
            pos += length
        return {"strings": strings}
    return {"raw_base64": base64.b64encode(data).decode("ascii"),
            "raw_sha256": hashlib.sha256(data).hexdigest()}


def decode_dns_record(raw: bytes) -> DecodedRecord:
    if len(raw) < 24:
        raise ValueError(f"dnsRecord too short: {len(raw)} bytes")
    data_length, type_code, version, rank, flags, serial = struct.unpack_from(
        "<HHBBHI", raw, 0)
    ttl = struct.unpack_from(">I", raw, 12)[0]
    _reserved, timestamp = struct.unpack_from("<II", raw, 16)
    if data_length > len(raw) - 24:
        raise ValueError(
            f"truncated dnsRecord: DataLength={data_length}, "
            f"available={len(raw) - 24}")
    data = raw[24:24 + data_length]
    return DecodedRecord(
        type_code=type_code,
        type_name=TYPE_NAMES.get(type_code, f"TYPE{type_code}"),
        ttl=ttl,
        serial=serial,
        timestamp=timestamp,
        flags=flags,
        rank=rank,
        version=version,
        rdata=_decode_rdata(type_code, data),
        raw_sha256=hashlib.sha256(raw).hexdigest(),
    )

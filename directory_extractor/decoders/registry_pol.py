"""Decoder for Group Policy Registry.pol (PReg) files.

Format (MS-GPREF): signature ``PReg``, version u32le, then entries:
``[`` key ``;`` value ``;`` type(u32le) ``;`` size(u32le) ``;`` data ``]``
where ``[``, ``;`` and ``]`` are UTF-16LE code units and key/value are
UTF-16LE strings terminated by the ``;`` separator (with a trailing NUL
stripped when present).
"""
from __future__ import annotations

import base64
import struct

MAX_ENTRIES = 100_000
HEADER_SIZE = 8

TYPE_NAMES = {
    1: "REG_SZ",
    2: "REG_EXPAND_SZ",
    3: "REG_BINARY",
    4: "REG_DWORD",
    7: "REG_MULTI_SZ",
    11: "REG_QWORD",
}


def _read_u16(data: bytes, pos: int, what: str) -> tuple[int, int]:
    if pos + 2 > len(data):
        raise ValueError(f"truncated Registry.pol while reading {what}")
    return struct.unpack_from("<H", data, pos)[0], pos + 2


def _read_string(data: bytes, pos: int, what: str) -> tuple[str, int]:
    chars: list[int] = []
    while True:
        unit, pos = _read_u16(data, pos, what)
        if unit == 0x3B:  # ';' separator
            break
        chars.append(unit)
    text = "".join(chr(c) for c in chars)
    return text.rstrip("\x00"), pos


def _decode_data(reg_type: int, raw: bytes) -> object:
    if reg_type in (1, 2):  # REG_SZ / REG_EXPAND_SZ
        return raw.decode("utf-16-le", errors="replace").rstrip("\x00")
    if reg_type == 4 and len(raw) == 4:  # REG_DWORD
        return struct.unpack("<I", raw)[0]
    if reg_type == 11 and len(raw) == 8:  # REG_QWORD
        return struct.unpack("<Q", raw)[0]
    if reg_type == 7:  # REG_MULTI_SZ
        parts = raw.decode("utf-16-le", errors="replace").split("\x00")
        return [p for p in parts if p]
    return {"base64": base64.b64encode(raw).decode("ascii")}


def decode_registry_pol(data: bytes) -> list[dict]:
    """Decode a Registry.pol blob into structured entries.

    Raises ValueError on bad signature, truncation, or malformed entries.
    """
    if len(data) < HEADER_SIZE or data[:4] != b"PReg":
        raise ValueError("not a Registry.pol file (missing PReg signature)")
    pos = HEADER_SIZE
    entries: list[dict] = []
    while pos < len(data):
        if len(entries) >= MAX_ENTRIES:
            raise ValueError(f"Registry.pol exceeds {MAX_ENTRIES} entries")
        unit, pos = _read_u16(data, pos, "entry '['")
        if unit != 0x5B:  # '['
            raise ValueError(f"expected '[' at offset {pos - 2}, got 0x{unit:04x}")
        key, pos = _read_string(data, pos, "key")
        value, pos = _read_string(data, pos, "value")
        if pos + 4 > len(data):
            raise ValueError("truncated Registry.pol in entry type")
        reg_type = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        unit, pos = _read_u16(data, pos, "';' after type")
        if unit != 0x3B:
            raise ValueError("expected ';' after entry type")
        if pos + 4 > len(data):
            raise ValueError("truncated Registry.pol in entry size")
        size = struct.unpack_from("<I", data, pos)[0]
        pos += 4
        unit, pos = _read_u16(data, pos, "';' after size")
        if unit != 0x3B:
            raise ValueError("expected ';' after entry size")
        if pos + size > len(data):
            raise ValueError("truncated Registry.pol in entry data")
        raw = data[pos:pos + size]
        pos += size
        unit, pos = _read_u16(data, pos, "entry ']'")
        if unit != 0x5D:  # ']'
            raise ValueError("expected ']' at end of entry")
        entries.append({
            "key": key,
            "value": value,
            "type": reg_type,
            "type_name": TYPE_NAMES.get(reg_type, f"REG_{reg_type}"),
            "data": _decode_data(reg_type, raw),
        })
    return entries

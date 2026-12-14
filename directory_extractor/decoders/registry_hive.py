"""Decoder for Windows registry hive files (``regf``).

Parses the on-disk hive structure (the format of the SAM, SYSTEM and
SECURITY hives dumped from ``C:\\Windows\\System32\\config``) without any
third-party dependency:

* 0x1000-byte header (``regf``), root-key cell offset at 0x24;
* cells relative to the first ``hbin`` block at file offset 0x1000, each
  prefixed with a signed size (negative = allocated);
* ``nk`` key nodes, ``vk`` value records, ``lf``/``lh``/``li``/``ri``
  subkey lists (``ri`` is multi-level), ``sk`` security records (present
  in the file but not interpreted here);
* value data inline (<= 4 bytes, flagged in the length) or in a data
  cell; oversized values (> 16344 bytes) stored as ``db`` big-data
  records whose segment list points at 16344-byte chunks.

The walker is defensive: every offset/length is bounds-checked against
the buffer, visited key cells and depth are capped, and recoverable
problems (bad value/list signature, truncated data, dirty-hive sequence
mismatch) are collected in ``RegistryHive.warnings`` instead of raising.
Only a fundamentally unreadable header/root raises :class:`HiveError`.
Transaction logs (``.LOG1``/``.LOG2``) are never applied and the source
bytes are never modified.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

HEADER_SIZE = 0x1000
NO_OFFSET = 0xFFFFFFFF
BIG_DATA_THRESHOLD = 16344
MAX_DEPTH = 256

TYPE_NAMES = {
    0: "REG_NONE",
    1: "REG_SZ",
    2: "REG_EXPAND_SZ",
    3: "REG_BINARY",
    4: "REG_DWORD",
    5: "REG_DWORD_BIG_ENDIAN",
    6: "REG_LINK",
    7: "REG_MULTI_SZ",
    8: "REG_RESOURCE_LIST",
    9: "REG_FULL_RESOURCE_DESCRIPTOR",
    10: "REG_RESOURCE_REQUIREMENTS_LIST",
    11: "REG_QWORD",
}
_STRING_TYPES = frozenset({1, 2, 6})
_MULTI_TYPES = frozenset({7})


class HiveError(ValueError):
    """The buffer is not a readable registry hive."""


@dataclass
class RegistryValue:
    name: str  # "" for the unnamed (default) value
    reg_type: int
    data: bytes

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.reg_type, f"REG_{self.reg_type}")


@dataclass
class RegistryKey:
    name: str
    # Key path below the hive root, e.g. ("SAM", "Domains", "Account").
    path: tuple[str, ...]
    timestamp: int  # FILETIME, 0 when unset
    values: list[RegistryValue] = field(default_factory=list)
    offset: int = 0  # cell offset relative to the first hbin block
    # Raw nk class-name bytes (SYSTEM LSA keys carry bootkey material
    # here); empty when the key has no class offset.
    key_class: bytes = b""


def decode_value(reg_type: int, data: bytes):
    """Decode raw value bytes to a display/JSON-friendly Python value.

    Unknown types (including the high-bit-flagged types seen in newer
    hives) are preserved as raw ``bytes`` rather than dropped/masked.
    """
    if reg_type in _STRING_TYPES:
        return data.decode("utf-16-le", errors="replace").rstrip("\x00")
    if reg_type == 4 and len(data) >= 4:
        return struct.unpack_from("<I", data)[0]
    if reg_type == 5 and len(data) >= 4:
        return struct.unpack_from(">I", data)[0]
    if reg_type == 11 and len(data) >= 8:
        return struct.unpack_from("<Q", data)[0]
    if reg_type in _MULTI_TYPES:
        parts = data.decode("utf-16-le", errors="replace").split("\x00")
        return [p for p in parts if p]
    return bytes(data)


class RegistryHive:
    def __init__(self, data: bytes):
        self.data = bytes(data)
        self.warnings: list[str] = []
        if len(self.data) < HEADER_SIZE or self.data[:4] != b"regf":
            raise HiveError("not a registry hive (missing regf signature)")
        seq1 = self._u32(0x04)
        seq2 = self._u32(0x08)
        if seq1 != seq2:
            self.warnings.append(
                f"hive sequence mismatch ({seq1} != {seq2}); hive may be "
                "dirty and unflushed transaction-log changes are not applied")
        self.major = self._u32(0x14)
        self.minor = self._u32(0x18)
        if (self.major, self.minor) not in ((1, 3), (1, 5), (1, 6)):
            self.warnings.append(
                f"unexpected hive version {self.major}.{self.minor}")
        self.root_offset = self._u32(0x24)
        hbin_size = self._u32(0x28)
        if hbin_size and HEADER_SIZE + hbin_size > len(self.data):
            self.warnings.append("hive hbin size exceeds file size")
        self._check_cell(self.root_offset, b"nk", "root key")

    # -- low-level readers -------------------------------------------------
    def _u16(self, off: int) -> int:
        return struct.unpack_from("<H", self.data, off)[0]

    def _u32(self, off: int) -> int:
        return struct.unpack_from("<I", self.data, off)[0]

    def _i32(self, off: int) -> int:
        return struct.unpack_from("<i", self.data, off)[0]

    def _cell_abs(self, rel: int) -> int:
        """Absolute file offset of a cell, or raise HiveError if invalid."""
        if rel == NO_OFFSET or rel < 0:
            raise HiveError(f"invalid cell offset {rel:#x}")
        off = HEADER_SIZE + rel
        if off + 4 > len(self.data):
            raise HiveError(f"cell offset {rel:#x} outside hive")
        return off

    def _check_cell(self, rel: int, sig: bytes, what: str) -> int:
        """Validate an allocated cell signature; return its absolute offset."""
        off = self._cell_abs(rel)
        size = self._i32(off)
        if size >= 0:
            raise HiveError(f"{what} cell at {rel:#x} is not allocated")
        if self.data[off + 4:off + 6] != sig:
            raise HiveError(f"{what} cell at {rel:#x} has bad signature")
        return off

    def _cell_bytes(self, rel: int, start: int, length: int) -> bytes:
        """Bytes of a cell payload, clamped to the cell/file with a warning."""
        off = self._cell_abs(rel)
        size = abs(self._i32(off))
        avail = max(0, min(size - 4 - start, len(self.data) - (off + 4 + start)))
        if length > avail:
            self.warnings.append(
                f"cell at {rel:#x} truncated: wanted {length} bytes, "
                f"have {avail}")
            length = avail
        return self.data[off + 4 + start:off + 4 + start + length]

    # -- structure ---------------------------------------------------------
    def walk(self, *, collect_values: bool = True):
        """Yield RegistryKey records depth-first, children sorted by name."""
        visited: set[int] = set()
        yield from self._walk(self.root_offset, (), visited, 0, collect_values)

    def _walk(self, rel: int, path: tuple[str, ...], visited: set[int],
              depth: int, collect_values: bool):
        if rel in visited:
            self.warnings.append(f"key cell cycle at {rel:#x} skipped")
            return
        visited.add(rel)
        if depth > MAX_DEPTH:
            self.warnings.append(f"key nesting beyond {MAX_DEPTH} at {rel:#x}")
            return
        try:
            nk = self._check_cell(rel, b"nk", "key")
        except HiveError as exc:
            self.warnings.append(str(exc))
            return
        p = nk + 4
        flags = self._u16(p + 0x02)
        timestamp = struct.unpack_from("<Q", self.data, p + 0x04)[0]
        subkey_count = self._u32(p + 0x14)
        subkey_off = self._u32(p + 0x1C)
        value_count = self._u32(p + 0x24)
        value_off = self._u32(p + 0x28)
        name_len = self._u16(p + 0x48)
        raw_name = self._cell_bytes(rel, 0x4C, name_len)
        if flags & 0x20:
            name = raw_name.decode("utf-8", errors="replace")
        else:
            name = raw_name.decode("utf-16-le", errors="replace")
        key_path = path if depth == 0 else path + (name,)
        values = (self._values(value_off, value_count)
                  if collect_values else [])
        class_off = self._u32(p + 0x30)
        class_len = self._u16(p + 0x4A)
        key_class = (self._cell_bytes(class_off, 0, class_len)
                     if class_off != NO_OFFSET and class_len else b"")
        yield RegistryKey(name=name, path=key_path, timestamp=timestamp,
                          values=values, offset=rel, key_class=key_class)
        if subkey_count and subkey_off != NO_OFFSET:
            for child_rel, child_name in self._children(subkey_off, subkey_count):
                yield from self._walk(child_rel, key_path, visited,
                                      depth + 1, collect_values)

    def _children(self, list_rel: int, expected: int):
        """(offset, name) pairs from an lf/lh/li/ri list, sorted by name."""
        pairs: list[tuple[int, str]] = []
        for rel in self._subkey_offsets(list_rel):
            try:
                off = self._check_cell(rel, b"nk", "key")
            except HiveError as exc:
                self.warnings.append(str(exc))
                continue
            p = off + 4
            flags = self._u16(p + 0x02)
            name_len = self._u16(p + 0x48)
            raw = self._cell_bytes(rel, 0x4C, name_len)
            name = (raw.decode("utf-8", errors="replace") if flags & 0x20
                    else raw.decode("utf-16-le", errors="replace"))
            pairs.append((rel, name))
        if len(pairs) != expected:
            self.warnings.append(
                f"subkey list at {list_rel:#x}: expected {expected} "
                f"entries, read {len(pairs)}")
        pairs.sort(key=lambda item: item[1].casefold())
        return pairs

    def _subkey_offsets(self, list_rel: int) -> list[int]:
        try:
            off = self._cell_abs(list_rel)
        except HiveError as exc:
            self.warnings.append(str(exc))
            return []
        if self._i32(off) >= 0:
            self.warnings.append(f"subkey list at {list_rel:#x} not allocated")
            return []
        sig = self.data[off + 4:off + 6]
        count = self._u16(off + 6)
        if sig in (b"lf", b"lh"):
            return [self._u32(off + 8 + i * 8) for i in range(count)
                    if off + 8 + i * 8 + 4 <= len(self.data)]
        if sig == b"li":
            return [self._u32(off + 8 + i * 4) for i in range(count)
                    if off + 8 + i * 4 + 4 <= len(self.data)]
        if sig == b"ri":
            out: list[int] = []
            for i in range(count):
                if off + 8 + i * 4 + 4 > len(self.data):
                    break
                out.extend(self._subkey_offsets(self._u32(off + 8 + i * 4)))
            return out
        self.warnings.append(
            f"unknown subkey list signature {sig!r} at {list_rel:#x}")
        return []

    def _values(self, list_rel: int, count: int) -> list[RegistryValue]:
        if not count or list_rel == NO_OFFSET:
            return []
        try:
            base = self._cell_abs(list_rel)
        except HiveError as exc:
            self.warnings.append(str(exc))
            return []
        out: list[RegistryValue] = []
        for i in range(count):
            pos = base + 4 + i * 4
            if pos + 4 > len(self.data):
                self.warnings.append("value list truncated")
                break
            out.append(self._value(self._u32(pos)))
        return [v for v in out if v is not None]

    def _value(self, rel: int) -> RegistryValue | None:
        try:
            off = self._check_cell(rel, b"vk", "value")
        except HiveError as exc:
            self.warnings.append(str(exc))
            return None
        p = off + 4
        name_len = self._u16(p + 0x02)
        data_len_raw = self._u32(p + 0x04)
        data_off = self._u32(p + 0x08)
        reg_type = self._u32(p + 0x0C)
        flags = self._u16(p + 0x10)
        raw_name = self._cell_bytes(rel, 0x14, name_len)
        name = (raw_name.decode("utf-8", errors="replace") if flags & 0x01
                else raw_name.decode("utf-16-le", errors="replace"))
        length = data_len_raw & 0x7FFFFFFF
        if data_len_raw & 0x80000000:  # inline: data lives in the offset field
            data = struct.pack("<I", data_off)[:length]
        elif length == 0:
            data = b""
        else:
            data = self._value_data(data_off, length)
        return RegistryValue(name=name.rstrip("\x00"), reg_type=reg_type,
                               data=data)

    def _value_data(self, rel: int, length: int) -> bytes:
        # Oversized values live in a `db` big-data record; older/plain
        # large cells are read directly.
        try:
            off = self._cell_abs(rel)
        except HiveError as exc:
            self.warnings.append(str(exc))
            return b""
        if length > BIG_DATA_THRESHOLD and \
                self.data[off + 4:off + 6] == b"db":
            seg_count = self._u16(off + 6)
            list_rel = self._u32(off + 8)
            try:
                list_off = self._cell_abs(list_rel)
            except HiveError as exc:
                self.warnings.append(f"big-data segment list: {exc}")
                return b""
            chunks: list[bytes] = []
            for i in range(seg_count):
                pos = list_off + 4 + i * 4
                if pos + 4 > len(self.data):
                    self.warnings.append("big-data segment list truncated")
                    break
                seg_rel = self._u32(pos)
                want = min(BIG_DATA_THRESHOLD, length - sum(map(len, chunks)))
                if want <= 0:
                    break
                chunks.append(self._cell_bytes(seg_rel, 0, want))
            data = b"".join(chunks)
            if len(data) < length:
                self.warnings.append(
                    f"big-data value truncated: {len(data)} of {length} bytes")
            return data
        return self._cell_bytes(rel, 0, length)


def decode_hive(data: bytes) -> RegistryHive:
    """Open a hive buffer; raises HiveError on a bad header/root."""
    return RegistryHive(data)

"""Decoders for well-known AD binary attributes. Unknown values are never dropped."""
from __future__ import annotations

import struct
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any


def decode_sid(raw: bytes) -> str:
    if len(raw) < 8:
        return raw.hex()
    revision = raw[0]
    count = raw[1]
    authority = int.from_bytes(raw[2:8], "big")
    parts = [f"S-{revision}-{authority}"]
    for index in range(count):
        start = 8 + index * 4
        if start + 4 > len(raw):
            break
        parts.append(str(struct.unpack_from("<I", raw, start)[0]))
    return "-".join(parts)


def decode_guid(raw: bytes) -> str:
    if len(raw) != 16:
        return raw.hex()
    return str(uuid.UUID(bytes_le=raw))


def filetime_to_iso(value: int) -> str | None:
    if value < 0:
        return None
    try:
        moment = datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=value // 10)
    except (OverflowError, ValueError):
        return None
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


FILETIME_ATTRS = ("lastlogon", "lastlogontimestamp", "pwdlastset", "accountexpires")


def _decode_filetime(raw: bytes) -> str | None:
    if len(raw) == 8:
        return filetime_to_iso(struct.unpack("<Q", raw)[0])
    return raw.hex()


UAC_FLAGS = {
    0x0001: "RESERVED", 0x0002: "ACCOUNTDISABLE", 0x0008: "HOMEDIR_REQUIRED",
    0x0010: "LOCKOUT", 0x0020: "PASSWD_NOTREQD", 0x0040: "PASSWD_CANT_CHANGE",
    0x0080: "ENCRYPTED_TEXT_PWD_ALLOWED", 0x0100: "TEMP_DUPLICATE_ACCOUNT",
    0x0200: "NORMAL_ACCOUNT", 0x0800: "INTERDOMAIN_TRUST_ACCOUNT",
    0x1000: "WORKSTATION_TRUST_ACCOUNT", 0x2000: "SERVER_TRUST_ACCOUNT",
    0x10000: "DONT_EXPIRE_PASSWORD", 0x20000: "MNS_LOGON_ACCOUNT",
    0x40000: "SMARTCARD_REQUIRED", 0x80000: "TRUSTED_FOR_DELEGATION",
    0x100000: "NOT_DELEGATED", 0x200000: "USE_DES_KEY_ONLY",
    0x400000: "DONT_REQ_PREAUTH", 0x800000: "PASSWORD_EXPIRED",
    0x1000000: "TRUSTED_TO_AUTH_FOR_DELEGATION",
}
GROUP_TYPE_FLAGS = {
    0x00000002: "GLOBAL_GROUP", 0x00000004: "DOMAIN_LOCAL_GROUP",
    0x00000008: "LOCAL_GROUP", 0x00000020: "UNIVERSAL_GROUP",
    0x80000000: "SECURITY_ENABLED",
}


def decode_uac(value: int) -> list[str]:
    flags = [name for bit, name in UAC_FLAGS.items() if value & bit]
    return flags or ["NORMAL_ACCOUNT"]


def decode_group_type(value: int) -> list[str]:
    return [name for bit, name in GROUP_TYPE_FLAGS.items() if value & bit]


def _decode_uac(raw: bytes):
    return decode_uac(struct.unpack("<I", raw)[0]) if len(raw) == 4 else raw.hex()


def _decode_group_type(raw: bytes):
    return decode_group_type(struct.unpack("<I", raw)[0]) if len(raw) == 4 else raw.hex()


BIN_ATTRS: dict[str, Callable[[bytes], Any]] = {
    "objectsid": decode_sid,
    "objectguid": decode_guid,
    "lastlogon": _decode_filetime,
    "lastlogontimestamp": _decode_filetime,
    "pwdlastset": _decode_filetime,
    "accountexpires": _decode_filetime,
    "useraccountcontrol": _decode_uac,
    "grouptype": _decode_group_type,
}


def decode_attribute(name: str, raw: bytes | str) -> Any:
    if isinstance(raw, bytes):
        decoder = BIN_ATTRS.get(name.lower())
        return decoder(raw) if decoder else raw
    if name.lower() in BIN_ATTRS:
        try:
            return BIN_ATTRS[name.lower()](raw.encode("ascii"))
        except (UnicodeEncodeError, struct.error):
            return raw
    return raw

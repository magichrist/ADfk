"""Semantic SECURITY hive extraction (LSA policy, secrets, audit, cache).

Interprets the SECURITY hive's Policy tree: LSA domain policy
(machine/domain SID and names), audit policy (PolAdtEv categories),
per-account privileges, the LSA secret *inventory* (names, stored
value sizes and update times -- secret contents are never decoded or
exposed here), and cached-logon slot metadata. Parsing is structural
only; encrypted secret/cache blobs stay opaque.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone

from directory_extractor.decoders.binary import decode_sid, filetime_to_iso
from directory_extractor.decoders.registry_hive import RegistryKey

# Well-known privilege LUIDs (LSA initial table, low part; high part 0).
PRIVILEGE_NAMES = {
    2: "SeCreateTokenPrivilege",
    3: "SeAssignPrimaryTokenPrivilege",
    4: "SeLockMemoryPrivilege",
    5: "SeIncreaseQuotaPrivilege",
    6: "SeMachineAccountPrivilege",
    7: "SeTcbPrivilege",
    8: "SeSecurityPrivilege",
    9: "SeTakeOwnershipPrivilege",
    10: "SeLoadDriverPrivilege",
    11: "SeSystemProfilePrivilege",
    12: "SeSystemtimePrivilege",
    13: "SeProfileSingleProcessPrivilege",
    14: "SeIncBasePriorityPrivilege",
    15: "SeCreatePagefilePrivilege",
    16: "SeCreatePermanentPrivilege",
    17: "SeBackupPrivilege",
    18: "SeRestorePrivilege",
    19: "SeShutdownPrivilege",
    20: "SeDebugPrivilege",
    21: "SeAuditPrivilege",
    22: "SeSystemEnvironmentPrivilege",
    23: "SeChangeNotifyPrivilege",
    24: "SeRemoteShutdownPrivilege",
    25: "SeUndockPrivilege",
    26: "SeSyncAgentPrivilege",
    27: "SeEnableDelegationPrivilege",
    28: "SeManageVolumePrivilege",
    29: "SeImpersonatePrivilege",
    30: "SeCreateGlobalPrivilege",
}

AUDIT_CATEGORIES = [
    "System",
    "Logon",
    "Object Access",
    "Privilege Use",
    "Detailed Tracking",
    "Policy Change",
    "Account Management",
    "Directory Service Access",
    "Account Logon",
]

_AUDIT_VALUES = {
    0: "none",
    1: "success",
    2: "failure",
    3: "success+failure",
    4: "none",
}


def _values(key: RegistryKey) -> dict[str, bytes]:
    return {v.name: v.data for v in key.values}


def _unicode_string(data: bytes) -> str:
    """LSA UNICODE_STRING-shaped blob: Length u16, MaxLength u16,
    BufferOffset u32, then UTF-16LE text."""
    if len(data) < 8:
        return ""
    length = struct.unpack_from("<H", data, 0)[0]
    offset = struct.unpack_from("<I", data, 4)[0]
    if offset >= len(data):
        return ""
    raw = data[offset:offset + length] if length else data[offset:]
    return raw.decode("utf-16le", errors="replace").rstrip("\x00")


def parse_audit_policy(data: bytes) -> list[str]:
    """PolAdtEv: version, category count, data size, then one u16
    EventAuditingOptions per subcategory (MS-LSAD 2.2.4.4 values in
    category order), with per-category subcategory counts as the
    trailing u16s. Returns one summary string per category."""
    if len(data) < 12:
        return []
    _version, count, _size = struct.unpack_from("<III", data, 0)
    counts: list[int] = []
    tail = len(data) - 2 * count
    if count and tail >= 12:
        counts = [struct.unpack_from("<H", data, tail + 2 * i)[0]
                  for i in range(count)]
    values: list[int] = []
    off = 12
    while off + 2 <= len(data) and (not counts or len(values) < sum(counts)):
        values.append(struct.unpack_from("<H", data, off)[0])
        off += 2
    summaries: list[str] = []
    pos = 0
    for index in range(count):
        name = AUDIT_CATEGORIES[index] if index < len(AUDIT_CATEGORIES) \
            else f"Category {index}"
        n_sub = counts[index] if index < len(counts) else 0
        chunk = values[pos:pos + n_sub] if n_sub else []
        pos += n_sub
        rendered = ", ".join(_AUDIT_VALUES.get(v, str(v)) for v in chunk)
        summaries.append(f"{name}: {rendered}" if rendered else name)
    return summaries


def parse_privileges(data: bytes) -> list[str]:
    """Privilgs value: count u32, reserved u32, then per privilege
    LUID (u64) + attributes u32 (LSAPR_PRIVILEGE_SET layout)."""
    if len(data) < 8:
        return []
    count = struct.unpack_from("<I", data, 0)[0]
    names: list[str] = []
    for i in range(count):
        off = 8 + i * 12
        if off + 12 > len(data):
            break
        luid_low, _luid_high = struct.unpack_from("<II", data, off)
        names.append(PRIVILEGE_NAMES.get(
            luid_low, f"SE_LUID_{luid_low}"))
    return names


@dataclass
class SecretRecord:
    path: tuple[str, ...]
    name: str
    service_name: str = ""
    current_updated: str | None = None
    old_updated: str | None = None
    stored_values: list[str] = field(default_factory=list)


@dataclass
class SecurityAccount:
    path: tuple[str, ...]
    sid: str
    privileges: list[str] = field(default_factory=list)


@dataclass
class SecurityInfo:
    keys: dict[tuple[str, ...], RegistryKey]
    domain_name: str = ""
    domain_sid: str = ""
    primary_domain_name: str = ""
    audit_categories: list[str] = field(default_factory=list)
    secrets: dict[tuple[str, ...], SecretRecord] = field(default_factory=dict)
    accounts: dict[tuple[str, ...], SecurityAccount] = field(default_factory=dict)
    cache_slots: list[str] = field(default_factory=list)

    @classmethod
    def from_keys(cls, keys: list[RegistryKey]) -> "SecurityInfo | None":
        by_path = {k.path: k for k in keys}
        if ("Policy",) not in by_path:
            return None
        info = cls(keys=by_path)
        info._parse_policy()
        info._parse_accounts()
        info._parse_secrets()
        info._parse_cache()
        return info

    def _policy_value(self, name: str) -> bytes:
        key = self.keys.get(("Policy", name))
        if key is None or not key.values:
            return b""
        return key.values[0].data

    def _parse_policy(self) -> None:
        self.domain_name = _unicode_string(self._policy_value("PolAcDmN"))
        sid_data = self._policy_value("PolAcDmS")
        if sid_data:
            self.domain_sid = decode_sid(sid_data)
        self.primary_domain_name = _unicode_string(
            self._policy_value("PolPrDmN"))
        self.audit_categories = parse_audit_policy(
            self._policy_value("PolAdtEv"))

    def _parse_accounts(self) -> None:
        prefix = ("Policy", "Accounts")
        for path, key in sorted(self.keys.items()):
            if len(path) != 3 or path[:2] != prefix:
                continue
            priv_key = self.keys.get(path + ("Privilgs",))
            privileges: list[str] = []
            if priv_key is not None and priv_key.values:
                privileges = parse_privileges(priv_key.values[0].data)
            self.accounts[path] = SecurityAccount(
                path=path, sid=path[2], privileges=privileges)

    def _parse_secrets(self) -> None:
        prefix = ("Policy", "Secrets")
        for path, key in sorted(self.keys.items()):
            if len(path) != 3 or path[:2] != prefix:
                continue
            record = SecretRecord(path=path, name=path[2])
            if path[2].startswith("_SC_"):
                record.service_name = path[2][4:]
            for sub_name in ("CurrVal", "OldVal", "SuppVal", "OthVal"):
                sub = self.keys.get(path + (sub_name,))
                if sub is not None:
                    size = len(sub.values[0].data) if sub.values else 0
                    record.stored_values.append(f"{sub_name} ({size} bytes)")
            for attr, sub_name in (("current_updated", "CupdTime"),
                                   ("old_updated", "OupdTime")):
                sub = self.keys.get(path + (sub_name,))
                if sub is not None and sub.values and len(sub.values[0].data) >= 8:
                    setattr(record, attr, filetime_to_iso(
                        struct.unpack_from("<Q", sub.values[0].data)[0]))
            self.secrets[path] = record

    def _parse_cache(self) -> None:
        cache = self.keys.get(("Cache",))
        if cache is None:
            return
        for value in cache.values:
            if value.name == "NL$Control":
                continue
            nonzero = sum(1 for b in value.data if b)
            # Empty slots still carry a 2-byte header pattern; only
            # slots with real payload count as nonempty.
            state = "empty" if nonzero <= 4 else f"{nonzero} nonzero bytes"
            self.cache_slots.append(
                f"{value.name} ({len(value.data)} bytes, {state})")

"""Semantic SYSTEM hive extraction (machine, services, network, USB...).

Interprets the active control set of a SYSTEM hive into the records an
analyst actually looks for: computer identity, services and drivers,
TCP/IP interfaces, network shares, USB device history, mounted
devices, SafeBoot groups, crash-dump and pending-rename configuration,
Shimcache and BAM execution traces. Pure structure parsing over the
already-walked registry keys; unparseable records are skipped, never
fatal.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone

from directory_extractor.decoders.binary import filetime_to_iso
from directory_extractor.decoders.registry_hive import RegistryKey, decode_value

START_TYPES = {
    0: "Boot",
    1: "System",
    2: "Automatic",
    3: "Manual",
    4: "Disabled",
}


def _values(key: RegistryKey) -> dict[str, bytes]:
    return {v.name: v.data for v in key.values}


def _text(key: RegistryKey, name: str) -> str:
    data = _values(key).get(name)
    if data is None:
        return ""
    value = decode_value(key_type(key, name), data)
    return value if isinstance(value, str) else ""


def key_type(key: RegistryKey, name: str) -> int:
    for value in key.values:
        if value.name == name:
            return value.reg_type
    return 0


def _dword(key: RegistryKey, name: str) -> int | None:
    data = _values(key).get(name)
    if data is None or len(data) < 4:
        return None
    return struct.unpack_from("<I", data)[0]


def _multi(key: RegistryKey, name: str) -> list[str]:
    data = _values(key).get(name)
    if data is None:
        return []
    value = decode_value(7, data)
    return list(value) if isinstance(value, list) else []


def _epoch_iso(epoch: int) -> str | None:
    try:
        return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


@dataclass
class ServiceRecord:
    path: tuple[str, ...]
    name: str
    display_name: str = ""
    image_path: str = ""
    start: int | None = None
    service_type: int | None = None
    account: str = ""
    depends_on: list[str] = field(default_factory=list)
    group: str = ""
    description: str = ""
    is_driver: bool = False

    @property
    def start_type(self) -> str:
        return START_TYPES.get(self.start, f"Unknown ({self.start})")


@dataclass
class InterfaceRecord:
    path: tuple[str, ...]
    guid: str
    ip_address: str = ""
    subnet_mask: str = ""
    default_gateway: str = ""
    dhcp_server: str = ""
    dns_servers: list[str] = field(default_factory=list)
    dhcp_enabled: bool = False
    domain: str = ""
    lease_obtained: str | None = None
    lease_expires: str | None = None


@dataclass
class ShareRecord:
    name: str
    path: str = ""
    remark: str = ""
    fields: dict[str, str] = field(default_factory=dict)


@dataclass
class ShimcacheEntry:
    path: str
    last_modified: str | None = None
    executed: bool | None = None


@dataclass
class BamEntry:
    user_sid: str
    path: str
    last_execution: str | None = None


@dataclass
class UsbRecord:
    path: tuple[str, ...]
    device_id: str
    serial: str
    description: str = ""
    manufacturer: str = ""
    service: str = ""
    hardware_id: str = ""


def parse_shimcache(data: bytes) -> list[ShimcacheEntry]:
    """Parse Win10/11 AppCompatCache entries (``10ts``/``00ts`` records).

    Entry: signature(4) unknown(4) entry_size(4, total-12)
    path_len_bytes u16, path UTF-16LE, last-modified FILETIME,
    then trailer fields including the executed flag u32.
    Entries are chained by size with signature resync as fallback.
    """
    entries: list[ShimcacheEntry] = []
    sigs = [m.start() for m in re.finditer(rb"(?:10|00)ts", data)]
    pos = 0
    while pos < len(sigs):
        off = sigs[pos]
        if off + 14 > len(data):
            break
        entry_size = struct.unpack_from("<I", data, off + 8)[0]
        path_len = struct.unpack_from("<H", data, off + 12)[0]
        path_end = off + 14 + path_len
        if path_len == 0 or path_end + 8 > len(data):
            pos += 1
            continue
        path = data[off + 14:path_end].decode("utf-16le", errors="replace")
        modified = filetime_to_iso(struct.unpack_from("<Q", data, path_end)[0])
        executed = None
        flag_off = path_end + 8 + 12
        if flag_off + 4 <= len(data):
            executed = struct.unpack_from("<I", data, flag_off)[0] != 0
        entries.append(ShimcacheEntry(path=path, last_modified=modified,
                                      executed=executed))
        next_off = off + 12 + entry_size
        # Advance to the next signature at/after the chained offset.
        while pos < len(sigs) and sigs[pos] < next_off:
            pos += 1
    return entries


@dataclass
class SystemInfo:
    keys: dict[tuple[str, ...], RegistryKey]
    control_set: str = ""
    computer: dict = field(default_factory=dict)
    services: dict[tuple[str, ...], ServiceRecord] = field(default_factory=dict)
    interfaces: dict[tuple[str, ...], InterfaceRecord] = field(default_factory=dict)
    shares: list[ShareRecord] = field(default_factory=list)
    shimcache: list[ShimcacheEntry] = field(default_factory=list)
    bam: list[BamEntry] = field(default_factory=list)
    usb: dict[tuple[str, ...], UsbRecord] = field(default_factory=dict)
    safe_boot: dict[tuple[str, ...], list[str]] = field(default_factory=dict)
    mounted: list[str] = field(default_factory=list)

    @classmethod
    def from_keys(cls, keys: list[RegistryKey]) -> "SystemInfo | None":
        by_path = {k.path: k for k in keys}
        select = by_path.get(("Select",))
        if select is None:
            return None
        current = _dword(by_path[("Select",)], "Current") if select else None
        control_set = f"ControlSet{current:03d}" if current is not None else ""
        if not control_set or not any(
                len(p) >= 2 and p[0] == control_set for p in by_path):
            candidates = sorted({p[0] for p in by_path
                                 if p and re.fullmatch(r"ControlSet\d+", p[0])})
            if not candidates:
                return None
            control_set = candidates[0]
        info = cls(keys=by_path, control_set=control_set)
        info._parse_computer()
        info._parse_services()
        info._parse_interfaces()
        info._parse_shares()
        info._parse_usb()
        info._parse_shimcache_and_bam()
        info._parse_safeboot_and_mounted()
        return info

    def _key(self, *suffix: str) -> RegistryKey | None:
        return self.keys.get((self.control_set, *suffix))

    def _parse_computer(self) -> None:
        cs = self.control_set
        comp: dict = {"activeControlSet": cs}
        name_key = self._key("Control", "ComputerName", "ComputerName")
        if name_key is not None:
            comp["hostname"] = (_text(name_key, "ComputerName")
                                or _text(name_key, ""))
        tcpip = self._key("Services", "Tcpip", "Parameters")
        if tcpip is not None:
            for attr, names in (
                    ("domain", ("Domain", "NV Domain")),
                    ("dhcpDomain", ("DhcpDomain",)),
                    ("dnsServers", ("NameServer", "DhcpNameServer"))):
                for value_name in names:
                    text = _text(tcpip, value_name)
                    if text:
                        comp[attr] = ([s for s in re.split(r"[,\s]+", text) if s]
                                      if attr == "dnsServers" else text)
                        break
            if not comp.get("hostname"):
                comp["hostname"] = _text(tcpip, "Hostname") or _text(tcpip, "NV Hostname")
        tz = self._key("Control", "TimeZoneInformation")
        if tz is not None:
            for attr, value_name in (
                    ("timeZone", "TimeZoneKeyName"),
                    ("timeZoneBiasMinutes", "Bias"),
                    ("activeTimeBiasMinutes", "ActiveTimeBias")):
                text = _text(tz, value_name)
                number = _dword(tz, value_name)
                if text:
                    comp[attr] = text
                elif number is not None:
                    comp[attr] = number
        crash = self._key("Control", "CrashControl")
        if crash is not None:
            for attr, value_name in (
                    ("crashDumpEnabled", "CrashDumpEnabled"),
                    ("crashDumpFile", "DumpFile"),
                    ("minidumpDirectory", "MinidumpDir")):
                text = _text(crash, value_name)
                number = _dword(crash, value_name)
                if text:
                    comp[attr] = text
                elif number is not None:
                    comp[attr] = number
        windows = self._key("Control", "Windows")
        if windows is not None:
            shutdown = _values(windows).get("ShutdownTime", b"")
            if len(shutdown) >= 8:
                comp["lastShutdown"] = filetime_to_iso(
                    struct.unpack_from("<Q", shutdown)[0])
        session = self._key("Control", "Session Manager")
        if session is not None:
            renames = _multi(session, "PendingFileRenameOperations")
            if renames:
                # Values are NT device paths like "\??\C:\..."; drop
                # the "\??\" namespace prefix for readable output.
                comp["pendingFileRenames"] = [
                    r.replace("\\??\\", "") for r in renames]
            boot_execute = _multi(session, "BootExecute")
            if boot_execute:
                comp["bootExecute"] = boot_execute
        setup = self.keys.get(("Setup",))
        if setup is not None:
            for attr, value_name in (
                    ("osLoaderPath", "OsLoaderPath"),
                    ("systemPartition", "SystemPartition")):
                text = _text(setup, value_name)
                if text:
                    comp[attr] = text
        lsa = self._key("Control", "Lsa")
        if lsa is not None:
            for attr, value_names in (
                    ("authenticationPackages", ("Authentication Packages",)),
                    ("securityProviders",
                     ("Security Providers", "Security Packages")),
                    ("notificationPackages", ("Notification Packages",))):
                for value_name in value_names:
                    packages = _multi(lsa, value_name)
                    if packages:
                        comp[attr] = packages
                        break
        self.computer = {k: v for k, v in comp.items() if v not in ("", None, [])}

    def _parse_services(self) -> None:
        prefix = (self.control_set, "Services")
        for path, key in sorted(self.keys.items()):
            if len(path) != 3 or path[:2] != prefix:
                continue
            service_type = _dword(key, "Type")
            record = ServiceRecord(
                path=path, name=path[2],
                display_name=_text(key, "DisplayName"),
                image_path=_text(key, "ImagePath"),
                start=_dword(key, "Start"),
                service_type=service_type,
                account=_text(key, "ObjectName"),
                depends_on=_multi(key, "DependOnService"),
                group=_text(key, "Group"),
                description=_text(key, "Description"),
                is_driver=service_type in (1, 2))
            self.services[path] = record

    def _parse_interfaces(self) -> None:
        prefix = (self.control_set, "Services", "Tcpip", "Parameters", "Interfaces")
        for path, key in sorted(self.keys.items()):
            if len(path) != 6 or path[:5] != prefix:
                continue
            def text_of(*names: str) -> str:
                for n in names:
                    value = _text(key, n)
                    if value:
                        return value
                return ""
            dns_raw = text_of("NameServer")
            lease_start = _dword(key, "LeaseObtainedTime")
            lease_end = _dword(key, "LeaseTerminatesTime")
            self.interfaces[path] = InterfaceRecord(
                path=path, guid=path[5],
                ip_address=text_of("DhcpIPAddress", "IPAddress"),
                subnet_mask=text_of("DhcpSubnetMask", "SubnetMask"),
                default_gateway=text_of("DhcpDefaultGateway", "DefaultGateway"),
                dhcp_server=text_of("DhcpServer"),
                dns_servers=[s for s in re.split(r"[,\s]+", dns_raw) if s],
                dhcp_enabled=bool(_dword(key, "EnableDHCP")),
                domain=text_of("Domain", "DhcpDomain"),
                lease_obtained=_epoch_iso(lease_start) if lease_start else None,
                lease_expires=_epoch_iso(lease_end) if lease_end else None)

    def _parse_shares(self) -> None:
        shares_key = self._key("Services", "LanmanServer", "Shares")
        if shares_key is None:
            return
        for value in shares_key.values:
            fields: dict[str, str] = {}
            decoded = decode_value(7, value.data)
            for line in decoded if isinstance(decoded, list) else []:
                if "=" in line:
                    k, _, v = line.partition("=")
                    fields[k] = v
            self.shares.append(ShareRecord(
                name=value.name, path=fields.get("Path", ""),
                remark=fields.get("Remark", ""), fields=fields))

    def _parse_usb(self) -> None:
        for root_name in ("USB", "USBSTOR"):
            prefix = (self.control_set, "Enum", root_name)
            for path, key in sorted(self.keys.items()):
                if len(path) != 5 or path[:3] != prefix:
                    continue
                hardware = _multi(key, "HardwareID")
                self.usb[path] = UsbRecord(
                    path=path, device_id=path[3], serial=path[4],
                    description=_text(key, "DeviceDesc") or _text(key, "FriendlyName"),
                    manufacturer=_text(key, "Mfg"),
                    service=_text(key, "Service"),
                    hardware_id=hardware[0] if hardware else "")

    def _parse_shimcache_and_bam(self) -> None:
        session = self._key("Control", "Session Manager")
        appcompat = self._key("Control", "Session Manager", "AppCompatCache")
        cache_data = b""
        if appcompat is not None:
            cache_data = _values(appcompat).get("AppCompatCache", b"")
            if not cache_data and appcompat.values:
                cache_data = appcompat.values[0].data
        if cache_data:
            self.shimcache = parse_shimcache(cache_data)
        bam_root = (self.control_set, "Services", "bam", "State",
                    "UserSettings")
        for path, key in sorted(self.keys.items()):
            if len(path) != 6 or path[:5] != bam_root:
                continue
            for value in key.values:
                if value.name in ("Version", "SequenceNumber"):
                    continue
                if len(value.data) < 8:
                    continue
                self.bam.append(BamEntry(
                    user_sid=path[5], path=value.name,
                    last_execution=filetime_to_iso(
                        struct.unpack_from("<Q", value.data)[0])))

    def _parse_safeboot_and_mounted(self) -> None:
        safe_boot = (self.control_set, "Control", "SafeBoot")
        for path, key in sorted(self.keys.items()):
            if len(path) == 4 and path[:3] == safe_boot:
                services = sorted(
                    q[4] for q in self.keys
                    if len(q) == 5 and q[:4] == path)
                self.safe_boot[path] = services
        mounted_key = self.keys.get(("MountedDevices",))
        if mounted_key is not None:
            for value in mounted_key.values:
                decoded = decode_value(value.reg_type, value.data)
                if isinstance(decoded, str) and decoded.strip("\x00"):
                    summary = decoded.rstrip("\x00")
                else:
                    preview = ",".join(f"{b:02x}" for b in value.data[:16])
                    summary = f"hex:{preview} ({len(value.data)} bytes)"
                self.mounted.append(f"{value.name} = {summary}")

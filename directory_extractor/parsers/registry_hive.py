"""Windows registry hive importer (SAM / SYSTEM / SECURITY / any ``regf``).

Every registry key becomes one ``DirectoryObject`` whose ``dn`` is the
hive-relative key path prefixed with the source file name (e.g.
``sam\\SAM\\Domains\\Account\\Users\\000001F4``), so dumping several
hives together never mixes up identical paths from different files.
Registry values become attributes (the unnamed default value is ``@``);
raw bytes are always preserved in ``raw`` and a decoded view (string,
integer, string list, ...) is provided alongside. A synthetic
``last_write_time`` attribute is added when the key carries a timestamp.

The hive is opened read-only and never modified; transaction logs are
not applied. When the hive is a SAM database, user/group keys are also
interpreted semantically (``local_user``/``local_group`` objects with
username, RID, SID, flags and timestamps); LM/NTLM hashes are decrypted
when a SYSTEM hive is supplied alongside (explicitly in the same
invocation, or auto-detected next to the SAM file) -- see
``decoders/sam.py``. SYSTEM hives get machine/service/network/USB/
execution-trace semantics (``decoders/system_info.py``) and SECURITY
hives get LSA policy/audit/privilege/secret-inventory semantics
(``decoders/security_info.py``); LSA secret *contents* are never
decoded or exported, only inventoried by name and size.
"""
from __future__ import annotations

import struct
from collections.abc import Iterator
from pathlib import Path

from directory_extractor.core.detection import DetectionResult, detect_source
from directory_extractor.core.metadata import source_ref
from directory_extractor.core.models import (
    AttributeValue,
    DirectoryObject,
    ParseIssue,
    Relationship,
    Source,
)
from directory_extractor.decoders.binary import filetime_to_iso
from directory_extractor.decoders.registry_hive import (
    HiveError,
    RegistryHive,
    RegistryKey,
    decode_value,
)
from directory_extractor.decoders.sam import (
    SamDatabase,
    SamError,
    describe_group_c,
    describe_rxact,
    describe_supplemental_credentials,
    describe_user_f,
    describe_user_v,
    load_bootkey_for_siblings,
)
from directory_extractor.decoders.security_info import SecurityInfo
from directory_extractor.decoders.system_info import SystemInfo

_TEXT_TYPES = frozenset({1, 2, 6, 7})  # SZ / EXPAND_SZ / LINK / MULTI_SZ


def _attribute(name: str, reg_type: int, data: bytes) -> AttributeValue:
    return AttributeValue(
        name=name,
        raw=[data],
        decoded=[decode_value(reg_type, data)],
        binary=reg_type not in _TEXT_TYPES and reg_type not in (4, 5, 11),
    )


def _semantic(name: str, value) -> AttributeValue:
    return AttributeValue(name=name, raw=[value], decoded=[value], binary=False)


def _looks_like_text(data: bytes) -> bool:
    """Binary whose bytes are really printable text (ASCII or UTF-16LE)."""
    if not data:
        return False
    if all(32 <= b < 127 or b in (9, 10, 13) for b in data):
        return True
    if len(data) >= 4 and len(data) % 2 == 0:
        try:
            text = data.decode("utf-16le")
        except UnicodeDecodeError:
            return False
        return any(c.isalnum() for c in text) and all(
            c.isprintable() or c in "\t\r\n" for c in text)
    return False


def _value_is_readable(reg_type: int, data: bytes) -> bool:
    """One registry value carries human/config-readable content."""
    decoded = decode_value(reg_type, data)
    if isinstance(decoded, str):
        return bool(decoded.strip())
    if isinstance(decoded, list):
        return any(isinstance(v, str) and v.strip() for v in decoded)
    if isinstance(decoded, int):
        return True
    return _looks_like_text(data)


def _add_semantics(attributes: dict, mapping: dict) -> None:
    for name, value in mapping.items():
        if value is None or value == "" or value == []:
            continue
        attributes[name] = _semantic(name, value)


_USERS_KEY = ("SAM", "Domains", "Account", "Users")


class RegistryHiveExtractor:
    name = "registry_hive"
    version = "1.0.0"

    def __init__(self):
        self._bootkey_cache: dict[str, bytes | None] = {}

    def _resolve_bootkey(self, path: Path, options: dict) -> bytes | None:
        """Bootkey from an explicitly supplied SYSTEM hive, else a sibling.

        Explicit siblings come from the CLI's ``sibling_sources`` option
        (every input file of the current invocation); when none of them
        is a SYSTEM hive, ``regf`` files sitting next to the SAM file
        are probed too, so ``dex.py sam`` inside a SAM-Files folder
        still decrypts hashes.
        """
        cache_key = str(path)
        if cache_key in self._bootkey_cache:
            return self._bootkey_cache[cache_key]
        candidates = list(options.get("sibling_sources") or [])
        bootkey = load_bootkey_for_siblings(candidates, exclude=path)
        if bootkey is None and path.parent.is_dir():
            neighbours = sorted(
                (p for p in path.parent.iterdir() if p.is_file()),
                key=lambda p: p.name)
            bootkey = load_bootkey_for_siblings(neighbours, exclude=path)
        self._bootkey_cache[cache_key] = bootkey
        return bootkey

    def detect(self, source: Source) -> DetectionResult:
        return detect_source(Path(source))

    def validate(self, source: Source) -> list[ParseIssue]:
        path = Path(source)
        try:
            data = path.read_bytes()
        except OSError as exc:
            return [ParseIssue("error", "invalid_registry_hive",
                               f"unreadable hive: {exc}")]
        if data[:4] != b"regf":
            return [ParseIssue("error", "invalid_registry_hive",
                               "not a registry hive (missing regf signature)")]
        try:
            RegistryHive(data)
        except HiveError as exc:
            return [ParseIssue("error", "invalid_registry_hive", str(exc))]
        # Full structural walk + value decoding happens in extract();
        # here we only confirm the header and root key are readable so
        # the pipeline can short-circuit on obviously wrong input without
        # reading the hive twice.
        return []

    def extract(self, source: Source, options: dict) -> Iterator[DirectoryObject]:
        path = Path(source)
        options = options if isinstance(options, dict) else {}
        hive = RegistryHive(path.read_bytes())
        ref = source_ref(path, "registry_hive", options.get("artifact_time"))
        label = path.name
        keys = list(hive.walk(collect_values=True))
        sam_db = None
        if any(k.path == _USERS_KEY for k in keys):
            try:
                bootkey = self._resolve_bootkey(path, options)
                sam_db = SamDatabase.open(hive, bootkey)
            except SamError:
                sam_db = None
        system_info = SystemInfo.from_keys(keys)
        security_info = SecurityInfo.from_keys(keys)
        for key in keys:
            yield self._key_object(key, label, ref, sam_db,
                                   system_info, security_info)
        yield from self._synthetic_objects(label, ref, system_info)

    def _synthetic_objects(self, label: str, ref,
                           system_info: SystemInfo | None):
        """Share/Shimcache/BAM records that are values, not keys."""
        if system_info is None:
            return
        cs = system_info.control_set

        def dn_of(*segments: str) -> str:
            return label + "\\" + "\\".join(segments)

        shares_dn = dn_of(cs, "Services", "LanmanServer", "Shares")
        for share in system_info.shares:
            attributes: dict[str, AttributeValue] = {}
            _add_semantics(attributes, {
                "shareName": share.name, "path": share.path,
                "remark": share.remark})
            for field_name, field_value in share.fields.items():
                if field_name.lower() not in {k.lower() for k in attributes}:
                    _add_semantics(attributes, {field_name: field_value})
            yield DirectoryObject(
                dn=f"{shares_dn}\\{share.name}",
                object_classes=["registryKey"], attributes=attributes,
                source=ref, object_type="network_share")

        shim_dn = dn_of(cs, "Control", "Session Manager", "AppCompatCache")
        for index, entry in enumerate(system_info.shimcache):
            attributes = {}
            _add_semantics(attributes, {
                "executablePath": entry.path,
                "lastModified": entry.last_modified,
                "executed": entry.executed})
            yield DirectoryObject(
                dn=f"{shim_dn}\\{index:04d}",
                object_classes=["registryKey"], attributes=attributes,
                source=ref, object_type="shimcache_entry")

        bam_base = dn_of(cs, "Services", "bam", "State", "UserSettings")
        counters: dict[str, int] = {}
        for entry in system_info.bam:
            index = counters.get(entry.user_sid, 0)
            counters[entry.user_sid] = index + 1
            attributes = {}
            _add_semantics(attributes, {
                "executablePath": entry.path,
                "userSid": entry.user_sid,
                "lastExecution": entry.last_execution})
            yield DirectoryObject(
                dn=f"{bam_base}\\{entry.user_sid}\\{index:04d}",
                object_classes=["registryKey"], attributes=attributes,
                source=ref, object_type="bam_entry")

    def _key_object(self, key: RegistryKey, label: str, ref,
                    sam_db: SamDatabase | None = None,
                    system_info: SystemInfo | None = None,
                    security_info: SecurityInfo | None = None) -> DirectoryObject:
        dn = label if not key.path else label + "\\" + "\\".join(key.path)
        attributes: dict[str, AttributeValue] = {}
        object_type = "registry_key"
        object_sid = None
        relationships: list[Relationship] = []
        user = sam_db.users.get(key.path) if sam_db else None
        group = sam_db.groups.get(key.path) if sam_db else None
        if user is not None:
            object_type = "local_user"
            object_sid = user.sid or None
            attributes["sAMAccountName"] = _semantic(
                "sAMAccountName", user.username)
            attributes["rid"] = _semantic("rid", user.rid)
            if user.lm_hash is not None:
                attributes["lmHash"] = _semantic("lmHash", user.lm_hash)
            if user.nt_hash is not None:
                attributes["ntHash"] = _semantic("ntHash", user.nt_hash)
            attributes["hashStatus"] = _semantic("hashStatus", user.hash_status)
            if user.full_name:
                attributes["fullName"] = _semantic("fullName", user.full_name)
            if user.comment:
                attributes["comment"] = _semantic("comment", user.comment)
            if user.user_comment:
                attributes["userComment"] = _semantic(
                    "userComment", user.user_comment)
            attributes["disabled"] = _semantic("disabled", user.disabled)
            attributes["autoLocked"] = _semantic("autoLocked", user.auto_locked)
            if user.account_flags:
                attributes["accountFlags"] = _semantic(
                    "accountFlags", list(user.account_flags))
            attributes["isAdministrator"] = _semantic(
                "isAdministrator", user.is_administrator)
            attributes["invalidPasswordCount"] = _semantic(
                "invalidPasswordCount", user.invalid_password_count)
            attributes["logonCount"] = _semantic("logonCount", user.logon_count)
            if user.last_logon:
                attributes["lastLogon"] = _semantic("lastLogon", user.last_logon)
            if user.password_last_set:
                attributes["passwordLastSet"] = _semantic(
                    "passwordLastSet", user.password_last_set)
            if user.account_expires:
                attributes["accountExpires"] = _semantic(
                    "accountExpires", user.account_expires)
            if user.member_of:
                attributes["memberOf"] = _semantic("memberOf", list(user.member_of))
                relationships = [
                    Relationship(source=dn, kind="MemberOf", target=target)
                    for target in user.member_of]
        elif group is not None:
            object_type = "local_group"
            object_sid = group.sid or None
            attributes["sAMAccountName"] = _semantic("sAMAccountName", group.name)
            attributes["rid"] = _semantic("rid", group.rid)
            attributes["memberCount"] = _semantic(
                "memberCount", len(group.members))
            if group.members:
                attributes["members"] = _semantic("members", list(group.members))
        suppress_raw = False
        if sam_db is not None and key.path == ("SAM", "Domains", "Account") \
                and sam_db.policy:
            object_type = "domain_policy"
            _add_semantics(attributes, sam_db.policy)
            _add_semantics(attributes, {
                "domainSid": sam_db.domain_sid or None})
        if system_info is not None:
            cs = system_info.control_set
            service = system_info.services.get(key.path)
            interface = system_info.interfaces.get(key.path)
            usb = system_info.usb.get(key.path)
            if service is not None:
                object_type = "driver" if service.is_driver else "windows_service"
                _add_semantics(attributes, {
                    "serviceName": service.name,
                    "displayName": service.display_name,
                    "imagePath": service.image_path,
                    "startType": service.start_type,
                    "startValue": service.start,
                    "serviceAccount": service.account,
                    "dependsOn": service.depends_on,
                    "serviceGroup": service.group,
                    "description": service.description,
                    "serviceTypeValue": service.service_type,
                })
            elif interface is not None:
                object_type = "network_interface"
                _add_semantics(attributes, {
                    "interfaceGuid": interface.guid,
                    "ipAddress": interface.ip_address,
                    "subnetMask": interface.subnet_mask,
                    "defaultGateway": interface.default_gateway,
                    "dhcpServer": interface.dhcp_server,
                    "dnsServers": interface.dns_servers,
                    "dhcpEnabled": interface.dhcp_enabled,
                    "domain": interface.domain,
                    "leaseObtained": interface.lease_obtained,
                    "leaseExpires": interface.lease_expires,
                })
            elif usb is not None:
                object_type = "usb_device"
                _add_semantics(attributes, {
                    "deviceId": usb.device_id,
                    "serialNumber": usb.serial,
                    "deviceDescription": usb.description,
                    "manufacturer": usb.manufacturer,
                    "service": usb.service,
                    "hardwareId": usb.hardware_id,
                })
            elif key.path == (cs, "Control", "ComputerName", "ComputerName"):
                object_type = "computer"
                _add_semantics(attributes, dict(system_info.computer))
            elif key.path == (cs, "Control", "Lsa"):
                object_type = "lsa_config"
                _add_semantics(attributes, {
                    "authenticationPackages":
                        system_info.computer.get("authenticationPackages"),
                    "securityProviders":
                        system_info.computer.get("securityProviders"),
                    "notificationPackages":
                        system_info.computer.get("notificationPackages"),
                })
            elif key.path in system_info.safe_boot:
                object_type = "safeboot_group"
                group_services = system_info.safe_boot[key.path]
                _add_semantics(attributes, {
                    "safeBootGroup": key.path[-1],
                    "services": group_services,
                    "serviceCount": len(group_services),
                })
            elif key.path == ("MountedDevices",):
                object_type = "mounted_devices"
                _add_semantics(attributes, {
                    "mountedDevices": system_info.mounted})
        if security_info is not None:
            secret = security_info.secrets.get(key.path)
            account = security_info.accounts.get(key.path)
            if key.path == ("Policy",):
                object_type = "lsa_policy"
                _add_semantics(attributes, {
                    "domainName": security_info.domain_name,
                    "domainSid": security_info.domain_sid,
                    "primaryDomainName": security_info.primary_domain_name,
                    "auditCategories": security_info.audit_categories,
                })
            elif secret is not None:
                object_type = "lsa_secret"
                suppress_raw = True
                _add_semantics(attributes, {
                    "secretName": secret.name,
                    "serviceName": secret.service_name or None,
                    "storedValues": secret.stored_values,
                    "currentUpdated": secret.current_updated,
                    "oldUpdated": secret.old_updated,
                })
            elif account is not None:
                object_type = "security_account"
                object_sid = account.sid or None
                _add_semantics(attributes, {
                    "accountSid": account.sid,
                    "privileges": account.privileges,
                    "privilegeCount": len(account.privileges),
                })
            elif key.path == ("Cache",):
                object_type = "cached_logons"
                nonempty = sum(
                    1 for slot in security_info.cache_slots
                    if "nonzero" in slot)
                _add_semantics(attributes, {
                    "cacheSlots": security_info.cache_slots,
                    "nonEmptySlots": nonempty,
                })
            elif len(key.path) == 4 and key.path[:2] == ("Policy", "Secrets") \
                    and key.path[3] in ("CurrVal", "OldVal", "SuppVal",
                                        "OthVal", "SecDesc") \
                    and key.path[:3] in security_info.secrets:
                # Encrypted LSA secret material: inventory only, the
                # stored bytes are never exported (SYSVOL cpassword
                # precedent).
                suppress_raw = True
                _add_semantics(attributes, {
                    "secretName": key.path[2],
                    "valueName": key.path[3],
                    "sizeBytes": len(key.values[0].data) if key.values else 0,
                })
        readable = not key.values
        for value in sorted(key.values, key=lambda v: v.name.casefold()):
            if _value_is_readable(value.reg_type, value.data):
                readable = True
            if suppress_raw:
                continue
            attr_name = value.name or "@"
            attribute = _attribute(attr_name, value.reg_type, value.data)
            existing = attributes.get(attr_name)
            if existing is None:
                attributes[attr_name] = attribute
            else:  # duplicate value name: merge, never drop a value
                existing.raw.extend(attribute.raw)
                existing.decoded.extend(attribute.decoded)
                existing.binary = existing.binary or attribute.binary
        if user is not None or group is not None:
            # F/V/C/SupplementalCredentials are structures, not arbitrary
            # blobs: replace the byte-preview decoded form with field
            # summaries. Raw bytes remain in raw_attributes/JSON.
            values = {v.name: v.data for v in key.values}
            for value_name, describe in (
                    ("F", describe_user_f),
                    ("V", describe_user_v),
                    ("C", describe_group_c),
                    ("SupplementalCredentials",
                     describe_supplemental_credentials)):
                attr = attributes.get(value_name)
                raw = values.get(value_name)
                if attr is not None and raw is not None:
                    try:
                        attr.decoded = describe(raw)
                    except Exception:  # never lose the account over a blob
                        pass
        if sam_db is not None and object_type == "domain_policy":
            f_attr = attributes.get("F")
            if f_attr is not None and sam_db.policy:
                f_attr.decoded = [
                    f"{name}: {value}"
                    for name, value in sam_db.policy.items()]
            v_attr = attributes.get("V")
            if v_attr is not None and sam_db.domain_sid:
                v_attr.decoded = [f"Domain SID: {sam_db.domain_sid}"]
        if key.path and key.path[-1] == "RXACT":
            attr = attributes.get("@")
            if attr is not None and attr.raw:
                attr.decoded = describe_rxact(attr.raw[0])
        if key.timestamp:
            iso = filetime_to_iso(key.timestamp)
            if iso is not None:
                attributes["last_write_time"] = AttributeValue(
                    name="last_write_time",
                    raw=[struct.pack("<Q", key.timestamp)],
                    decoded=[iso],
                    binary=False,
                )
        if object_type == "registry_key":
            # Generic registry keys are split Readable (intel-bearing
            # values) vs Malformed (binary/empty junk only) for the
            # visual tree; containers with no values count as Readable.
            known_binary = key.path and key.path[-1] == "RXACT"
            attributes["readability"] = _semantic(
                "readability",
                "Readable" if readable or known_binary else "Malformed")
        return DirectoryObject(
            dn=dn,
            object_classes=["registryKey"],
            attributes=attributes,
            source=ref,
            object_type=object_type,
            object_sid=object_sid,
            relationships=relationships,
            raw_offset=key.offset,
        )

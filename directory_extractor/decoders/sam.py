"""Semantic SAM database extraction (users/groups + decrypted hashes).

Parses the SAM hive structures (DOMAIN_ACCOUNT_F ``Key0`` syskey blob,
USER_ACCOUNT_F/V records, group ``C`` records) and, when a SYSTEM hive
bootkey is supplied, decrypts LM/NTLM password hashes exactly as
offline SAM dumpers do (MS-SAMR 2.2.11.1.1): bootkey is descrambled
from the SYSTEM ``Control\\Lsa`` key classes, used to unwrap the
per-domain syskey from the SAM ``F`` value (rev-1 RC4/MD5 or rev-2
AES), which then unwraps each user's hash blob (rev-1 RC4+DES or
rev-2 AES+DES), finishing with the RID-derived DES unwrap.

Crypto primitives live in :mod:`directory_extractor.decoders.sam_crypto`
(pure stdlib). When no bootkey is available the user records are still
extracted (names, RIDs, flags, timestamps) with ``hash_status``
explaining that the SYSTEM hive is required to decrypt hashes.
"""
from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

from directory_extractor.decoders.binary import decode_sid, filetime_to_iso
from directory_extractor.decoders.registry_hive import (
    HiveError,
    RegistryHive,
    RegistryKey,
)
from directory_extractor.decoders.sam_crypto import (
    aes_cbc_decrypt,
    rc4,
    sam_des_unwrap,
)

EMPTY_LM_HASH = "aad3b435b51404eeaad3b435b51404ee"
EMPTY_NT_HASH = "31d6cfe0d16ae931b73c59d7e0c089c0"

_BOOTKEY_TRANSFORM = [8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7]
_QWERTY = b"!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\x00"
_DIGITS = b"0123456789012345678901234567890123456789\x00"
_LM_CONSTANT = b"LMPASSWORD\x00"
_NT_CONSTANT = b"NTPASSWORD\x00"
_DOMAIN_F_KEY0_OFFSET = 104  # DOMAIN_ACCOUNT_F fields before Key0

_USERS_PATH = ("SAM", "Domains", "Account", "Users")
_GROUPS_PATH = ("SAM", "Domains", "Account", "Groups")
_ALIASES_PATH = ("SAM", "Domains", "Builtin", "Aliases")


class SamError(ValueError):
    """SAM/SYSTEM material could not be interpreted (wrong/missing hive)."""


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0] if off + 4 <= len(data) else 0


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0] if off + 2 <= len(data) else 0


def _values_by_name(key: RegistryKey) -> dict[str, bytes]:
    return {v.name: v.data for v in key.values}


def _dword_value(key: RegistryKey, name: str) -> int | None:
    data = _values_by_name(key).get(name)
    if data is None or len(data) < 4:
        return None
    return struct.unpack_from("<I", data)[0]


def bootkey_from_system_hive(hive: RegistryHive) -> bytes:
    """Derive the bootkey from a SYSTEM hive (Select\\Current + LSA classes)."""
    # Only Select and the Control\\Lsa keys are retained; walking a
    # SYSTEM hive otherwise materializes every key/value just to
    # discard them (values are still decoded transiently per key).
    keys: dict[tuple[str, ...], RegistryKey] = {}
    for key in hive.walk(collect_values=True):
        if key.path == ("Select",) or (
                len(key.path) == 4 and key.path[1:3] == ("Control", "Lsa")):
            keys[key.path] = key
    select = keys.get(("Select",))
    if select is None:
        raise SamError("not a SYSTEM hive (no Select key)")
    current = _dword_value(select, "Current")
    if current is None:
        raise SamError("SYSTEM Select\\Current value missing")
    control_set = f"ControlSet{current:03d}"
    hex_text = ""
    for names in (("JD", "Skew1", "GBG", "Data"),
                  ("JD", "Skew1", "OldVal", "Query")):
        found = [keys.get((control_set, "Control", "Lsa", n)) for n in names]
        if all(k is not None and k.key_class for k in found):
            for key in found:
                text = key.key_class[:16].decode("utf-16-le", errors="replace")
                hex_text += "".join(c for c in text if c in "0123456789abcdefABCDEF")
            break
    if len(hex_text) != 32:
        raise SamError(f"LSA bootkey classes unusable ({len(hex_text)} hex chars)")
    scrambled = bytes.fromhex(hex_text)
    return bytes(scrambled[i] for i in _BOOTKEY_TRANSFORM)


def hashed_bootkey_from_sam(sam_keys: dict[tuple[str, ...], RegistryKey],
                            bootkey: bytes) -> bytes:
    """Unwrap the per-domain syskey (hashed bootkey) from DOMAIN_ACCOUNT_F."""
    account = sam_keys.get(("SAM", "Domains", "Account"))
    if account is None:
        raise SamError("not a SAM hive (no SAM\\Domains\\Account key)")
    f_data = _values_by_name(account).get("F", b"")
    key0 = f_data[_DOMAIN_F_KEY0_OFFSET:]
    if not key0:
        raise SamError("DOMAIN_ACCOUNT_F too short for Key0")
    if key0[0] == 1:  # rev-1: RC4 + MD5 checksum
        if len(key0) < 56:
            raise SamError("rev-1 SAM_KEY_DATA truncated")
        salt, enc_key, checksum = key0[8:24], key0[24:40], key0[40:56]
        rc4_key = hashlib.md5(salt + _QWERTY + bootkey + _DIGITS).digest()
        hashed = rc4(rc4_key, enc_key + checksum)
        expected = hashlib.md5(hashed[:16] + _DIGITS + hashed[:16] + _QWERTY).digest()
        if expected != hashed[16:32]:
            raise SamError(
                "syskey checksum failed (wrong SYSTEM hive or startup password)")
        return hashed[:16]
    if key0[0] == 2:  # rev-2: AES-128-CBC
        if len(key0) < 32:
            raise SamError("rev-2 SAM_KEY_DATA_AES truncated")
        _checksum_len, data_len = struct.unpack_from("<II", key0, 8)
        salt = key0[16:32]
        enc = key0[32:32 + data_len]
        plain = aes_cbc_decrypt(bootkey[:16], salt, enc)
        return plain[:16]
    raise SamError(f"unknown SAM Key0 revision {key0[0]}")


def decrypt_hash(rid: int, blob: bytes, hashed_bootkey: bytes,
                 constant: bytes) -> bytes | None:
    """Decrypt one LM/NT hash blob; None when the blob stores no hash."""
    if len(blob) < 4:
        return None
    revision = _u16(blob, 2)
    if revision == 1 or (len(blob) == 20 and revision != 2):
        enc = blob[4:20]
        if len(enc) != 16:
            return None
        rc4_key = hashlib.md5(
            hashed_bootkey[:16] + struct.pack("<I", rid) + constant).digest()
        return sam_des_unwrap(rid, rc4(rc4_key, enc))
    # rev-2 (AES): header PekID/Revision/DataOffset(8) + Salt(16) + data
    if len(blob) <= 24:
        return None
    salt, enc = blob[8:24], blob[24:]
    plain = aes_cbc_decrypt(hashed_bootkey[:16], salt, enc)[:16]
    return sam_des_unwrap(rid, plain)


def parse_user_v(data: bytes) -> dict:
    """USER_ACCOUNT_V header fields + the Data area they index into."""
    if len(data) < 204:
        raise SamError("USER_ACCOUNT_V record too short")
    def text(off_field: int, len_field: int) -> str:
        off, length = _u32(data, off_field), _u32(data, len_field)
        raw = data[204 + off:204 + off + length] if off and length else b""
        return raw.decode("utf-16le", errors="replace")
    return {
        "name": text(12, 16),
        "full_name": text(24, 28),
        "comment": text(36, 40),
        "user_comment": text(48, 52),
        "home_directory": text(72, 76),
        "home_directory_connect": text(84, 88),
        "script_path": text(96, 100),
        "profile_path": text(108, 112),
        "workstations": text(120, 124),
        "hours_allowed": text(132, 136),
        "lm_offset": _u32(data, 156), "lm_length": _u32(data, 160),
        "nt_offset": _u32(data, 168), "nt_length": _u32(data, 172),
        "data": data[204:],
    }


def _iso_text(iso: str | None) -> str:
    return iso.replace("T", " ").replace("Z", " UTC") if iso else "(unset)"


def describe_user_f(data: bytes) -> list[str]:
    """Human-readable lines for a USER_ACCOUNT_F blob."""
    try:
        account = parse_user_f(data)
    except SamError as exc:
        return [f"Unparseable USER_ACCOUNT_F ({exc})"]
    lines: list[str] = []
    for label, key in (("Last logon", "last_logon"),
                       ("Password last set", "password_last_set")):
        raw = account.get(key) or 0
        lines.append(f"{label}: "
                     + ("(never)" if raw == 0
                        else _iso_text(filetime_to_iso(raw))))
    expires = account.get("account_expires") or 0
    lines.append("Account expires: "
                 + ("never" if expires in (0, 0x7FFFFFFFFFFFFFFF)
                    else _iso_text(filetime_to_iso(expires))))
    lines.append("Account flags: "
                 + (", ".join(account["account_flags"]) or "(none)"))
    lines.append(f"Logon count: {account['logon_count']}")
    lines.append(f"Invalid password count: {account['invalid_password_count']}")
    return lines


def describe_user_v(data: bytes) -> list[str]:
    """Human-readable lines for a USER_ACCOUNT_V blob."""
    try:
        account = parse_user_v(data)
    except SamError as exc:
        return [f"Unparseable USER_ACCOUNT_V ({exc})"]
    lines: list[str] = []
    for label, key in (("Account name", "name"),
                       ("Full name", "full_name"),
                       ("Comment", "comment"),
                       ("User comment", "user_comment"),
                       ("Home directory", "home_directory"),
                       ("Home drive", "home_directory_connect"),
                       ("Logon script", "script_path"),
                       ("Profile path", "profile_path"),
                       ("Workstations", "workstations"),
                       ("Logon hours", "hours_allowed")):
        text = str(account.get(key) or "").rstrip("\x00").strip()
        if text:
            lines.append(f"{label}: {text}")
    for label, key in (("LM", "lm_length"), ("NT", "nt_length")):
        length = int(account.get(key) or 0)
        if length:
            style = "old-style" if length in (20,) else "new-style (AES)"
            lines.append(f"{label} hash blob: {length} bytes, {style}")
    lines.append(f"Credential data area: {len(account['data'])} bytes")
    return lines


def describe_rxact(data: bytes) -> list[str]:
    """Describe an RXACT registry transaction-log value.

    RXACT keys hold undo/redo information Windows uses while editing a
    hive. The field layout is not publicly documented, so only the
    version marker and raw u32 fields are reported.
    """
    lines = [
        "Windows registry transaction (RXACT) metadata",
        "Stores undo/redo information for edits to this hive; "
        "field layout is undocumented.",
    ]
    words = [_u32(data, off) for off in range(0, len(data) - 3, 4)]
    if words:
        lines.append(f"Version marker: {words[0]}")
        lines.append("Raw fields: "
                     + ", ".join(str(word) for word in words))
    else:
        lines.append(f"Raw blob: {len(data)} bytes")
    return lines


def describe_supplemental_credentials(data: bytes) -> list[str]:
    """Describe a protected SupplementalCredentials blob safely.

    The contents are encrypted with LSA keys and cannot be decoded from
    the SAM hive alone. Report size, header shape and any readable UTF-16
    labels without exposing or guessing at the encrypted bytes.
    """
    if not data:
        return ["Supplemental credentials: none"]
    lines = [f"Protected blob: {len(data)} bytes"]
    if len(data) >= 16:
        a, b, c = struct.unpack_from("<HHI", data, 8)
        lines.append(f"Header (raw values): {a}, {b}, {c}")
    labels: list[str] = []
    for match in _SUPPLEMENTAL_LABEL_RE.finditer(data):
        try:
            label = match.group().decode("utf-16le", errors="replace").strip()
        except Exception:
            continue
        if label and label not in labels:
            labels.append(label)
    if labels:
        lines.append("Embedded labels: " + ", ".join(labels[:8]))
    else:
        lines.append("Contents: encrypted (needs LSA keys); no readable labels")
    return lines


_SUPPLEMENTAL_LABEL_RE = re.compile(rb"(?:[ -~]\x00){4,}")


_ACCOUNT_FLAG_BITS = (
    (0x0001, "disabled"),
    (0x0002, "homeDirectoryRequired"),
    (0x0020, "passwordNotRequired"),
    (0x0040, "passwordCantChange"),
    (0x0200, "normalAccount"),
    (0x0400, "autoLocked"),
    (0x0800, "mnsLogonAccount"),
)

_PASSWORD_PROPERTY_BITS = (
    (0x00000001, "complexPasswords"),
    (0x00000002, "noAnonymousPasswordChange"),
    (0x00000004, "noClearPasswordChange"),
    (0x00000008, "lockoutAdministrators"),
    (0x00000010, "storeCleartextPasswords"),
)

_SERVER_ROLES = {
    0: "Primary domain controller",
    1: "Backup domain controller",
    2: "Workstation",
    3: "Member server",
}


def _duration_days(raw: int) -> float | None:
    if raw == 0:
        return None
    return abs(raw) / (86400 * 10_000_000)


def parse_domain_f_policy(data: bytes) -> dict:
    """DOMAIN_ACCOUNT_F local password/lockout policy fields."""
    if len(data) < 104:
        return {}
    def qword(off: int) -> int:
        return struct.unpack_from("<q", data, off)[0]
    properties = _u32(data, 76)
    policy: dict = {
        "creationTime": filetime_to_iso(qword(8) & 0xFFFFFFFFFFFFFFFF),
        "nextRid": _u32(data, 72),
        "passwordProperties": [
            name for bit, name in _PASSWORD_PROPERTY_BITS if properties & bit],
        "passwordPropertiesValue": properties,
        "minPasswordLength": _u16(data, 80),
        "passwordHistoryLength": _u16(data, 82),
        "lockoutThreshold": _u16(data, 84),
        "lockoutDurationMinutes": abs(qword(48)) / 600_000_000,
        "lockoutObservationMinutes": abs(qword(56)) / 600_000_000,
        "maxPasswordAgeDays": _duration_days(qword(24)),
        "minPasswordAgeDays": _duration_days(qword(32)),
        "forceLogoffDays": _duration_days(qword(40)),
        "serverRole": _SERVER_ROLES.get(_u16(data, 92), str(_u16(data, 92))),
    }
    return {k: v for k, v in policy.items() if v not in (None, "", [])}


def parse_user_f(data: bytes) -> dict:
    """USER_ACCOUNT_F fields (timestamps as raw FILETIME ints)."""
    if len(data) < 72:
        raise SamError("USER_ACCOUNT_F record too short")
    def filetime(off: int) -> int:
        return struct.unpack_from("<Q", data, off)[0] if off + 8 <= len(data) else 0
    grouped = _u16(data, 56)
    return {
        "last_logon": filetime(8),
        "password_last_set": filetime(24),
        "account_expires": filetime(32),
        "user_number": _u32(data, 48),
        "disabled": bool(grouped & 0x0001),
        "auto_locked": bool(grouped & 0x0400),
        "account_flags": [name for bit, name in _ACCOUNT_FLAG_BITS
                          if grouped & bit],
        "account_flags_value": grouped,
        "invalid_password_count": _u16(data, 64),
        "logon_count": _u16(data, 66),
    }


def parse_group_c(data: bytes) -> tuple[str, list[str]]:
    """BUILTIN_GROUP_C: (group name, member SID strings)."""
    if len(data) < 52:
        raise SamError("group C record too short")
    name_off, name_len = _u32(data, 16), _u32(data, 20)
    name = data[52 + name_off:52 + name_off + name_len].decode(
        "utf-16le", errors="replace")
    users_off = _u32(data, 40)
    members: list[str] = []
    offset = users_off + 52
    for _ in range(500):
        if offset + 4 > len(data):
            break
        entry_type = _u32(data, offset)
        if entry_type == 257:
            sid_len = 12
        elif entry_type == 1281:
            sid_len = 28
        else:
            break
        if offset + sid_len > len(data):
            break
        members.append(decode_sid(data[offset:offset + sid_len]))
        offset += sid_len
    return name, members


def describe_group_c(data: bytes) -> list[str]:
    """Human-readable lines for a SAM group/user C blob."""
    try:
        name, members = parse_group_c(data)
        comment_off, comment_len = _u32(data, 28), _u32(data, 32)
        comment = data[52 + comment_off:52 + comment_off + comment_len].decode(
            "utf-16le", errors="replace").rstrip("\x00")
    except SamError as exc:
        return [f"Unparseable SAM C record ({exc})"]
    lines = [f"Group: {name}" if name else "Group: (unnamed)"]
    if comment:
        lines.append(f"Comment: {comment}")
    lines.append(f"Members: {len(members)}")
    for sid in members[:10]:
        lines.append(f"  {sid}")
    if len(members) > 10:
        lines.append(f"  … and {len(members) - 10} more")
    return lines


@dataclass
class SamUser:
    path: tuple[str, ...]
    username: str
    rid: int
    sid: str = ""
    full_name: str = ""
    comment: str = ""
    user_comment: str = ""
    lm_hash: str | None = None
    nt_hash: str | None = None
    hash_status: str = ""
    disabled: bool = False
    auto_locked: bool = False
    account_flags: list[str] = field(default_factory=list)
    invalid_password_count: int = 0
    logon_count: int = 0
    last_logon: str | None = None
    password_last_set: str | None = None
    account_expires: str | None = None
    is_administrator: bool = False
    member_of: list[str] = field(default_factory=list)


@dataclass
class SamGroup:
    path: tuple[str, ...]
    name: str
    rid: int
    sid: str = ""
    members: list[str] = field(default_factory=list)


@dataclass
class SamDatabase:
    """A SAM hive interpreted semantically (users/groups, maybe hashes)."""
    hive: RegistryHive
    keys: dict[tuple[str, ...], RegistryKey]
    domain_sid: str = ""
    hashed_bootkey: bytes | None = None
    hash_error: str | None = None
    policy: dict = field(default_factory=dict)
    users: dict[tuple[str, ...], SamUser] = field(default_factory=dict)
    groups: dict[tuple[str, ...], SamGroup] = field(default_factory=dict)

    @classmethod
    def open(cls, hive: RegistryHive, bootkey: bytes | None = None) -> "SamDatabase":
        db = cls(hive=hive, keys={k.path: k for k in hive.walk()})
        if _USERS_PATH not in db.keys:
            raise SamError("not a SAM hive (no SAM\\Domains\\Account\\Users)")
        account = db.keys.get(("SAM", "Domains", "Account"))
        if account is not None:
            db.policy = parse_domain_f_policy(
                _values_by_name(account).get("F", b""))
            v_data = _values_by_name(account).get("V", b"")
            if len(v_data) >= 12:
                # DOMAIN_ACCOUNT_V ends with the three domain-SID
                # subauthorities as raw little-endian u32s (no SID header).
                sub = struct.unpack_from("<III", v_data, len(v_data) - 12)
                db.domain_sid = f"S-1-5-21-{sub[0]}-{sub[1]}-{sub[2]}"
        if bootkey is not None:
            try:
                db.hashed_bootkey = hashed_bootkey_from_sam(db.keys, bootkey)
            except SamError as exc:
                db.hash_error = str(exc)
        db._parse_groups()
        db._parse_users()
        return db

    def _parse_groups(self) -> None:
        for base, builtin in ((_GROUPS_PATH, False), (_ALIASES_PATH, True)):
            for path, key in sorted(self.keys.items()):
                if len(path) != 5 or path[:4] != base:
                    continue
                try:
                    rid = int(path[4], 16)
                except ValueError:
                    continue
                c_data = _values_by_name(key).get("C")
                if c_data is None:
                    continue
                try:
                    name, members = parse_group_c(c_data)
                except SamError:
                    continue
                sid = (f"S-1-5-32-{rid}" if builtin
                       else f"{self.domain_sid}-{rid}" if self.domain_sid else "")
                self.groups[path] = SamGroup(
                    path=path, name=name, rid=rid, sid=sid, members=members)

    def _parse_users(self) -> None:
        admin_sids = set()
        admin_rids = set()
        for group in self.groups.values():
            if group.name == "Administrators" or group.rid == 544:
                admin_sids.update(group.members)
                admin_rids.update(
                    int(s.rsplit("-", 1)[-1]) for s in group.members
                    if s.rsplit("-", 1)[-1].isdigit())
        for path, key in sorted(self.keys.items()):
            if len(path) != 5 or path[:4] != _USERS_PATH:
                continue
            try:
                rid = int(path[4], 16)
            except ValueError:
                continue
            values = _values_by_name(key)
            try:
                v = parse_user_v(values.get("V", b""))
                f = parse_user_f(values.get("F", b""))
            except SamError:
                continue
            user = SamUser(
                path=path, username=v["name"], rid=rid,
                sid=f"{self.domain_sid}-{rid}" if self.domain_sid else "",
                full_name=v["full_name"], comment=v["comment"],
                user_comment=v["user_comment"],
                disabled=f["disabled"], auto_locked=f["auto_locked"],
                account_flags=f["account_flags"],
                invalid_password_count=f["invalid_password_count"],
                logon_count=f["logon_count"],
                last_logon=filetime_to_iso(f["last_logon"]) if f["last_logon"] else None,
                password_last_set=(
                    filetime_to_iso(f["password_last_set"])
                    if f["password_last_set"] else None),
                account_expires=(
                    filetime_to_iso(f["account_expires"])
                    if f["account_expires"] and f["account_expires"] < 0x7FFF000000000000
                    else None),
                is_administrator=(
                    (f"{self.domain_sid}-{rid}" in admin_sids) or rid in admin_rids),
            )
            for group in self.groups.values():
                if user.sid and user.sid in group.members or (
                        not user.sid and rid in {
                            int(s.rsplit("-", 1)[-1]) for s in group.members
                            if s.rsplit("-", 1)[-1].isdigit()}):
                    user.member_of.append(group.sid or group.name)
            user.lm_hash, user.nt_hash, user.hash_status = self._hashes(rid, v)
            self.users[path] = user

    def _hashes(self, rid: int, v: dict) -> tuple[str | None, str | None, str]:
        data = v["data"]
        lm_blob = data[v["lm_offset"]:v["lm_offset"] + v["lm_length"]] \
            if v["lm_length"] else b""
        nt_blob = data[v["nt_offset"]:v["nt_offset"] + v["nt_length"]] \
            if v["nt_length"] else b""
        if self.hashed_bootkey is None:
            if not nt_blob and not lm_blob:
                return EMPTY_LM_HASH, EMPTY_NT_HASH, "no hashes stored"
            reason = self.hash_error or "SYSTEM hive required to decrypt hashes"
            return None, None, f"encrypted ({reason})"
        try:
            lm = decrypt_hash(rid, lm_blob, self.hashed_bootkey, _LM_CONSTANT) \
                if lm_blob else None
            nt = decrypt_hash(rid, nt_blob, self.hashed_bootkey, _NT_CONSTANT) \
                if nt_blob else None
        except Exception as exc:  # bad blob shape must not lose the account
            return None, None, f"decryption failed ({exc})"
        status = "decrypted"
        if lm is None:
            lm_hex = EMPTY_LM_HASH
            status = "decrypted (no LM hash stored)"
        else:
            lm_hex = lm.hex()
        if nt is None:
            nt_hex = EMPTY_NT_HASH
            status = "decrypted (no NT hash stored)"
        else:
            nt_hex = nt.hex()
        return lm_hex, nt_hex, status


def load_bootkey_for_siblings(candidate_paths, exclude: Path | None = None) -> bytes | None:
    """Return the bootkey from the first candidate that is a SYSTEM hive."""
    for candidate in candidate_paths:
        path = Path(candidate).expanduser()
        if exclude is not None:
            try:
                if path.resolve() == Path(exclude).expanduser().resolve():
                    continue
            except OSError:
                pass
        try:
            with path.open("rb") as stream:
                if stream.read(4) != b"regf":
                    continue
            hive = RegistryHive(path.read_bytes())
            return bootkey_from_system_hive(hive)
        except (OSError, HiveError, SamError):
            continue
    return None

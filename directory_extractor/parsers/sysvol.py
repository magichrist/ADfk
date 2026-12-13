"""SYSVOL / Group Policy inventory parser.

Walks a SYSVOL ``Policies`` tree and yields one DirectoryObject per policy
directory. File contents are inventoried by hash; only structured results
(GPT.INI version, Registry.pol entries, INF key/values, preference-XML
shape) are decoded. Script contents are never read into output.
Preference ``cpassword`` attributes are flagged by presence only — their
values are never stored, decrypted, or exported.
"""
from __future__ import annotations

import configparser
import hashlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Iterator

from directory_extractor.core.detection import DetectionResult
from directory_extractor.core.metadata import source_ref
from directory_extractor.core.models import (
    AttributeValue, DirectoryObject, ParseIssue, Source,
)
from directory_extractor.decoders.registry_pol import decode_registry_pol

GUID_RE = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
                     r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")
MAX_HASH_BYTES = 16 * 1024 * 1024
HASH_PREFIX_BYTES = 1024 * 1024
SCRIPT_SUFFIXES = {".ps1", ".bat", ".cmd"}


def _find_policies_roots(source: Path) -> list[Path]:
    """Locate Policies directories at/under *source* (depth-limited)."""
    roots: list[Path] = []

    def _has_guid_dirs(p: Path) -> bool:
        try:
            return any(c.is_dir() and not c.is_symlink() and GUID_RE.match(c.name)
                       for c in p.iterdir())
        except OSError:
            return False

    seen: set[Path] = set()

    def _consider(p: Path) -> None:
        # Never follow a symlinked Policies root out of the source tree.
        if p.is_symlink():
            return
        resolved = p.resolve()
        if resolved not in seen and _has_guid_dirs(p):
            seen.add(resolved)
            roots.append(p)

    if source.name.lower() == "policies":
        _consider(source)
    candidate = source / "Policies"
    if candidate.is_dir() and not candidate.is_symlink():
        _consider(candidate)
    if source.is_dir():
        for child in sorted(source.iterdir()):
            if child.is_dir() and not child.is_symlink():
                _consider(child / "Policies")
                if child.name.lower() == "policies":
                    _consider(child)
    return roots


def _hash_file(path: Path) -> tuple[str, bool]:
    size = path.stat().st_size
    digest = hashlib.sha256()
    if size <= MAX_HASH_BYTES:
        digest.update(path.read_bytes())
        return digest.hexdigest(), False
    with path.open("rb") as stream:
        digest.update(stream.read(HASH_PREFIX_BYTES))
    return digest.hexdigest(), True


def _decode_text(path: Path) -> str:
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8-sig", errors="replace")


def _parse_gpt_ini(path: Path) -> dict[str, str]:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    parser.read_string(_decode_text(path))
    values: dict[str, str] = {}
    for section in parser.sections():
        for key, value in parser[section].items():
            values[key] = value
    return values


def _parse_inf(path: Path) -> dict[str, dict[str, str]]:
    sections: dict[str, dict[str, str]] = {}
    current: dict[str, str] | None = None
    for raw_line in _decode_text(path).splitlines():
        line = raw_line.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and "]" in line:
            name = line[1:line.index("]")]
            current = sections.setdefault(name, {})
        elif current is not None and "=" in line:
            key, value = line.split("=", 1)
            current[key.strip()] = value.strip()
    return sections


def _localname(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _scan_xml(path: Path, rel: str) -> dict:
    """Inventory one preference XML file without retaining secret values."""
    info: dict = {"path": rel, "root": None, "elements": {},
                  "has_cpassword": False, "groups": []}
    try:
        root = ET.fromstring(path.read_bytes())
    except (ET.ParseError, OSError):
        return info
    info["root"] = _localname(root.tag)
    for elem in root.iter():
        name = _localname(elem.tag)
        info["elements"][name] = info["elements"].get(name, 0) + 1
        for attr_name in elem.attrib:
            if attr_name.lower() == "cpassword":
                info["has_cpassword"] = True  # presence flag only; value never stored
        if name in ("Group", "User"):
            props = None
            members = []
            for child in elem:
                if _localname(child.tag) == "Properties":
                    props = child
                elif _localname(child.tag) == "Members":
                    for member in child:
                        members.append({
                            "name": member.get("name"),
                            "action": member.get("action"),
                            "sid": member.get("sid"),
                        })
            info["groups"].append({
                "name": elem.get("name"),
                "action": props.get("action") if props is not None else None,
                "members": members,
            })
    return info


def _attr(name: str, decoded, raw=None) -> AttributeValue:
    if not isinstance(decoded, list):
        decoded = [decoded]
    if raw is None:
        raw = list(decoded)
    elif not isinstance(raw, list):
        raw = [raw]
    return AttributeValue(name=name, raw=raw, decoded=decoded)


class SysvolExtractor:
    name = "sysvol"
    version = "1.0.0"

    def detect(self, source: Source) -> DetectionResult:
        path = Path(source)
        if path.is_dir() and _find_policies_roots(path):
            return DetectionResult("sysvol", 0.95, ["Policies/{GUID} structure found"])
        return DetectionResult("unknown", 0.0, [])

    def validate(self, source: Source) -> list[ParseIssue]:
        issues: list[ParseIssue] = []
        path = Path(source)
        roots = _find_policies_roots(path) if path.is_dir() else []
        if not roots:
            return [ParseIssue("error", "no_policies_dir",
                               "no Policies/{GUID} structure found under source")]
        for root in roots:
            for policy_dir in sorted(root.iterdir()):
                if not (policy_dir.is_dir() and not policy_dir.is_symlink()
                        and GUID_RE.match(policy_dir.name)):
                    continue
                if not any(c.name.lower() == "gpt.ini" for c in policy_dir.iterdir()):
                    issues.append(ParseIssue(
                        "warning", "missing_gpt_ini",
                        "policy directory has no GPT.INI", policy_dir.name))
        return issues

    def extract(self, source: Source, options: dict) -> Iterator[DirectoryObject]:
        path = Path(source)
        for root in _find_policies_roots(path):
            ref = source_ref(root, "sysvol", options.get("artifact_time"))
            for policy_dir in sorted(root.iterdir()):
                if (policy_dir.is_dir() and not policy_dir.is_symlink()
                        and GUID_RE.match(policy_dir.name)):
                    yield self._policy_object(policy_dir, root, ref)

    def _policy_object(self, policy_dir: Path, root: Path, ref) -> DirectoryObject:
        guid = policy_dir.name.strip("{}")
        attributes: dict[str, AttributeValue] = {}

        gpt_values: dict[str, str] = {}
        for child in sorted(policy_dir.iterdir()):
            if child.is_file() and not child.is_symlink() and child.name.lower() == "gpt.ini":
                try:
                    gpt_values = _parse_gpt_ini(child)
                except Exception:
                    gpt_values = {}
                break
        attributes["gpt_version"] = _attr("gpt_version", gpt_values.get("Version"))
        if "DisplayName" in gpt_values or "displayName" in gpt_values:
            attributes["displayName"] = _attr(
                "displayName", gpt_values.get("DisplayName", gpt_values.get("displayName")))

        inventory: list[dict] = []
        script_names: list[str] = []
        pol_entries: list[dict] = []
        pol_raw: bytes | None = None
        inf_data: dict[str, dict] = {}
        pref_files: list[dict] = []
        pref_groups: list[dict] = []
        has_cpassword = False

        resolved_policy_dir = policy_dir.resolve()
        for file_path in sorted(policy_dir.rglob("*")):
            if file_path.is_symlink() or not file_path.is_file():
                continue
            try:
                file_path.resolve().relative_to(resolved_policy_dir)
            except ValueError:
                continue  # resolved path escapes the policy tree (symlink)
            rel = file_path.relative_to(policy_dir).as_posix()
            try:
                digest, truncated = _hash_file(file_path)
                inventory.append({"path": rel, "size": file_path.stat().st_size,
                                  "sha256": digest, "truncated": truncated})
            except OSError:
                continue
            suffix = file_path.suffix.lower()
            lowered_name = file_path.name.lower()
            if suffix in SCRIPT_SUFFIXES:
                script_names.append(rel)
            elif lowered_name == "registry.pol":
                try:
                    pol_raw = file_path.read_bytes()
                    pol_entries.extend(decode_registry_pol(pol_raw))
                except (OSError, ValueError):
                    continue
            elif suffix == ".inf":
                try:
                    inf_data[rel] = _parse_inf(file_path)
                except OSError:
                    continue
            elif suffix == ".xml" and "preferences" in rel.lower():
                info = _scan_xml(file_path, rel)
                pref_files.append({"path": info["path"], "root": info["root"],
                                   "elements": info["elements"]})
                has_cpassword = has_cpassword or info["has_cpassword"]
                pref_groups.extend(info["groups"])

        attributes["files"] = _attr("files", inventory)
        if pol_entries or pol_raw is not None:
            attributes["registry_pol_entries"] = AttributeValue(
                name="registry_pol_entries",
                raw=[pol_raw if pol_raw is not None else b""],
                decoded=[pol_entries],
                binary=pol_raw is not None,
                digests=[hashlib.sha256(pol_raw).hexdigest() if pol_raw else ""],
            )
        if inf_data:
            attributes["inf_files"] = _attr("inf_files", inf_data)
        if pref_files:
            attributes["preference_files"] = _attr("preference_files", pref_files)
        if pref_groups:
            attributes["preference_groups"] = _attr("preference_groups", pref_groups)
        attributes["has_cpassword"] = _attr("has_cpassword", has_cpassword)
        if script_names:
            attributes["script_names"] = _attr("script_names", script_names)

        return DirectoryObject(
            dn=f"CN={{{guid}}},CN=Policies,SYSVOL",
            object_classes=["groupPolicyContainer"],
            attributes=attributes,
            source=ref,
            object_type="gpo",
            object_guid=guid,
            raw_offset=None,
        )

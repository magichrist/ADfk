"""Identify artifact formats from signatures and structure, not extensions."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

AD_EXPLORER_MAGIC = b"win-ad-ob\x00"
EVTX_MAGIC = b"ElfFile\x00"
SQLITE_MAGIC = b"SQLite format 3\x00"
REGF_MAGIC = b"regf"  # Windows registry hive (SAM/SYSTEM/SECURITY/...)
HTML_DOCTYPE = b"<!doctype html"

# BloodHound collection types (``meta.type`` of a ``{data, meta}`` JSON file).
BLOODHOUND_META_TYPES = frozenset({
    "users", "groups", "computers", "ous", "domains", "gpos", "containers",
})
_BLOODHOUND_DATA_START_RE = re.compile(r'\{\s*"data"\s*:\s*\[')
_BLOODHOUND_META_TYPE_RE = re.compile(
    r'"meta"\s*:\s*\{[^}]*?"type"\s*:\s*"([^"]+)"')


@dataclass
class DetectionResult:
    format_id: str
    confidence: float
    evidence: list[str]

    def to_dict(self) -> dict:
        return {"format_id": self.format_id,
                "confidence": self.confidence,
                "evidence": list(self.evidence)}


_GUID_DIR_RE = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
                          r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")

_ZONE_CLASSES = frozenset({"IN", "CH", "HS", "CS", "NONE", "ANY"})
_TTL_TOKEN_RE = re.compile(r"\d+(?:[A-Za-z]+\d*)*")


def _strip_zone_comment(line: str) -> str:
    """Remove a ``;`` comment that is outside any quoted string."""
    out: list[str] = []
    in_quotes = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "\\":
            out.append(ch)
            if i + 1 < len(line):
                out.append(line[i + 1])
                i += 2
            else:
                i += 1
            continue
        if ch == '"':
            in_quotes = not in_quotes
            out.append(ch)
        elif ch == ";" and not in_quotes:
            break
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _strip_quoted_strings(line: str) -> str:
    """Replace the contents of quoted strings with an empty string."""
    out: list[str] = []
    in_quotes = False
    i = 0
    while i < len(line):
        ch = line[i]
        if in_quotes:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_quotes = False
                out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_quotes = True
            out.append(ch)
            i += 1
            continue
        if ch == "\\":
            out.append(ch)
            if i + 1 < len(line):
                out.append(line[i + 1])
                i += 2
            else:
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _is_ttl_token(token: str) -> bool:
    return _TTL_TOKEN_RE.fullmatch(token) is not None


def _zone_type_token(tokens: list[str], blank_owner: bool) -> str | None:
    """Return the record-type token (uppercased) of a master-file line.

    The type sits after the owner (absent when the line starts with
    whitespace) and any TTL/class tokens in either order.  This keeps
    ``SOA`` appearing as an owner name or inside RDATA (e.g. a TXT string)
    from being mistaken for an SOA record.
    """
    if not tokens:
        return None
    idx = 0 if blank_owner else 1
    seen_ttl = False
    seen_class = False
    for _ in range(2):
        if idx >= len(tokens):
            break
        token = tokens[idx]
        if not seen_ttl and _is_ttl_token(token):
            seen_ttl = True
            idx += 1
            continue
        if not seen_class and token.upper() in _ZONE_CLASSES:
            seen_class = True
            idx += 1
            continue
        break
    if idx >= len(tokens):
        return None
    return tokens[idx].upper()


def _zone_line_tokens(raw_line: str) -> tuple[list[str], bool]:
    """Tokens of a zone line with comments/quoted contents removed."""
    blank_owner = raw_line[:1].isspace()
    token_line = _strip_quoted_strings(_strip_zone_comment(raw_line))
    return token_line.split(), blank_owner


def _bloodhound_meta_type(head: bytes, path: Path) -> str | None:
    """BloodHound ``meta.type`` if the probe head is a BH collection, else None.

    A complete JSON object in the probe is parsed and checked for a
    ``data`` list plus a known ``meta.type``. Large collections exceed the
    probe, so a truncated head containing a ``"data": [`` key (either key
    order) falls back to locating ``meta.type`` in the head or in the file
    tail (where BloodHound writes ``meta``), without reading the whole file.
    """
    stripped = head[3:] if head.startswith(b"\xef\xbb\xbf") else head
    stripped = stripped.lstrip(b" \t\r\n")
    if not stripped.startswith(b"{"):
        return None
    try:
        text = stripped.decode("utf-8")
    except UnicodeDecodeError:
        text = stripped.decode("utf-8", errors="replace")
    parsed = None
    try:
        parsed = json.loads(text)
    except (ValueError, RecursionError):
        parsed = None
    if parsed is not None:
        if (isinstance(parsed, dict)
                and isinstance(parsed.get("data"), list)
                and isinstance(parsed.get("meta"), dict)):
            meta_type = parsed["meta"].get("type")
            if meta_type in BLOODHOUND_META_TYPES:
                return meta_type
        # The whole file fit in the probe and parsed, but is not a known
        # BloodHound collection; let the text heuristics below decide.
        return None
    # Truncated probe (file larger than probe_bytes): accept either key
    # order. Require a top-level-looking "data" key in the head, then take
    # the meta.type from the head or the bounded tail; the tail match is
    # last-wins because BloodHound writes top-level "meta" near the end.
    if not re.search(r'"data"\s*:\s*\[', text):
        return None
    matches = [m.group(1) for m in _BLOODHOUND_META_TYPE_RE.finditer(text)
               if m.group(1) in BLOODHOUND_META_TYPES]
    if matches:
        return matches[0]
    try:
        size = path.stat().st_size
        if size > len(head):
            with path.open("rb") as stream:
                stream.seek(max(0, size - 8192))
                tail = stream.read().decode("utf-8", errors="replace")
            tail_matches = [m.group(1) for m in _BLOODHOUND_META_TYPE_RE.finditer(tail)
                            if m.group(1) in BLOODHOUND_META_TYPES]
            if tail_matches:
                return tail_matches[-1]
    except OSError:
        pass
    return None


def _has_guid_policy_dirs(policies_dir: Path) -> bool:
    """True iff *policies_dir* is a non-symlink dir with GUID subdirs."""
    if policies_dir.is_symlink() or not policies_dir.is_dir():
        return False
    try:
        return any(c.is_dir() and not c.is_symlink() and _GUID_DIR_RE.match(c.name)
                   for c in policies_dir.iterdir())
    except OSError:
        return False


def _detect_sysvol(path: Path) -> DetectionResult | None:
    """SYSVOL structure: a Policies dir (or the source itself) holding GUIDs."""
    if path.is_symlink() or not path.is_dir():
        return None
    if path.name.lower() == "policies" and _has_guid_policy_dirs(path):
        return DetectionResult("sysvol", 0.95,
                               ["Policies/{GUID} structure found"])
    if _has_guid_policy_dirs(path / "Policies"):
        return DetectionResult("sysvol", 0.95,
                               ["Policies/{GUID} structure found"])
    # One level down, mirroring the SYSVOL parser's root discovery
    # (e.g. a parent dir holding a domain dir that holds Policies/).
    try:
        children = sorted(path.iterdir())
    except OSError:
        return None
    for child in children:
        if child.is_symlink() or not child.is_dir():
            continue
        if child.name.lower() == "policies" and _has_guid_policy_dirs(child):
            return DetectionResult("sysvol", 0.95,
                                   ["Policies/{GUID} structure found"])
        if _has_guid_policy_dirs(child / "Policies"):
            return DetectionResult("sysvol", 0.95,
                                   ["Policies/{GUID} structure found"])
    return None


def detect_source(source: Path, probe_bytes: int = 65536) -> DetectionResult:
    path = Path(source)
    if path.is_dir():
        detected = _detect_sysvol(path)
        if detected is not None:
            return detected
    if not path.is_file():
        return DetectionResult("unavailable", 0.0, ["source is not a file"])
    with path.open("rb") as stream:
        head = stream.read(probe_bytes)
    if head.startswith(AD_EXPLORER_MAGIC):
        return DetectionResult("adexplorer_snapshot", 1.0,
                               [f"magic {AD_EXPLORER_MAGIC!r} at offset 0"])
    # EVTX and HTML signatures run before the text heuristics below: a
    # GitHub HTML blob page mis-saved as .evtx must classify as html_page
    # (never evtx), whatever lines it contains.
    if head.startswith(EVTX_MAGIC):
        return DetectionResult("evtx", 1.0,
                               [f"magic {EVTX_MAGIC!r} at offset 0"])
    # Generic SQLite is claimed as sqlite_ldap (no other dex parser consumes
    # SQLite). Magic runs with the other signatures, before text heuristics.
    if head.startswith(SQLITE_MAGIC):
        return DetectionResult("sqlite_ldap", 0.9,
                               [f"magic {SQLITE_MAGIC!r} at offset 0"])
    # Registry hives (SAM/SYSTEM/SECURITY and any regf file) likewise:
    # signature only, never the (often extensionless) filename.
    if head.startswith(REGF_MAGIC):
        return DetectionResult("registry_hive", 1.0,
                               [f"magic {REGF_MAGIC!r} at offset 0"])
    stripped = head[3:] if head.startswith(b"\xef\xbb\xbf") else head
    stripped = stripped.lstrip(b" \t\r\n")
    if stripped.lower().startswith(HTML_DOCTYPE):
        return DetectionResult("html_page", 1.0,
                               ["leading <!DOCTYPE html in probe"])
    # BloodHound JSON runs before the LDIF/zone text heuristics: JSON string
    # values may contain "dn:"/"objectClass:"/"$ORIGIN ..." text that must
    # never reclassify a collection as LDIF or a zone file. A parsed JSON
    # object whose meta.type is unknown falls through to those heuristics.
    meta_type = _bloodhound_meta_type(head, path)
    if meta_type is not None:
        return DetectionResult("bloodhound_json", 0.95,
                               [f"JSON data list and meta.type={meta_type}"])
    try:
        text = head.decode("utf-8")
    except UnicodeDecodeError:
        text = ""
    lines = [line.rstrip("\r") for line in text.split("\n")[:500]]
    dn_lines = [n for n, line in enumerate(lines, 1) if line.startswith("dn:")]
    class_lines = [n for n, line in enumerate(lines, 1)
                   if line.startswith("objectClass:")]
    if dn_lines and class_lines:
        return DetectionResult("ldif", 0.95,
                               [f"dn: at line {dn_lines[0]}",
                                f"objectClass: at line {class_lines[0]}"])
    if dn_lines:
        return DetectionResult("ldif", 0.6,
                               [f"dn: at line {dn_lines[0]} (no objectClass in probe)"])
    # Zone heuristic runs after LDIF: a text zone file carries a $ORIGIN or
    # $TTL directive line and an SOA record in type position.  The scan is
    # line-based, strips ; comments and quoted strings, and matches
    # directives/types case-insensitively, so prose, comments, quoted TXT
    # data, or an owner literally named "soa" do not false-positive.
    saw_origin = False
    saw_ttl = False
    saw_soa_type = False
    for raw_line in lines:
        tokens, blank_owner = _zone_line_tokens(raw_line)
        if not tokens:
            continue
        first = tokens[0].upper()
        if first == "$ORIGIN":
            saw_origin = True
        elif first == "$TTL":
            saw_ttl = True
        if _zone_type_token(tokens, blank_owner) == "SOA":
            saw_soa_type = True
    origin_marker = "$ORIGIN" if saw_origin else "$TTL" if saw_ttl else None
    if origin_marker is not None and saw_soa_type:
        return DetectionResult("dns_zone", 0.9,
                               [f"{origin_marker} directive in probe",
                                "SOA token in probe"])
    return DetectionResult("unknown", 0.0, [])

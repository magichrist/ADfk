"""DNS zone-file (RFC 1035 master file) parser via dnspython.

Records are normalized into the shared ``DnsRecord`` model with structured
RDATA for common types; other types keep their text form plus a SHA-256 of
the canonical digestable wire form. Read-only: the source file is never
modified.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Iterator

from directory_extractor.core.detection import (
    DetectionResult,
    _zone_line_tokens,
    _zone_type_token,
    detect_source,
)
from directory_extractor.core.models import DnsRecord, ParseIssue, Source


def _name_text(name) -> str:
    """Absolute (or relative) dns.name.Name to dotted text without a trailing dot."""
    return str(name).rstrip(".")


def _decode_text(value) -> str:
    if isinstance(value, str):
        return value
    raw = bytes(value)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _as_int(value) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return int(getattr(value, "value"))


def rdata_to_dict(rd) -> dict:
    """Convert a dnspython rdata object to the structured model dict."""
    import dns.rdatatype

    type_name = dns.rdatatype.to_text(rd.rdtype)
    if type_name in ("A", "AAAA"):
        return {"address": str(rd.address)}
    if type_name in ("CNAME", "NS", "PTR"):
        return {"target": _name_text(rd.target)}
    if type_name == "MX":
        return {"preference": _as_int(rd.preference),
                "exchange": _name_text(rd.exchange)}
    if type_name == "SRV":
        return {"priority": _as_int(rd.priority), "weight": _as_int(rd.weight),
                "port": _as_int(rd.port), "target": _name_text(rd.target)}
    if type_name == "SOA":
        return {"mname": _name_text(rd.mname), "rname": _name_text(rd.rname),
                "serial": _as_int(rd.serial), "refresh": _as_int(rd.refresh),
                "retry": _as_int(rd.retry), "expire": _as_int(rd.expire),
                "minimum": _as_int(rd.minimum)}
    if type_name == "TXT":
        return {"strings": [_decode_text(item) for item in rd.strings]}
    if type_name == "CAA":
        return {"flags": _as_int(rd.flags), "tag": _decode_text(rd.tag),
                "value": _decode_text(rd.value)}
    if type_name == "DS":
        digest = rd.digest
        return {"key_tag": _as_int(rd.key_tag),
                "algorithm": _as_int(rd.algorithm),
                "digest_type": _as_int(rd.digest_type),
                "digest": digest.hex() if isinstance(digest, (bytes, bytearray))
                          else str(digest)}
    return {"text": rd.to_text(),
            "raw_sha256": hashlib.sha256(rd.to_digestable()).hexdigest()}


def _absolutize(owner_token: str, current_origin: str | None) -> str:
    if owner_token == "@":
        return current_origin or "."
    if owner_token.endswith("."):
        return owner_token
    if current_origin:
        if current_origin == ".":
            return owner_token + "."
        suffix = current_origin if current_origin.endswith(".") else current_origin + "."
        return owner_token + "." + suffix
    return owner_token + "."


def _infer_origin_candidates(path: Path) -> list[str]:
    """Candidate zone origins for files whose SOA is not at the first $ORIGIN.

    dnspython rejects a non-origin SOA, so retry with the SOA owner name
    (resolved against the $ORIGIN in effect at that line) as the origin.
    """
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    candidates: list[str] = []
    current_origin: str | None = None
    last_owner: str | None = None
    first_non_root_origin: str | None = None
    for raw_line in lines:
        # Strip ; comments outside quotes and quoted-string contents, so
        # a ';' inside quotes does not truncate the line and quoted data
        # cannot pose as an SOA type token.
        tokens, blank_owner = _zone_line_tokens(raw_line)
        if not tokens:
            continue
        first = tokens[0].upper()
        if first == "$ORIGIN":
            if len(tokens) >= 2:
                # Absolutize against the previous origin: a relative
                # $ORIGIN value (e.g. "sub" after "$ORIGIN example") is
                # relative to the origin in effect, not to the root.
                current_origin = _absolutize(tokens[1], current_origin)
                if current_origin != "." and first_non_root_origin is None:
                    first_non_root_origin = current_origin
            continue
        if tokens[0].startswith("$"):
            continue
        # SOA counts only in record-type position (after the owner and
        # any [ttl]/[class] tokens), never as an owner name or RDATA.
        if _zone_type_token(tokens, blank_owner) == "SOA":
            if blank_owner:
                soa_owner = last_owner or _absolutize("@", current_origin)
            else:
                soa_owner = _absolutize(tokens[0], current_origin)
            candidates.append(soa_owner)
            break
        if not blank_owner:
            last_owner = _absolutize(tokens[0], current_origin)
    if first_non_root_origin is not None:
        candidates.append(first_non_root_origin)
    seen: set[str] = set()
    unique: list[str] = []
    for candidate in candidates:
        if candidate and candidate not in seen:
            seen.add(candidate)
            unique.append(candidate)
    return unique


def _zone_has_soa_at_origin(zone) -> bool:
    """True iff the loaded zone carries an SOA rdataset at its origin."""
    import dns.rdatatype

    if getattr(zone, "origin", None) is None:
        return False
    for name, rdataset in zone.iterate_rdatasets():
        if rdataset.rdtype == dns.rdatatype.SOA and name == zone.origin:
            return True
    return False


def _load_zone(path: Path, origin=None):
    """Load a zone with dnspython, absolutizing names (relativize=False).

    The sample corpus file starts with ``$ORIGIN .`` and places its SOA at
    ``example``, which dnspython rejects as a non-origin SOA when the zone
    origin is inferred from the first directive. In that case retry with the
    SOA owner derived from the file as the explicit origin. ``check_origin``
    stays off so zones missing NS/other apex sanity records still parse.
    ``allow_include=False`` always: a ``$INCLUDE`` directive must never read
    beyond the source artifact (absolute paths, or relative to the CWD).

    A retry candidate is accepted only if the loaded zone actually
    contains an SOA rdataset at that origin.  dnspython silently ignores
    out-of-zone records under a wrong explicit origin, so merely not
    raising is not evidence the candidate is the true origin.
    """
    import dns.zone

    if origin is not None:
        return dns.zone.from_file(
            path, origin=origin, check_origin=False, relativize=False,
            allow_include=False,
        )
    try:
        return dns.zone.from_file(
            path, check_origin=False, relativize=False, allow_include=False
        )
    except dns.zone.UnknownOrigin as exc:
        original_exc = exc
    except ValueError as exc:
        if "non-origin SOA" not in str(exc):
            raise
        original_exc = exc
    for candidate in _infer_origin_candidates(path):
        try:
            zone = dns.zone.from_file(
                path, origin=candidate, check_origin=False,
                relativize=False, allow_include=False,
            )
        except Exception:
            continue
        if _zone_has_soa_at_origin(zone):
            return zone
    raise original_exc


class DnsZoneExtractor:
    name = "dns_zone"
    version = "1.0.0"

    def detect(self, source: Source) -> DetectionResult:
        return detect_source(Path(source))

    def validate(self, source: Source) -> list[ParseIssue]:
        import dns.exception

        try:
            zone = _load_zone(Path(source))
            # Exercise rdata conversion too: a zone that loads but whose
            # RDATA cannot be normalized would fail mid-extraction.
            for _name, rdataset in zone.iterate_rdatasets():
                for rd in rdataset:
                    rdata_to_dict(rd)
        except dns.exception.DNSException as exc:
            return [ParseIssue("error", "invalid_zone", str(exc))]
        except (OSError, ValueError) as exc:
            return [ParseIssue("error", "invalid_zone", str(exc))]
        except Exception as exc:
            return [ParseIssue("error", "invalid_zone", str(exc))]
        return []

    def extract(self, source: Source, options: dict) -> Iterator[DnsRecord]:
        import dns.rdataclass
        import dns.rdatatype

        path = Path(source)
        origin = options.get("origin") if isinstance(options, dict) else None
        zone = _load_zone(path, origin)
        zone_name = _name_text(zone.origin) if zone.origin is not None else ""
        for name, rdataset in zone.iterate_rdatasets():
            owner = _name_text(name)
            for rd in rdataset:
                yield DnsRecord(
                    zone=zone_name,
                    owner=owner,
                    type=dns.rdatatype.to_text(rdataset.rdtype),
                    klass=dns.rdataclass.to_text(rdataset.rdclass),
                    ttl=int(rdataset.ttl),
                    rdata=rdata_to_dict(rd),
                    source_type="dns_zone",
                    raw_data_sha256=hashlib.sha256(rd.to_digestable()).hexdigest(),
                )

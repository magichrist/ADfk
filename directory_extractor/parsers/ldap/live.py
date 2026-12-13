"""Authorized, read-only LDAP/LDAPS collection with ldap3."""
from __future__ import annotations

import os
import ssl
from typing import Any, Iterator
from urllib.parse import urlparse

from directory_extractor.core.detection import DetectionResult
from directory_extractor.core.metadata import sanitize_source_name
from directory_extractor.core.models import (
    AttributeValue, DirectoryObject, ParseIssue, Source, SourceRef,
)
from directory_extractor.decoders.binary import decode_attribute

PAGED_OID = "1.2.840.113556.1.4.319"
ROOTDSE_ATTRS = [
    "defaultNamingContext", "configurationNamingContext", "schemaNamingContext",
    "rootDomainNamingContext", "namingContexts", "dsServiceName", "dnsHostName",
    "supportedLDAPVersion", "supportedControl", "supportedCapabilities",
    "supportedSASLMechanisms",
]


def _ldap3():
    """Import ldap3 lazily so this module imports without the dependency."""
    import ldap3

    return ldap3


def _has_userinfo(parsed) -> bool:
    return bool(parsed.username or parsed.password or "@" in parsed.netloc)


def paged_search(conn: Any, base: str, filt: str, scope: int,
                 attributes: list[str], page_size: int = 1000) -> Iterator[dict]:
    cookie = True
    while cookie:
        conn.search(base, filt, scope, attributes,
                    paged_size=page_size,
                    paged_cookie=None if cookie is True else cookie)
        for entry in conn.response:
            yield entry
        try:
            cookie = conn.result["controls"][PAGED_OID]["value"]["cookie"]
        except (KeyError, TypeError):
            cookie = None


def expand_ranged_values(conn: Any, dn: str, entry: dict, name: str) -> list:
    """Follow AD member;range= retrieval until the server returns '*'."""
    ldap3 = _ldap3()
    values: list = []
    start = 0
    step = 1500
    while True:
        requested = f"{name};range={start}-{start + step - 1}"
        conn.search(dn, "(objectClass=*)", ldap3.BASE, [requested])
        response = conn.response[0]["attributes"] if conn.response else {}
        key = next((k for k in response if k.lower().startswith(f"{name.lower()};range=")), None)
        if key is None:
            break
        values.extend(response[key])
        marker = key.split("range=", 1)[1].lower()
        if marker.endswith("-*"):
            break
        try:
            start = int(marker.split("-")[1]) + 1
        except (IndexError, ValueError):
            break
    return values


def _build_connection(uri: str, options: dict) -> tuple[Any, str]:
    parsed = urlparse(uri)
    if parsed.scheme not in ("ldap", "ldaps"):
        raise ValueError("--uri must use ldap:// or ldaps://")
    if _has_userinfo(parsed):
        raise ValueError(
            "LDAP URI must not contain userinfo (credentials in URI); "
            "use --bind-dn plus LDAP_BIND_PASSWORD/--password-stdin instead")
    ldap3 = _ldap3()
    use_ssl = parsed.scheme == "ldaps"
    tls = ldap3.Tls(validate=ssl.CERT_NONE if options.get("insecure") else ssl.CERT_REQUIRED)
    server = ldap3.Server(
        parsed.hostname or "localhost",
        port=parsed.port or (636 if use_ssl else 389),
        use_ssl=use_ssl,
        tls=tls if use_ssl else None,
        get_info=ldap3.NONE,  # RootDSE is queried explicitly in extract()
    )
    if options.get("sasl_mechanism"):
        conn = ldap3.Connection(server, authentication=ldap3.SASL,
                                sasl_mechanism=options["sasl_mechanism"])
    elif options.get("anonymous"):
        conn = ldap3.Connection(server)
    else:
        bind_dn = options.get("bind_dn") or os.environ.get("LDAP_BIND_DN")
        password = options.get("password")
        if not bind_dn or password is None:
            raise ValueError("provide --bind-dn plus LDAP_BIND_PASSWORD, --password-stdin, or --anonymous")
        conn = ldap3.Connection(server, user=bind_dn, password=password)
    if not use_ssl and options.get("starttls"):
        if not conn.start_tls():
            raise RuntimeError("StartTLS failed")
    if not conn.bind():
        raise RuntimeError(f"bind failed: {conn.result}")
    return conn, sanitize_source_name(uri)


def _normalize(entry: dict, conn: Any, uri: str, options: dict) -> DirectoryObject:
    attributes: dict[str, AttributeValue] = {}
    classes: list[str] = []
    for key, values in entry.get("attributes", {}).items():
        name, *opts = key.split(";")
        attr = attributes.setdefault(key, AttributeValue(name=name, options=tuple(opts)))
        if any(o.lower().startswith("range=") for o in opts):
            values = expand_ranged_values(conn, entry["dn"], entry, name)
        for value in values:
            attr.raw.append(value)
            attr.decoded.append(decode_attribute(name, value))
            if isinstance(value, bytes):
                attr.binary = True
        if name.lower() == "objectclass":
            classes.extend(str(v) for v in values)
    lowered = {k.lower(): v for k, v in attributes.items()}
    return DirectoryObject(
        dn=entry["dn"],
        object_classes=classes,
        attributes=attributes,
        source=SourceRef("ldap_live", uri, ""),
        object_sid=str(lowered["objectsid"].decoded[0]) if "objectsid" in lowered and lowered["objectsid"].decoded else None,
        object_guid=str(lowered["objectguid"].decoded[0]) if "objectguid" in lowered and lowered["objectguid"].decoded else None,
    )


class LiveLdapExtractor:
    name = "live_ldap"
    version = "1.0.0"

    def detect(self, source: Source) -> DetectionResult:
        parsed = urlparse(str(source))
        if parsed.scheme in ("ldap", "ldaps"):
            return DetectionResult("live_ldap", 1.0, [f"URI scheme {parsed.scheme}"])
        return DetectionResult("unknown", 0.0, [])

    def validate(self, source: Source) -> list[ParseIssue]:
        issues: list[ParseIssue] = []
        parsed = urlparse(str(source))
        if parsed.scheme in ("ldap", "ldaps") and not parsed.hostname:
            issues.append(ParseIssue("error", "invalid_uri", "LDAP URI has no host"))
        if _has_userinfo(parsed):
            issues.append(ParseIssue(
                "error", "userinfo_in_uri",
                "LDAP URI must not contain userinfo (credentials in URI); "
                "use --bind-dn plus LDAP_BIND_PASSWORD/--password-stdin instead"))
        if parsed.scheme == "ldap" and not os.environ.get("LDAP_ALLOW_CLEARTEXT"):
            issues.append(ParseIssue("warning", "cleartext",
                                     "ldap:// is cleartext; use ldaps:// or --starttls"))
        return issues

    def extract(self, source: Source, options: dict) -> Iterator[DirectoryObject]:
        ldap3 = _ldap3()
        conn, uri = _build_connection(str(source), options)
        try:
            conn.search("", "(objectClass=*)", ldap3.BASE, ROOTDSE_ATTRS)
            root = conn.response[0]["attributes"] if conn.response else {}
            base = options.get("base") or (
                root.get("defaultNamingContext", [""])[0] or ""
            )
            contexts = list(root.get("namingContexts", []))
            yield from _yield_contexts(conn, uri, root, contexts, options)
            filt = options.get("filter", "(objectClass=*)")
            attrs = options.get("attributes", ["*", "+"])
            for _page in paged_search(conn, base, filt, ldap3.SUBTREE, attrs,
                                     int(options.get("page_size", 1000))):
                if _page.get("type") == "searchResRef":
                    continue
                yield _normalize(_page, conn, uri, options)
        finally:
            conn.unbind()


def _yield_contexts(conn: Any, uri: str, root: dict, contexts: list[str],
                    options: dict) -> Iterator[DirectoryObject]:
    """Expose discovered naming contexts as informational objects."""
    if not options.get("discover_contexts", True):
        return
    attributes: dict[str, AttributeValue] = {"namingContext": AttributeValue(
        "namingContext", raw=list(contexts), decoded=list(contexts))}
    for context in contexts:
        yield DirectoryObject(
            dn=context,
            object_classes=["namingContext"],
            attributes=attributes,
            source=SourceRef("ldap_live", uri, ""),
            object_type="naming_context",
        )

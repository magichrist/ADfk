"""Source provenance helpers (names and timestamps only; no hashing)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Union
from urllib.parse import urlparse

from .models import CollectionMetadata, SourceRef

Source = Union[Path, str]


def utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitize_source_name(source: Source) -> str:
    """Display name for a non-file source, safe for ldap(s) URIs.

    LDAP URIs are reduced to ``scheme://host[:port]`` — userinfo (which
    may carry credentials), path, query and fragment are dropped.
    """
    text = str(source)
    parsed = urlparse(text)
    if parsed.scheme in ("ldap", "ldaps"):
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        try:
            port = parsed.port
        except ValueError:
            port = None
        return f"{parsed.scheme}://{host}" + (f":{port}" if port else "")
    return text


def _source_name(source: Source, is_file: bool) -> str:
    return source.name if is_file else sanitize_source_name(source)


def new_metadata(
    source: Source,
    source_type: str,
    parser_name: str,
    parser_version: str,
    artifact_time: str | None = None,
) -> CollectionMetadata:
    is_file = isinstance(source, Path) and source.is_file()
    return CollectionMetadata(
        collection_id=str(uuid.uuid4()),
        source_type=source_type,
        source_name=_source_name(source, is_file),
        collected_at=utc_now_z(),
        parser_name=parser_name,
        parser_version=parser_version,
        artifact_time=artifact_time,
    )


def source_ref(source: Source, source_type: str, artifact_time: str | None = None) -> SourceRef:
    is_file = isinstance(source, Path) and source.is_file()
    return SourceRef(
        source_type=source_type,
        source_name=_source_name(source, is_file),
        source_path=str(source) if is_file else None,
        artifact_time=artifact_time,
    )

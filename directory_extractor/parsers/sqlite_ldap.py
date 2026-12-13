"""Read-only SQLite LDAP/GPO dump importer (e.g. sevenkingdoms.local.sqlite).

Every table row becomes a ``DirectoryObject``: known directory tables map to
their object type, unknown tables are preserved as ``sqlite_row`` objects
with a ``table`` attribute. SQLite's internal ``sqlite_sequence`` table is
excluded from objects and recorded in ``ignored_tables`` instead. NULL and
unknown values are preserved rather than silently dropped.

The source is never opened for writing in place (see ``_open_readonly``):
with no sibling ``-wal`` file it is opened ``mode=ro&immutable=1``, which
creates no ``-wal``/``-shm`` sidecars and works on read-only media even for
WAL-mode databases; with a ``-wal`` sibling present the database (plus
``-wal`` and ``-shm`` if present) is snapshotted to a temporary copy opened
read-only there, so uncheckpointed WAL rows are seen without touching the
source directory.

Rows are read with an unbounded ``SELECT *`` per table (no ``LIMIT`` here);
the total object count is bounded by the pipeline's 1,000,000-record cap
(``core/pipeline.py``), not by this parser.
"""
from __future__ import annotations

import hashlib
import shutil
import sqlite3
import struct
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator
from urllib.parse import quote

from directory_extractor.core.detection import DetectionResult, detect_source
from directory_extractor.core.metadata import source_ref
from directory_extractor.core.models import (
    AttributeValue,
    DirectoryObject,
    ParseIssue,
    Source,
)
from directory_extractor.decoders.binary import (
    FILETIME_ATTRS,
    decode_attribute,
    filetime_to_iso,
)

TABLE_TYPE_MAP = {
    "domain": "domain",
    "gpos": "gpo",
    "ous": "ou",
    "trustees": "trustee",
    "wmi_filters": "wmi_filter",
    "printers": "printer",
}

IGNORED_TABLES = frozenset({"sqlite_sequence"})


def _connect_readonly(path: Path, params: str = "mode=ro") -> sqlite3.Connection:
    """Connect to ``path``; percent-encode so spaces/'?'/'#' in it cannot
    corrupt the URI. Sidecar behaviour depends on ``params`` (see
    ``_open_readonly``)."""
    try:
        return sqlite3.connect(f"file:{quote(str(path))}?{params}", uri=True)
    except sqlite3.Error as exc:
        raise ValueError(f"invalid SQLite database: {exc}") from exc


@contextmanager
def _open_readonly(path: Path) -> Iterator[sqlite3.Connection]:
    """Yield a read-only connection; never write next to the source.

    No sibling ``-wal``: open the source ``mode=ro&immutable=1``. Plain
    ``mode=ro`` is NOT sidecar-free for WAL-mode databases (SQLite creates
    ``-shm``/``-wal`` and fails outright on read-only media); ``immutable=1``
    avoids both.

    Sibling ``-wal`` present: ``immutable=1`` would silently miss
    uncheckpointed rows living only in the WAL, so snapshot the database
    (+wal, +shm if present) into a temp directory and open the copy with
    ``mode=ro`` there -- recovery/sidecars then happen only in the temp
    copy, which is removed on close. The snapshot is taken as-is and is
    meant for quiescent/forensic files with no concurrent writes during
    the snapshot (writer closed, crashed, or idle). A hot rollback
    ``-journal`` sibling triggers the same snapshot path.
    """
    wal = Path(str(path) + "-wal")
    journal = Path(str(path) + "-journal")
    target = path
    params = "mode=ro&immutable=1"
    tmpdir: tempfile.TemporaryDirectory | None = None
    if wal.exists() or journal.exists():
        tmpdir = tempfile.TemporaryDirectory(prefix="sqlite_ldap-")
        target = Path(tmpdir.name) / path.name
        try:
            shutil.copyfile(path, target)
            if wal.exists():
                shutil.copyfile(wal, Path(str(target) + "-wal"))
            if journal.exists():
                shutil.copyfile(journal, Path(str(target) + "-journal"))
            shm = Path(str(path) + "-shm")
            if shm.exists():
                shutil.copyfile(shm, Path(str(target) + "-shm"))
        except OSError as exc:
            tmpdir.cleanup()
            raise ValueError(f"invalid SQLite database: {exc}") from exc
        params = "mode=ro"
    try:
        connection = _connect_readonly(target, params)
        try:
            yield connection
        finally:
            connection.close()
    finally:
        if tmpdir is not None:
            tmpdir.cleanup()


def _decoded_value(name: str, value):
    """Decoded view of one column value.

    BLOBs go through ``decode_attribute`` (binary SID/GUID/FILETIME/UAC/...).
    Text SIDs/GUIDs in a dump are already in decoded form and pass through
    unchanged. Integer FILETIME/UAC/groupType columns are packed back to
    their binary form so ``decode_attribute`` produces the semantic value;
    the raw integer stays in ``raw`` either way. NULL stays ``None``.
    Out-of-range UAC/groupType integers (negative or above 32 bits) are
    never masked/wrapped down to 32 bits -- that would turn e.g. -1 into
    "all flags set"; they pass through as the raw int instead.
    """
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, bytes):
        return decode_attribute(name, value)
    if isinstance(value, int):
        lowered = name.lower()
        if lowered in FILETIME_ATTRS:
            return filetime_to_iso(value)
        if lowered in ("useraccountcontrol", "grouptype"):
            if 0 <= value <= 0xFFFFFFFF:
                return decode_attribute(name, struct.pack("<I", value))
            return value
    return value


def _attribute(name: str, value) -> AttributeValue:
    return AttributeValue(
        name=name,
        raw=[value],
        decoded=[_decoded_value(name, value)],
        binary=isinstance(value, bytes),
        digests=[hashlib.sha256(value).hexdigest()
                 if isinstance(value, bytes) else ""],
    )


def _as_text(value) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    else:
        text = str(value)
    return text or None


def _normalize_row(table, columns, values, rowid, ref) -> DirectoryObject:
    object_type = TABLE_TYPE_MAP.get(table.lower(), "sqlite_row")
    attributes: dict[str, AttributeValue] = {}
    lowered_decoded: dict[str, object] = {}
    for name, value in zip(columns, values):
        attribute = _attribute(name, value)
        existing = attributes.get(name)
        if existing is None:
            attributes[name] = attribute
        else:  # duplicate column name: merge, never drop a value
            existing.raw.extend(attribute.raw)
            existing.decoded.extend(attribute.decoded)
            existing.digests.extend(attribute.digests)
            existing.binary = existing.binary or attribute.binary
        lowered_decoded.setdefault(name.lower(), attribute.decoded[0])

    dn = None
    for candidate_name in ("distinguishedname", "name"):
        dn = _as_text(lowered_decoded.get(candidate_name))
        if dn is not None:
            break
    if dn is None:
        dn = f"{table}:{rowid}"

    if object_type == "sqlite_row":
        table_attribute = _attribute("table", table)
        existing = attributes.get("table")
        if existing is None:
            attributes["table"] = table_attribute
        else:
            existing.raw.extend(table_attribute.raw)
            existing.decoded.extend(table_attribute.decoded)
            existing.digests.extend(table_attribute.digests)

    return DirectoryObject(
        dn=dn,
        object_classes=[object_type],
        attributes=attributes,
        source=ref,
        object_type=object_type,
        object_guid=_as_text(lowered_decoded.get("objectguid")),
        object_sid=_as_text(lowered_decoded.get("objectsid")),
    )


def _quote(table: str) -> str:
    return '"' + table.replace('"', '""') + '"'


class SqliteLdapExtractor:
    name = "sqlite_ldap"
    version = "1.0.0"

    def __init__(self):
        # Tables excluded from objects (currently sqlite_sequence); ``ignored``
        # is the same list under a shorter alias. Both are repopulated
        # in-place on every introspection so repeated extracts never pile up.
        self.ignored_tables: list[str] = []
        self.ignored = self.ignored_tables
        self.tables: list[str] = []

    def _introspect(self, connection: sqlite3.Connection) -> list[str]:
        try:
            rows = connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name"
            ).fetchall()
        except sqlite3.Error as exc:
            raise ValueError(f"invalid SQLite database: {exc}") from exc
        tables = [str(row[0]) for row in rows]
        self.ignored_tables.clear()
        self.ignored_tables.extend(
            t for t in tables if t.lower() in IGNORED_TABLES)
        self.tables.clear()
        self.tables.extend(t for t in tables if t.lower() not in IGNORED_TABLES)
        return list(self.tables)

    def detect(self, source: Source) -> DetectionResult:
        return detect_source(Path(source))

    def validate(self, source: Source) -> list[ParseIssue]:
        try:
            with _open_readonly(Path(source)) as connection:
                self._introspect(connection)
        except (ValueError, OSError) as exc:
            return [ParseIssue("error", "invalid_sqlite_ldap", str(exc))]
        return []

    def extract(self, source: Source, options: dict) -> Iterator[DirectoryObject]:
        path = Path(source)
        options = options if isinstance(options, dict) else {}
        ref = source_ref(path, "sqlite_ldap", options.get("artifact_time"))
        with _open_readonly(path) as connection:
            try:
                for table in self._introspect(connection):
                    yield from self._extract_table(connection, table, ref)
            except sqlite3.Error as exc:
                raise ValueError(f"invalid SQLite database: {exc}") from exc

    def _extract_table(self, connection, table, ref) -> Iterator[DirectoryObject]:
        # Unbounded SELECT * (no LIMIT): the row count of a table is not
        # capped here; downstream pipeline enforcement (default
        # 1,000,000-record cap in core/pipeline.py) bounds the total.
        quoted = _quote(table)
        try:
            cursor = connection.execute(
                f"SELECT rowid AS __sqlite_rowid__, * FROM {quoted}")
        except sqlite3.OperationalError as exc:
            if "rowid" not in str(exc).lower():
                raise
            # WITHOUT ROWID table: fall back to 1-based enumeration.
            cursor = connection.execute(f"SELECT * FROM {quoted}")
            columns = [column[0] for column in cursor.description]
            for index, row in enumerate(cursor, 1):
                yield _normalize_row(table, columns, row, index, ref)
            return
        columns = [column[0] for column in cursor.description][1:]
        for row in cursor:
            yield _normalize_row(table, columns, row[1:], row[0], ref)

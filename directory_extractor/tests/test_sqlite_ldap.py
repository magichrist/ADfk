import hashlib
import json
import shutil
import sqlite3
import struct
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from directory_extractor.core.detection import detect_source
from directory_extractor.core.pipeline import ExtractionPipeline
from directory_extractor.core.registry import ParserRegistry
from directory_extractor.decoders.binary import decode_group_type, decode_uac
from directory_extractor.parsers.sqlite_ldap import SqliteLdapExtractor

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REPO_ROOT = Path(__file__).resolve().parents[3]
CORPUS_DB = (
    REPO_ROOT / "AD" / "File" / "gpos" / "ldap" / "sevenkingdoms.local.sqlite"
)

GPO_GUID = "542ad5a4-e6c5-46e3-b55a-8039c12b0b1f"
OU_GUID = "2285defd-6646-41a3-9b13-d575ab070de8"
OU_SID = "S-1-5-21-3939040324-2516787108-1800763491-1101"
GPO_DN = ("CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,"
          "CN=System,DC=sevenkingdoms,DC=local")
OU_DN = "OU=Domain Controllers,DC=sevenkingdoms,DC=local"

SID_BYTES = bytes([1, 5, 0, 0, 0, 0, 0, 5]) + b"".join(
    struct.pack("<I", value) for value in (21, 1000, 2000, 3000, 1101))
SID_TEXT = "S-1-5-21-1000-2000-3000-1101"
GUID_BYTES = bytes(range(16))
GUID_TEXT = "03020100-0504-0706-0809-0a0b0c0d0e0f"


def _build_synthetic_db(path: Path) -> Path:
    connection = sqlite3.connect(path)
    try:
        connection.executescript(
            """
            CREATE TABLE gpos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                distinguishedName TEXT,
                objectGUID TEXT,
                displayName TEXT,
                extra TEXT
            );
            CREATE TABLE ous (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                distinguishedName TEXT,
                objectGUID TEXT,
                objectSid TEXT,
                name TEXT
            );
            CREATE TABLE widgets (
                id INTEGER PRIMARY KEY,
                name TEXT,
                colour TEXT
            );
            """
        )
        connection.execute(
            "INSERT INTO gpos (distinguishedName, objectGUID, displayName, extra)"
            " VALUES (?, ?, ?, NULL)",
            (GPO_DN, GPO_GUID, "Default Domain Policy"),
        )
        connection.execute(
            "INSERT INTO ous (distinguishedName, objectGUID, objectSid, name)"
            " VALUES (?, ?, ?, ?)",
            (OU_DN, OU_GUID, OU_SID, "Domain Controllers"),
        )
        connection.executemany(
            "INSERT INTO widgets (id, name, colour) VALUES (?, ?, ?)",
            [(10, "gear", "brass"), (11, None, "iron")],
        )
        connection.commit()
    finally:
        connection.close()
    return path


class TestSqliteLdap(unittest.TestCase):
    def setUp(self):
        self.extractor = SqliteLdapExtractor()

    def test_synthetic_known_and_unknown_tables(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _build_synthetic_db(Path(tmp) / "dump.sqlite")
            objects = list(self.extractor.extract(path, {}))
            self.assertEqual(self.extractor.validate(path), [])

        self.assertEqual(len(objects), 4)
        self.assertEqual(Counter(o.object_type for o in objects),
                         Counter({"gpo": 1, "ou": 1, "sqlite_row": 2}))

        gpo = next(o for o in objects if o.object_type == "gpo")
        self.assertEqual(gpo.dn, GPO_DN)
        self.assertEqual(gpo.object_guid, GPO_GUID)
        self.assertIsNone(gpo.object_sid)
        self.assertEqual(gpo.object_classes, ["gpo"])
        self.assertEqual(gpo.attributes["displayName"].decoded,
                         ["Default Domain Policy"])
        self.assertEqual(gpo.attributes["objectGUID"].decoded, [GPO_GUID])
        self.assertEqual(gpo.attributes["objectGUID"].raw, [GPO_GUID])
        # NULL is never silently dropped.
        self.assertEqual(gpo.attributes["extra"].decoded, [None])
        self.assertEqual(gpo.attributes["extra"].raw, [None])

        ou = next(o for o in objects if o.object_type == "ou")
        self.assertEqual(ou.dn, OU_DN)  # distinguishedName beats name
        self.assertEqual(ou.object_guid, OU_GUID)
        self.assertEqual(ou.object_sid, OU_SID)
        self.assertEqual(ou.attributes["objectSid"].decoded, [OU_SID])
        self.assertEqual(ou.attributes["objectSid"].raw, [OU_SID])
        self.assertEqual(ou.attributes["name"].decoded, ["Domain Controllers"])

        widgets = [o for o in objects if o.object_type == "sqlite_row"]
        self.assertEqual(len(widgets), 2)
        for widget in widgets:
            self.assertEqual(widget.attributes["table"].decoded, ["widgets"])
            self.assertEqual(widget.attributes["table"].raw, ["widgets"])
            self.assertEqual(widget.object_classes, ["sqlite_row"])
        # DN fallback: name column, then f"{table}:{rowid}".
        self.assertEqual([w.dn for w in widgets], ["gear", "widgets:11"])
        self.assertEqual(widgets[0].attributes["colour"].decoded, ["brass"])
        self.assertEqual(widgets[1].attributes["name"].decoded, [None])
        self.assertEqual(widgets[1].attributes["colour"].decoded, ["iron"])

        self.assertEqual(self.extractor.ignored_tables, ["sqlite_sequence"])
        json.dumps([o.to_dict() for o in objects])

        for obj in objects:
            self.assertEqual(obj.source.source_type, "sqlite_ldap")
            self.assertEqual(obj.source.source_name, "dump.sqlite")

    def test_known_table_type_map(self):
        expected = {
            "domain": "domain",
            "gpos": "gpo",
            "ous": "ou",
            "trustees": "trustee",
            "wmi_filters": "wmi_filter",
            "printers": "printer",
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "known.sqlite"
            connection = sqlite3.connect(path)
            try:
                for table in expected:
                    connection.execute(
                        f'CREATE TABLE "{table}"'
                        " (id INTEGER PRIMARY KEY, distinguishedName TEXT)")
                    connection.execute(
                        f'INSERT INTO "{table}" VALUES (1, ?)',
                        (f"CN={table},DC=example,DC=local",))
                connection.commit()
            finally:
                connection.close()
            objects = list(self.extractor.extract(path, {}))
        self.assertEqual(len(objects), len(expected))
        self.assertEqual(
            {o.attributes["distinguishedName"].decoded[0].split(",")[0][3:]: o.object_type
             for o in objects},
            expected,
        )
        self.assertEqual(self.extractor.ignored_tables, [])

    def test_binary_sid_guid_and_filetime_columns_decoded(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blobs.sqlite"
            connection = sqlite3.connect(path)
            try:
                connection.execute(
                    "CREATE TABLE trustees ("
                    " id INTEGER PRIMARY KEY,"
                    " distinguishedName TEXT,"
                    " objectSid BLOB,"
                    " objectGUID BLOB,"
                    " lastLogon BLOB,"
                    " accountExpires INTEGER,"
                    " weirdBlob BLOB)"
                )
                connection.execute(
                    "INSERT INTO trustees VALUES (1, ?, ?, ?, ?, ?, ?)",
                    ("CN=Admins,DC=example,DC=local", SID_BYTES, GUID_BYTES,
                     struct.pack("<Q", 0), 0, b"\xff\x00"),
                )
                connection.commit()
            finally:
                connection.close()
            objects = list(self.extractor.extract(path, {}))

        self.assertEqual(len(objects), 1)
        obj = objects[0]
        self.assertEqual(obj.object_type, "trustee")
        self.assertEqual(obj.object_sid, SID_TEXT)
        self.assertEqual(obj.object_guid, GUID_TEXT)
        self.assertEqual(obj.attributes["objectSid"].decoded, [SID_TEXT])
        self.assertEqual(obj.attributes["objectSid"].raw, [SID_BYTES])
        self.assertTrue(obj.attributes["objectSid"].binary)
        self.assertEqual(obj.attributes["objectSid"].digests,
                         [hashlib.sha256(SID_BYTES).hexdigest()])
        self.assertEqual(obj.attributes["objectGUID"].decoded, [GUID_TEXT])
        self.assertEqual(obj.attributes["lastLogon"].decoded,
                         ["1601-01-01T00:00:00Z"])
        self.assertEqual(obj.attributes["accountExpires"].decoded,
                         ["1601-01-01T00:00:00Z"])
        self.assertEqual(obj.attributes["accountExpires"].raw, [0])
        # Unknown binary attributes are preserved untouched.
        self.assertEqual(obj.attributes["weirdBlob"].decoded, [b"\xff\x00"])
        self.assertEqual(obj.attributes["weirdBlob"].raw, [b"\xff\x00"])
        json.dumps(obj.to_dict())

    def test_read_only_no_sidecars_hash_and_mtime_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _build_synthetic_db(Path(tmp) / "dump.sqlite")
            before_hash = hashlib.sha256(path.read_bytes()).hexdigest()
            before_mtime = path.stat().st_mtime_ns
            before_listing = sorted(p.name for p in Path(tmp).iterdir())

            list(self.extractor.extract(path, {}))
            self.extractor.validate(path)
            # A second extract on the same instance must not duplicate
            # the ignored-tables list.
            list(self.extractor.extract(path, {}))

            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                             before_hash)
            self.assertEqual(path.stat().st_mtime_ns, before_mtime)
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()),
                             before_listing)
            for suffix in ("-wal", "-shm", "-journal"):
                self.assertFalse(Path(str(path) + suffix).exists(), suffix)
        self.assertEqual(self.extractor.ignored_tables, ["sqlite_sequence"])

    def test_wal_mode_db_without_wal_creates_no_sidecars(self):
        # A WAL-mode database whose writer closed cleanly has no -wal
        # sibling, but the file header still says WAL: plain mode=ro
        # would create -shm/-wal sidecars next to the source (and fail
        # on read-only media). Extraction must create none of them.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wal.sqlite"
            connection = sqlite3.connect(path)
            try:
                mode = connection.execute(
                    "PRAGMA journal_mode=WAL").fetchone()[0]
                self.assertEqual(mode, "wal")
                connection.execute(
                    "CREATE TABLE widgets (id INTEGER PRIMARY KEY, name TEXT)")
                connection.executemany(
                    "INSERT INTO widgets VALUES (?, ?)",
                    [(1, "gear"), (2, "spring")])
                connection.commit()
            finally:
                connection.close()
            # Last writer closing checkpoints and removes the sidecars.
            self.assertFalse(Path(str(path) + "-wal").exists())
            before_listing = sorted(p.name for p in Path(tmp).iterdir())
            before_hash = hashlib.sha256(path.read_bytes()).hexdigest()

            self.assertEqual(self.extractor.validate(path), [])
            objects = list(self.extractor.extract(path, {}))

            self.assertEqual([o.dn for o in objects], ["gear", "spring"])
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()),
                             before_listing)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                             before_hash)
            for suffix in ("-wal", "-shm", "-journal"):
                self.assertFalse(Path(str(path) + suffix).exists(), suffix)

            # Same database on read-only media: still extracts, because
            # immutable=1 never needs a writable directory.
            Path(tmp).chmod(0o555)
            try:
                objects = list(self.extractor.extract(path, {}))
            finally:
                Path(tmp).chmod(0o755)
            self.assertEqual([o.dn for o in objects], ["gear", "spring"])
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()),
                             before_listing)

    def test_wal_uncheckpointed_rows_readonly_dir_no_new_sidecars(self):
        # Rows that live only in the -wal file (never checkpointed) must
        # still be extracted when the source directory is read-only:
        # immutable=1 would miss those rows, and mode=ro in place would
        # need to create/read a -shm next to the source. The extractor
        # must snapshot db+wal to a temp copy instead, leaving the
        # source directory listing and file contents untouched.
        with tempfile.TemporaryDirectory() as tmp:
            staging = Path(tmp) / "staging"
            staging.mkdir()
            source = staging / "wal.sqlite"
            connection = sqlite3.connect(source)
            try:
                mode = connection.execute(
                    "PRAGMA journal_mode=WAL").fetchone()[0]
                self.assertEqual(mode, "wal")
                connection.execute(
                    "CREATE TABLE widgets (id INTEGER PRIMARY KEY, name TEXT)")
                connection.execute(
                    "INSERT INTO widgets VALUES (1, 'base')")
                connection.commit()
                connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                connection.execute(
                    "INSERT INTO widgets VALUES (2, 'walonly')")
                connection.commit()
                # Writer still open and idle: row 2 lives only in -wal.
                self.assertTrue(Path(str(source) + "-wal").exists())
                # Crash-like copy of a quiescent live database: db+wal,
                # deliberately no -shm next to the copied source.
                media = Path(tmp) / "media"
                media.mkdir()
                path = media / "wal.sqlite"
                shutil.copyfile(source, path)
                shutil.copyfile(str(source) + "-wal", str(path) + "-wal")
            finally:
                connection.close()

            path.chmod(0o444)
            Path(str(path) + "-wal").chmod(0o444)
            before_listing = sorted(p.name for p in media.iterdir())
            before_hashes = {
                p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                for p in sorted(media.iterdir())}
            media.chmod(0o555)
            try:
                self.assertEqual(self.extractor.validate(path), [])
                objects = list(self.extractor.extract(path, {}))
            finally:
                media.chmod(0o755)

            self.assertEqual([o.dn for o in objects], ["base", "walonly"])
            self.assertEqual(sorted(p.name for p in media.iterdir()),
                             before_listing)
            self.assertEqual(
                {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in sorted(media.iterdir())},
                before_hashes)
            for suffix in ("-shm", "-journal"):
                self.assertFalse(Path(str(path) + suffix).exists(), suffix)

    def test_wal_only_rows_metadata_hash_covers_wal_deterministically(self):
        with tempfile.TemporaryDirectory() as tmp:
            staging = Path(tmp) / "staging"
            staging.mkdir()
            source = staging / "wal.sqlite"
            connection = sqlite3.connect(source)
            try:
                self.assertEqual(
                    connection.execute("PRAGMA journal_mode=WAL").fetchone()[0],
                    "wal")
                connection.execute(
                    "CREATE TABLE widgets (id INTEGER PRIMARY KEY, name TEXT)")
                connection.execute("INSERT INTO widgets VALUES (1, 'base')")
                connection.commit()
                connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                connection.execute("INSERT INTO widgets VALUES (2, 'walonly')")
                connection.commit()
                self.assertTrue(Path(str(source) + "-wal").exists())
                media = Path(tmp) / "media"
                media.mkdir()
                path = media / "wal.sqlite"
                shutil.copyfile(source, path)
                shutil.copyfile(str(source) + "-wal", str(path) + "-wal")
            finally:
                connection.close()

            main_only = hashlib.sha256(path.read_bytes()).hexdigest()
            registry = ParserRegistry()
            registry.register(SqliteLdapExtractor())
            results = [ExtractionPipeline(registry).run(path, parser_name="sqlite_ldap")
                       for _ in range(2)]
            self.assertEqual([o.dn for o in results[0].objects],
                             ["base", "walonly"])
            self.assertNotEqual(results[0].metadata.source_sha256, main_only)
            self.assertEqual(results[0].metadata.source_sha256,
                             results[1].metadata.source_sha256)
            self.assertEqual(
                results[0].metadata.source_sha256,
                hashlib.sha256(path.read_bytes()
                               + Path(str(path) + "-wal").read_bytes()).hexdigest())

    def test_uac_grouptype_int_boundaries(self):
        values = [0, 0xFFFFFFFF, -1, 2 ** 32 + 512]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "flags.sqlite"
            connection = sqlite3.connect(path)
            try:
                connection.execute(
                    "CREATE TABLE flaggy ("
                    " id INTEGER PRIMARY KEY,"
                    " distinguishedName TEXT,"
                    " userAccountControl INTEGER,"
                    " groupType INTEGER)")
                connection.executemany(
                    "INSERT INTO flaggy VALUES (?, ?, ?, ?)",
                    [(index, f"CN=boundary{index},DC=example,DC=local",
                      value, value)
                     for index, value in enumerate(values)])
                connection.commit()
            finally:
                connection.close()
            objects = list(self.extractor.extract(path, {}))

        self.assertEqual(len(objects), len(values))
        by_dn = {o.dn: o for o in objects}
        for index, value in enumerate(values):
            obj = by_dn[f"CN=boundary{index},DC=example,DC=local"]
            uac = obj.attributes["userAccountControl"]
            group = obj.attributes["groupType"]
            self.assertEqual(uac.raw, [value])
            self.assertEqual(group.raw, [value])
            if 0 <= value <= 0xFFFFFFFF:
                self.assertEqual(uac.decoded, [decode_uac(value)])
                self.assertEqual(group.decoded, [decode_group_type(value)])
            else:
                # Out of range: never masked/wrapped to 32 bits
                # (-1 must not become "all flags"); raw int passthrough.
                self.assertEqual(uac.decoded, [value])
                self.assertEqual(group.decoded, [value])
            json.dumps(obj.to_dict())

    def test_uac_grouptype_non_int_passthrough(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "flagtext.sqlite"
            connection = sqlite3.connect(path)
            try:
                # Typeless columns (no affinity) keep the stored type.
                connection.execute(
                    "CREATE TABLE flaggy ("
                    " id INTEGER PRIMARY KEY,"
                    " distinguishedName TEXT,"
                    " userAccountControl,"
                    " groupType)")
                connection.executemany(
                    "INSERT INTO flaggy VALUES (?, ?, ?, ?)",
                    [(1, "CN=text,DC=example,DC=local", "512", "2"),
                     (2, "CN=float,DC=example,DC=local", 512.5, 2.5)])
                connection.commit()
            finally:
                connection.close()
            objects = list(self.extractor.extract(path, {}))

        by_dn = {o.dn: o for o in objects}
        text_obj = by_dn["CN=text,DC=example,DC=local"]
        self.assertEqual(
            text_obj.attributes["userAccountControl"].decoded, ["512"])
        self.assertEqual(text_obj.attributes["groupType"].decoded, ["2"])
        float_obj = by_dn["CN=float,DC=example,DC=local"]
        self.assertEqual(
            float_obj.attributes["userAccountControl"].decoded, [512.5])
        self.assertEqual(float_obj.attributes["groupType"].decoded, [2.5])

    def test_detection_by_magic_not_extension_or_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _build_synthetic_db(Path(tmp) / "misleading.ldif")
            result = detect_source(path)
            self.assertEqual(result.format_id, "sqlite_ldap")
            self.assertEqual(result.confidence, 0.9)
            self.assertEqual(self.extractor.detect(path).format_id, "sqlite_ldap")
            self.assertEqual(self.extractor.detect(path).confidence, 0.9)

            magic_only = Path(tmp) / "magic.bin"
            magic_only.write_bytes(b"SQLite format 3\x00" + b"\x00" * 4096)
            self.assertEqual(detect_source(magic_only).format_id, "sqlite_ldap")
            self.assertEqual(detect_source(magic_only).confidence, 0.9)

            # Magic wins over LDIF-looking trailing text.
            ldif_flavoured = Path(tmp) / "flavoured.txt"
            ldif_flavoured.write_bytes(
                b"SQLite format 3\x00\ndn: CN=X,DC=example\nobjectClass: top\n")
            result = detect_source(ldif_flavoured)
            self.assertEqual(result.format_id, "sqlite_ldap")
            self.assertEqual(result.confidence, 0.9)

            # Truncated magic (no trailing NUL) is not SQLite.
            truncated = Path(tmp) / "truncated.bin"
            truncated.write_bytes(b"SQLite format 3")
            self.assertEqual(detect_source(truncated).format_id, "unknown")

    def test_detection_ldif_zone_bloodhound_html_evtx_unaffected(self):
        with tempfile.TemporaryDirectory() as tmp:
            ldif = Path(tmp) / "x.txt"
            ldif.write_text("dn: CN=A,DC=x\nobjectClass: top\n\n", encoding="utf-8")
            self.assertEqual(detect_source(ldif).format_id, "ldif")

            zone = detect_source(FIXTURES / "example.zone")
            self.assertEqual(zone.format_id, "dns_zone")

            collection = Path(tmp) / "users.json"
            collection.write_text(
                json.dumps({"data": [], "meta": {"type": "users"}}),
                encoding="utf-8")
            result = detect_source(collection)
            self.assertEqual(result.format_id, "bloodhound_json")
            self.assertEqual(result.confidence, 0.95)

            self.assertEqual(detect_source(FIXTURES / "page.html").format_id,
                             "html_page")
            evtx = Path(tmp) / "log.txt"
            evtx.write_bytes(b"ElfFile\x00" + b"\x00" * 4096)
            self.assertEqual(detect_source(evtx).format_id, "evtx")

    def test_validate_and_invalid_inputs_fail_loudly(self):
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "broken.sqlite"
            broken.write_bytes(b"SQLite format 3\x00" + b"\xff" * 4096)
            issues = self.extractor.validate(broken)
            self.assertTrue(any(i.severity == "error" for i in issues))
            with self.assertRaises(ValueError):
                list(self.extractor.extract(broken, {}))

            text = Path(tmp) / "notadb.sqlite"
            text.write_text("hello\n", encoding="utf-8")
            issues = self.extractor.validate(text)
            self.assertTrue(any(i.severity == "error" for i in issues))
            with self.assertRaises(ValueError):
                list(self.extractor.extract(text, {}))

            missing = Path(tmp) / "missing.sqlite"
            issues = self.extractor.validate(missing)
            self.assertTrue(any(i.severity == "error" for i in issues))
            with self.assertRaises(ValueError):
                list(self.extractor.extract(missing, {}))

    def test_without_rowid_table_and_special_char_filename(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "with space?.sqlite"
            connection = sqlite3.connect(path)
            try:
                connection.execute(
                    "CREATE TABLE widgets (id TEXT PRIMARY KEY, colour TEXT)"
                    " WITHOUT ROWID")
                connection.execute(
                    "INSERT INTO widgets VALUES ('w1', 'brass')")
                connection.commit()
            finally:
                connection.close()
            objects = list(self.extractor.extract(path, {}))
        self.assertEqual(len(objects), 1)
        self.assertEqual(objects[0].object_type, "sqlite_row")
        self.assertEqual(objects[0].attributes["table"].decoded, ["widgets"])
        self.assertEqual(objects[0].dn, "widgets:1")
        self.assertEqual(objects[0].attributes["colour"].decoded, ["brass"])

    def test_source_ref_hash_and_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = _build_synthetic_db(Path(tmp) / "dump.sqlite")
            expected = hashlib.sha256(path.read_bytes()).hexdigest()
            obj = list(self.extractor.extract(path, {}))[0]
        self.assertEqual(obj.source.source_sha256, expected)
        self.assertEqual(obj.source.source_path, str(path))
        self.assertEqual(obj.source.source_type, "sqlite_ldap")

    @unittest.skipUnless(CORPUS_DB.is_file(), "SQLite corpus not present")
    def test_corpus_counts_and_read_only(self):
        expected_hash = hashlib.sha256(CORPUS_DB.read_bytes()).hexdigest()
        expected_mtime = CORPUS_DB.stat().st_mtime_ns
        before_listing = sorted(p.name for p in CORPUS_DB.parent.iterdir())

        result = detect_source(CORPUS_DB)
        self.assertEqual(result.format_id, "sqlite_ldap")
        self.assertEqual(result.confidence, 0.9)
        self.assertEqual(self.extractor.validate(CORPUS_DB), [])
        objects = list(self.extractor.extract(CORPUS_DB, {}))

        counts = Counter(o.object_type for o in objects)
        self.assertEqual(counts["domain"], 1)
        self.assertEqual(counts["gpo"], 19)
        self.assertEqual(counts["ou"], 16)
        self.assertEqual(counts["trustee"], 82)
        self.assertEqual(counts["wmi_filter"], 1)
        self.assertEqual(counts["printer"], 1)
        self.assertEqual(len(objects), 120)
        self.assertEqual(self.extractor.ignored_tables, ["sqlite_sequence"])

        domain = next(o for o in objects if o.object_type == "domain")
        self.assertEqual(domain.dn, "DC=sevenkingdoms,DC=local")
        self.assertEqual(domain.object_sid,
                         "S-1-5-21-3939040324-2516787108-1800763491")
        gpo_guids = {o.object_guid for o in objects if o.object_type == "gpo"}
        self.assertIn("542ad5a4-e6c5-46e3-b55a-8039c12b0b1f", gpo_guids)
        # NULL columns from the corpus are preserved, never dropped.
        for gpo in (o for o in objects if o.object_type == "gpo"):
            self.assertIn("gPCUserExtensionNames", gpo.attributes)
        json.dumps([o.to_dict() for o in objects])

        self.assertEqual(hashlib.sha256(CORPUS_DB.read_bytes()).hexdigest(),
                         expected_hash)
        self.assertEqual(CORPUS_DB.stat().st_mtime_ns, expected_mtime)
        self.assertEqual(sorted(p.name for p in CORPUS_DB.parent.iterdir()),
                         before_listing)
        for suffix in ("-wal", "-shm", "-journal"):
            self.assertFalse(Path(str(CORPUS_DB) + suffix).exists(), suffix)


if __name__ == "__main__":
    unittest.main()

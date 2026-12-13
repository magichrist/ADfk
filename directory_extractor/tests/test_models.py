import base64
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from directory_extractor.core.metadata import new_metadata, sha256_file, source_ref
from directory_extractor.core.models import (
    AttributeValue, DirectoryObject, DnsRecord,
    ExtractionResult, ExtractionStats, SourceRef,
)

FIXTURE = Path(__file__).parent / "fixtures" / "basic.ldif"


class TestModels(unittest.TestCase):
    def test_binary_attribute_serialization(self):
        obj = DirectoryObject(
            dn="CN=Alice,DC=example,DC=com",
            object_classes=["top", "person", "user"],
            attributes={
                "objectSid": AttributeValue(
                    name="objectSid",
                    raw=[b"\x01\x02\x00\x00\x00\x00\x00\x05\x21\x00\x00\x00"],
                    decoded=["S-1-5-33"],
                    binary=True,
                    digests=["abc123"],
                )
            },
            source=SourceRef("ldif", "users.ldif", "deadbeef"),
        )
        data = obj.to_dict()
        self.assertEqual(data["object_type"], "unknown")
        self.assertEqual(data["attributes"]["objectSid"], ["S-1-5-33"])
        raw = data["raw_attributes"]["objectSid"][0]
        self.assertEqual(base64.b64decode(raw["base64"]),
                         b"\x01\x02\x00\x00\x00\x00\x00\x05\x21\x00\x00\x00")

    def test_undecoded_binary_attributes_are_json_safe(self):
        import json

        obj = DirectoryObject(
            dn="CN=Pic,DC=example,DC=com",
            object_classes=["top"],
            attributes={"jpegPhoto": AttributeValue(
                "jpegPhoto", raw=[b"\xff\xd8"], decoded=[b"\xff\xd8"], binary=True)},
            source=SourceRef("ldif", "pic.ldif", "deadbeef"),
        )
        data = obj.to_dict()
        json.dumps(data)  # must not raise
        self.assertEqual(data["attributes"]["jpegPhoto"][0]["base64"], "/9g=")

    def test_dns_record_serialization(self):
        rec = DnsRecord("example.com", "dc01.example.com", "A", "IN", 3600,
                        {"address": "192.168.10.10"}, "zone_file", "hash")
        data = rec.to_dict()
        self.assertEqual(data["rdata"], {"address": "192.168.10.10"})
        self.assertEqual(data["ttl"], 3600)

    def test_dns_record_bytes_rdata_is_json_safe(self):
        rec = DnsRecord("example.com", "dc01.example.com", "A", "IN", 3600,
                        {"address": b"\x01\x02", "nested": {"blob": b"\xff"}},
                        "zone_file", "hash")
        data = rec.to_dict()
        json.dumps(data)  # must not raise on bytes rdata
        self.assertEqual(data["rdata"]["address"]["base64"], "AQI=")
        self.assertEqual(data["rdata"]["nested"]["blob"]["base64"], "/w==")

    def test_sha256_file_folds_wal_and_journal_not_shm(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "db.sqlite"
            path.write_bytes(b"main")
            Path(str(path) + "-wal").write_bytes(b"wal")
            Path(str(path) + "-journal").write_bytes(b"journal")
            Path(str(path) + "-shm").write_bytes(b"shm")
            self.assertEqual(sha256_file(path),
                             hashlib.sha256(b"mainwaljournal").hexdigest())
            self.assertEqual(new_metadata(path, "sqlite_ldap", "sqlite_ldap",
                                          "1.0.0").source_sha256,
                             hashlib.sha256(b"mainwaljournal").hexdigest())

    def test_ldap_source_name_is_sanitized(self):
        uri = "ldaps://user:pass@dc01.example.com:636/DC=x?bind=1"
        meta = new_metadata(uri, "live_ldap", "live_ldap", "1.0.0")
        self.assertEqual(meta.source_name, "ldaps://dc01.example.com:636")
        ref = source_ref(uri, "live_ldap")
        self.assertEqual(ref.source_name, "ldaps://dc01.example.com:636")
        meta = new_metadata("ldap://user@dc01.example.com", "live_ldap",
                            "live_ldap", "1.0.0")
        self.assertEqual(meta.source_name, "ldap://dc01.example.com")

    def test_metadata_uses_source_hash(self):
        meta = new_metadata(FIXTURE, "ldif", "ldif", "1.0.0")
        self.assertEqual(meta.source_sha256, sha256_file(FIXTURE))
        self.assertTrue(meta.collected_at.endswith("Z"))
        self.assertNotEqual(meta.collection_id, "")

    def test_result_to_dict_counts(self):
        meta = new_metadata("users.ldif", "ldif", "ldif", "1.0.0")
        result = ExtractionResult(meta, [], [], [], ExtractionStats(), [])
        data = result.to_dict()
        self.assertEqual(data["metadata"]["schema_version"], "1")
        self.assertEqual(data["stats"]["objects_extracted"], 0)


if __name__ == "__main__":
    unittest.main()

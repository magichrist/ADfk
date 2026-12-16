import base64
import tempfile
import unittest
from pathlib import Path

from directory_extractor.parsers.ldap.ldif import LdifExtractor, _classify

FIXTURES = Path(__file__).parent / "fixtures"


class TestLdif(unittest.TestCase):
    def setUp(self):
        self.extractor = LdifExtractor()

    def test_classify_person_and_inetorgperson_are_users(self):
        self.assertEqual(_classify(["top", "person", "inetOrgPerson"]), "user")
        self.assertEqual(_classify(["top", "organizationalPerson"]), "unknown")
        self.assertEqual(_classify(["top", "person", "computer"]), "computer")

    def test_base64_and_multivalued(self):
        objects = list(self.extractor.extract(FIXTURES / "binary.ldif", {}))
        self.assertEqual(len(objects), 1)
        obj = objects[0]
        self.assertEqual(obj.object_sid, "S-1-5-19")
        self.assertEqual(obj.object_guid, "03020100-0504-0706-0809-0a0b0c0d0e0f")
        self.assertIn("ACCOUNTDISABLE", obj.attributes["userAccountControl"].decoded[0])
        raw = obj.to_dict()["raw_attributes"]["jpegPhoto"][0]
        self.assertEqual(base64.b64decode(raw["base64"]), b"\xff\xd8\xff\xe0\x00\x10JFIF\x00")

    def test_folded_lines_and_options(self):
        objects = list(self.extractor.extract(FIXTURES / "folded.ldif", {}))
        obj = objects[0]
        self.assertEqual(obj.attributes["description"].decoded[0],
                         "This value is very long and therefore continues on the next line")
        self.assertEqual(len(obj.attributes["member"].decoded), 2)
        self.assertIn("cn;lang-en", obj.attributes)

    def test_change_record_is_preserved_not_applied(self):
        objects = list(self.extractor.extract(FIXTURES / "changes.ldif", {}))
        obj = objects[0]
        self.assertEqual(obj.attributes["changetype"].decoded, ["modify"])
        self.assertIn("mail", obj.attributes)

    def test_invalid_dn_is_issue_not_crash(self):
        issues = self.extractor.validate(FIXTURES / "invalid.ldif")
        self.assertTrue(any(issue.code == "invalid_dn" for issue in issues))
        objects = list(self.extractor.extract(FIXTURES / "invalid.ldif", {}))
        self.assertEqual(len(objects), 2)

    def test_detection(self):
        result = self.extractor.detect(FIXTURES / "folded.ldif")
        self.assertEqual(result.format_id, "ldif")

    def test_url_value_is_not_fetched(self):
        text = "dn: CN=A,DC=x\nobjectClass: top\nattribute;binary:< file:///etc/passwd\n\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "url.ldif"
            path.write_text(text, encoding="utf-8")
            obj = next(iter(self.extractor.extract(path, {})))
        self.assertEqual(obj.attributes["attribute;binary"].decoded[0], "file:///etc/passwd")


if __name__ == "__main__":
    unittest.main()

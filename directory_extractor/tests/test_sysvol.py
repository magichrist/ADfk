import json
import struct
import tempfile
import unittest
from pathlib import Path

from directory_extractor.parsers.sysvol import SysvolExtractor
from directory_extractor.tests.test_registry_pol import make_entry, make_pol

CORPUS = (Path(__file__).resolve().parents[2] / "File" / "gpos" / "sysvols"
          / "sevenkingdoms.local")
GUID = "{11111111-2222-3333-4444-555555555555}"
SECRET = "SENTINEL-CPASSWORD-VALUE"


def _write(path: Path, content, encoding="utf-8"):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding=encoding)


class TestSysvolSynthetic(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "sysvol"
        policy = self.root / "Policies" / GUID
        _write(policy / "GPT.INI", "[General]\nVersion=7\n")
        pol = make_pol(make_entry("Software\\Policies\\T", "V", 1,
                                  "x".encode("utf-16-le") + b"\x00\x00"))
        _write(policy / "Machine" / "Registry.pol", pol)
        _write(policy / "Machine" / "Preferences" / "Groups" / "Groups.xml",
               '<Groups><Group name="G1"><Properties action="U"/>'
               f'<Members><Member name="u1" action="ADD" cpassword="{SECRET}"/></Members>'
               "</Group></Groups>")
        _write(policy / "Machine" / "Scripts" / "Startup" / "startup.bat",
               "net user x SENTINEL-SCRIPT-PASSWORD\n")
        self.extractor = SysvolExtractor()

    def tearDown(self):
        self.tmp.cleanup()

    def test_extracts_policy_safely(self):
        objects = list(self.extractor.extract(self.root, {}))
        self.assertEqual(len(objects), 1)
        obj = objects[0]
        self.assertEqual(obj.object_type, "gpo")
        self.assertEqual(obj.object_guid, GUID.strip("{}"))
        self.assertEqual(obj.attributes["gpt_version"].decoded, ["7"])
        self.assertTrue(obj.attributes["files"].decoded[0])
        self.assertEqual(obj.attributes["registry_pol_entries"].decoded[0][0]["data"], "x")
        self.assertEqual(obj.attributes["has_cpassword"].decoded, [True])
        self.assertIn("startup.bat", str(obj.attributes["script_names"].decoded))
        blob = json.dumps(obj.to_dict())
        self.assertNotIn(SECRET, blob)
        self.assertNotIn("SENTINEL-SCRIPT-PASSWORD", blob)
        self.assertNotIn("cpassword", blob.lower().replace("has_cpassword", ""))

    def test_symlinked_policy_dir_outside_tree_not_inventoried(self):
        outside_guid = "{99999999-8888-7777-6666-555555555555}"
        link_guid = "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"
        try:
            outside = Path(self.tmp.name) / "outside" / outside_guid
            _write(outside / "GPT.INI", "[General]\nVersion=SENTINEL99\n")
            (self.root / "Policies" / link_guid).symlink_to(
                outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        objects = list(self.extractor.extract(self.root, {}))
        guids = {o.object_guid for o in objects}
        self.assertEqual(guids, {GUID.strip("{}")})
        blob = json.dumps([o.to_dict() for o in objects])
        self.assertNotIn("SENTINEL99", blob)

    def test_symlinked_policies_root_not_inventoried(self):
        with tempfile.TemporaryDirectory() as tmp:
            outside_policies = Path(tmp) / "outside-policies"
            policy = outside_policies / GUID
            _write(policy / "GPT.INI", "[General]\nVersion=99\n")
            root = Path(tmp) / "root"
            root.mkdir()
            try:
                (root / "Policies").symlink_to(outside_policies,
                                                target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            self.assertEqual(list(SysvolExtractor().extract(root, {})), [])

    def test_symlinked_gpt_ini_skipped(self):
        policy = self.root / "Policies" / "{BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF}"
        policy.mkdir(parents=True)
        outside_ini = Path(self.tmp.name) / "outside.ini"
        _write(outside_ini, "[General]\nVersion=99\n")
        try:
            (policy / "GPT.INI").symlink_to(outside_ini)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")
        obj = next(o for o in self.extractor.extract(self.root, {})
                   if o.object_guid == "BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF")
        self.assertEqual(obj.attributes["gpt_version"].decoded, [None])

    def test_truncated_gpt_ini_still_yields_policy(self):
        bad = self.root / "Policies" / "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"
        _write(bad / "GPT.INI", "not an ini at all [[[")
        objects = list(self.extractor.extract(self.root, {}))
        self.assertEqual(len(objects), 2)


@unittest.skipUnless(CORPUS.exists(), "SYSVOL corpus not present")
class TestSysvolCorpus(unittest.TestCase):
    def setUp(self):
        self.extractor = SysvolExtractor()

    def test_corpus_policies(self):
        objects = list(self.extractor.extract(CORPUS, {}))
        self.assertEqual(len(objects), 19)
        for obj in objects:
            self.assertIn("gpt_version", obj.attributes)
            self.assertTrue(obj.attributes["files"].decoded[0])
            json.dumps(obj.to_dict())
        flagged = [o for o in objects if o.attributes["has_cpassword"].decoded == [True]]
        self.assertEqual(len(flagged), 1)
        pol_guid = "04AA4434-1A57-4476-A9F4-CA09493E2E1A"
        pol_obj = next(o for o in objects if o.object_guid == pol_guid)
        self.assertGreaterEqual(len(pol_obj.attributes["registry_pol_entries"].decoded[0]), 1)
        scripts_obj = next(o for o in objects
                           if o.object_guid == "3BEA2CFE-0693-4938-8568-9D43D9C88203")
        self.assertIn("script_names", scripts_obj.attributes)
        blob = json.dumps([o.to_dict() for o in objects])
        self.assertNotIn("P4ssw0rd", blob)


if __name__ == "__main__":
    unittest.main()

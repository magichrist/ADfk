import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from directory_extractor.core.detection import detect_source
from directory_extractor.parsers.bloodhound_json import BloodHoundJsonExtractor

REPO_ROOT = Path(__file__).resolve().parents[3]
CORPUS_DIR = REPO_ROOT / "AD" / "File" / "gpos" / "bloodhound"

USER_SID = "S-1-5-21-1111111111-2222222222-3333333333-1101"
GROUP_SID = "S-1-5-21-1111111111-2222222222-3333333333-1105"
PRIMARY_GROUP_SID = "S-1-5-21-1111111111-2222222222-3333333333-513"
MEMBER_SID = "S-1-5-21-1111111111-2222222222-3333333333-1102"
GUID = "29E057AF-A860-46AF-9EB6-4BD77F94B14C"


def write_collection(directory, filename, meta_type, data):
    path = Path(directory) / filename
    payload = {"data": data,
               "meta": {"type": meta_type, "count": len(data), "version": 5}}
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def user_item(**overrides):
    item = {
        "ObjectIdentifier": USER_SID,
        "PrimaryGroupSID": PRIMARY_GROUP_SID,
        "Properties": {
            "name": "alice@example.local",
            "distinguishedname": "CN=Alice,OU=People,DC=example,DC=local",
            "domain": "example.local",
            "enabled": True,
            "samaccountname": "alice",
            "serviceprincipalnames": ["HTTP/host.example.local"],
            "description": None,
        },
        "Aces": [],
        "IsDeleted": False,
        "IsACLProtected": False,
    }
    item.update(overrides)
    return item


def group_item(**overrides):
    item = {
        "ObjectIdentifier": GROUP_SID,
        "Properties": {
            "name": "admins@example.local",
            "distinguishedname": "CN=Admins,OU=Groups,DC=example,DC=local",
            "domain": "example.local",
        },
        "Members": [{"ObjectIdentifier": MEMBER_SID, "ObjectType": "User"}],
        "Aces": [],
        "IsDeleted": False,
        "IsACLProtected": False,
    }
    item.update(overrides)
    return item


class TestBloodHoundJson(unittest.TestCase):
    def setUp(self):
        self.extractor = BloodHoundJsonExtractor()

    def test_synthetic_user_object(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_collection(tmp, "users.json", "users", [user_item()])
            objects = list(self.extractor.extract(path, {}))
            self.assertEqual(self.extractor.validate(path), [])
        self.assertEqual(len(objects), 1)
        obj = objects[0]
        self.assertEqual(obj.object_type, "user")
        self.assertEqual(obj.dn, "CN=Alice,OU=People,DC=example,DC=local")
        self.assertEqual(obj.object_sid, USER_SID)
        self.assertIsNone(obj.object_guid)
        self.assertEqual(obj.attributes["enabled"].decoded, [True])
        self.assertEqual(obj.attributes["name"].decoded, ["alice@example.local"])
        self.assertEqual(obj.attributes["ObjectIdentifier"].decoded, [USER_SID])
        self.assertEqual(obj.attributes["ObjectIdentifier"].raw, [USER_SID])
        self.assertEqual(obj.attributes["PrimaryGroupSID"].decoded,
                         [PRIMARY_GROUP_SID])
        self.assertEqual(
            [(r.kind, r.target) for r in obj.relationships],
            [("PrimaryGroupOf", PRIMARY_GROUP_SID)],
        )
        self.assertEqual(obj.relationships[0].source, obj.dn)
        self.assertEqual(obj.source.source_type, "bloodhound_json")
        self.assertEqual(obj.source.source_name, "users.json")

    def test_synthetic_group_has_member_relationships(self):
        members = [{"ObjectIdentifier": MEMBER_SID, "ObjectType": "User"},
                   "S-1-5-21-1111111111-2222222222-3333333333-1103"]
        with tempfile.TemporaryDirectory() as tmp:
            path = write_collection(tmp, "groups.json", "groups",
                                    [group_item(Members=members)])
            objects = list(self.extractor.extract(path, {}))
        self.assertEqual(len(objects), 1)
        obj = objects[0]
        self.assertEqual(obj.object_type, "group")
        self.assertEqual(obj.object_sid, GROUP_SID)
        self.assertEqual(
            [(r.kind, r.target, r.source) for r in obj.relationships],
            [("HasMember", MEMBER_SID, obj.dn),
             ("HasMember", "S-1-5-21-1111111111-2222222222-3333333333-1103",
              obj.dn)],
        )

    def test_collection_type_mapping(self):
        expected = {
            "users": "user", "groups": "group", "computers": "computer",
            "ous": "ou", "domains": "domain", "gpos": "gpo",
            "containers": "container",
        }
        for meta_type, object_type in expected.items():
            with self.subTest(meta_type=meta_type):
                item = {
                    "ObjectIdentifier": GUID,
                    "Properties": {
                        "name": "thing@example.local",
                        "distinguishedname": "CN=Thing,DC=example,DC=local",
                    },
                }
                with tempfile.TemporaryDirectory() as tmp:
                    path = write_collection(tmp, "c.json", meta_type, [item])
                    objects = list(self.extractor.extract(path, {}))
                self.assertEqual(len(objects), 1)
                self.assertEqual(objects[0].object_type, object_type)
                self.assertEqual(objects[0].object_classes, [object_type])

    def test_dn_fallback_chain(self):
        items = [
            user_item(ObjectIdentifier=USER_SID),
            user_item(
                ObjectIdentifier="S-1-5-21-1111111111-2222222222-3333333333-1107",
                Properties={"name": "bob@example.local"},
            ),
            user_item(
                ObjectIdentifier="S-1-5-21-1111111111-2222222222-3333333333-1108",
                Properties={},
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = write_collection(tmp, "users.json", "users", items)
            objects = list(self.extractor.extract(path, {}))
        self.assertEqual([o.dn for o in objects], [
            "CN=Alice,OU=People,DC=example,DC=local",
            "bob@example.local",
            "S-1-5-21-1111111111-2222222222-3333333333-1108",
        ])

    def test_identifier_typing(self):
        # GUID-shaped ObjectIdentifier (gpos/containers/ous).
        gpo = {"ObjectIdentifier": GUID,
               "Properties": {"name": "Policy@example.local",
                              "distinguishedname": "CN={29E057AF},CN=Policies,DC=example,DC=local"}}
        # Prefixed, non-anchored SID: preserved raw, not typed as sid/guid.
        prefixed = user_item(ObjectIdentifier="EXAMPLE.LOCAL-S-1-5-20")
        # Identifier carried only in Properties under objectid.
        props_only = {"Properties": {"objectid": MEMBER_SID,
                                     "name": "carol@example.local"}}
        with tempfile.TemporaryDirectory() as tmp:
            gpo_path = write_collection(tmp, "gpos.json", "gpos", [gpo])
            user_path = write_collection(tmp, "users.json", "users",
                                         [prefixed, props_only])
            gpo_obj = list(self.extractor.extract(gpo_path, {}))[0]
            user_objs = list(self.extractor.extract(user_path, {}))
        self.assertEqual(gpo_obj.object_guid, GUID)
        self.assertIsNone(gpo_obj.object_sid)
        self.assertIsNone(user_objs[0].object_sid)
        self.assertIsNone(user_objs[0].object_guid)
        self.assertEqual(user_objs[0].attributes["ObjectIdentifier"].decoded,
                         ["EXAMPLE.LOCAL-S-1-5-20"])
        self.assertEqual(user_objs[1].object_sid, MEMBER_SID)

    def test_aces_and_matches_rules_preserved_without_expansion(self):
        aces = [
            {"RightName": "GenericAll", "IsInherited": False,
             "PrincipalSID": GROUP_SID, "PrincipalType": "Group"},
            {"RightName": "Owns", "IsInherited": True,
             "PrincipalSID": PRIMARY_GROUP_SID, "PrincipalType": "Group"},
        ]
        rules = [{"from": {"type": "Group", "value": GROUP_SID},
                  "to": {"type": "User", "value": USER_SID}}]
        item = user_item(Aces=aces, MatchesRules=rules)
        with tempfile.TemporaryDirectory() as tmp:
            path = write_collection(tmp, "users.json", "users", [item])
            obj = list(self.extractor.extract(path, {}))[0]
        dumped = obj.to_dict()
        json.dumps(dumped)  # must stay JSON serializable end to end
        self.assertEqual(obj.attributes["Aces"].decoded, [2])
        self.assertEqual(
            json.loads(dumped["raw_attributes"]["Aces"][0]["text"]), aces)
        self.assertEqual(obj.attributes["MatchesRules"].decoded, [1])
        self.assertEqual(
            json.loads(dumped["raw_attributes"]["MatchesRules"][0]["text"]),
            rules)
        kinds = {r.kind for r in obj.relationships}
        self.assertNotIn("GenericAll", kinds)
        self.assertNotIn("Owns", kinds)
        self.assertEqual(kinds, {"PrimaryGroupOf"})

    def test_properties_flattened_lists_dicts_and_top_level_fields(self):
        props = {
            "name": "alice@example.local",
            "enabled": True,
            "serviceprincipalnames": ["HTTP/a.example.local", "HTTP/b.example.local"],
            "nested": {"a": 1, "b": [True, None]},
            "description": None,
        }
        item = user_item(Properties=props, IsDeleted=True)
        with tempfile.TemporaryDirectory() as tmp:
            path = write_collection(tmp, "users.json", "users", [item])
            obj = list(self.extractor.extract(path, {}))[0]
        dumped = obj.to_dict()
        self.assertEqual(obj.attributes["serviceprincipalnames"].decoded,
                         ["HTTP/a.example.local", "HTTP/b.example.local"])
        self.assertEqual(obj.attributes["nested"].decoded,
                         [{"a": 1, "b": [True, None]}])
        self.assertEqual(dumped["attributes"]["nested"], [{"a": 1, "b": [True, None]}])
        self.assertEqual(obj.attributes["description"].decoded, [None])
        self.assertEqual(obj.attributes["IsDeleted"].decoded, [True])

    def test_detection_known_and_unknown_meta_type(self):
        with tempfile.TemporaryDirectory() as tmp:
            good = write_collection(tmp, "users.json", "users", [user_item()])
            result = detect_source(good)
            self.assertEqual(result.format_id, "bloodhound_json")
            self.assertEqual(result.confidence, 0.95)
            self.assertEqual(self.extractor.detect(good).format_id,
                             "bloodhound_json")

            unknown = write_collection(tmp, "widgets.json", "widgets",
                                       [user_item()])
            unknown_result = detect_source(unknown)
            self.assertEqual(unknown_result.format_id, "unknown")

            no_meta = Path(tmp) / "nometa.json"
            no_meta.write_text(json.dumps({"data": [user_item()]}),
                               encoding="utf-8")
            self.assertEqual(detect_source(no_meta).format_id, "unknown")

            generic = Path(tmp) / "generic.json"
            generic.write_text(json.dumps({"foo": 1, "bar": [1, 2]}),
                               encoding="utf-8")
            self.assertEqual(detect_source(generic).format_id, "unknown")

    def test_detection_all_known_meta_types(self):
        for meta_type in ("users", "groups", "computers", "ous", "domains",
                          "gpos", "containers"):
            with self.subTest(meta_type=meta_type):
                with tempfile.TemporaryDirectory() as tmp:
                    path = write_collection(tmp, "c.json", meta_type, [])
                    result = detect_source(path)
                self.assertEqual(result.format_id, "bloodhound_json")
                self.assertEqual(result.confidence, 0.95)

    def test_detection_json_with_ldif_and_zone_like_values(self):
        item = user_item(Properties={
            "name": "alice@example.local",
            "description": ("dn: CN=Fake,DC=example,DC=local\n"
                            "objectClass: top\n"
                            "$ORIGIN example.local.\n"
                            "@ IN SOA ns1.example.local. hostmaster.example.local. 1 7200 3600 1209600 3600"),
        })
        with tempfile.TemporaryDirectory() as tmp:
            path = write_collection(tmp, "users.json", "users", [item])
            result = detect_source(path)
            objects = list(self.extractor.extract(path, {}))
        self.assertEqual(result.format_id, "bloodhound_json")
        self.assertEqual(objects[0].attributes["description"].decoded[0],
                         item["Properties"]["description"])

    def test_detection_large_file_meta_beyond_probe(self):
        item = group_item(Properties={
            "name": "big@example.local",
            "distinguishedname": "CN=Big,DC=example,DC=local",
            "description": "x" * 70000,
        })
        with tempfile.TemporaryDirectory() as tmp:
            path = write_collection(tmp, "groups.json", "groups", [item])
            self.assertGreater(path.stat().st_size, 65536)
            result = detect_source(path)
        self.assertEqual(result.format_id, "bloodhound_json")
        self.assertEqual(result.confidence, 0.95)

    def test_detection_large_meta_first_file(self):
        # meta before data, with data large enough to exceed the probe.
        item = {"ObjectIdentifier": "S-1-5-21-1-2-3-1001",
                "Properties": {"name": "big@example.local",
                               "distinguishedname": "CN=Big,DC=example,DC=local",
                               "description": "y" * 70000}}
        payload = {"meta": {"type": "users", "version": 8}, "data": [item]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "meta-first.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            self.assertGreater(path.stat().st_size, 65536)
            result = detect_source(path)
        self.assertEqual(result.format_id, "bloodhound_json")

    def test_unknown_meta_and_malformed_json_fail_loudly(self):
        with tempfile.TemporaryDirectory() as tmp:
            unknown = write_collection(tmp, "widgets.json", "widgets",
                                       [user_item()])
            issues = self.extractor.validate(unknown)
            self.assertTrue(any(i.severity == "error" for i in issues))
            with self.assertRaises(ValueError):
                list(self.extractor.extract(unknown, {}))

            broken = Path(tmp) / "broken.json"
            broken.write_text("{not json", encoding="utf-8")
            self.assertTrue(
                any(i.severity == "error"
                    for i in self.extractor.validate(broken)))
            with self.assertRaises(ValueError):
                list(self.extractor.extract(broken, {}))

    def test_source_ref_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_collection(tmp, "users.json", "users", [user_item()])
            obj = list(self.extractor.extract(path, {}))[0]
            expected = hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(obj.source.source_sha256, expected)
        self.assertEqual(obj.source.source_path, str(path))

    @unittest.skipUnless(list(CORPUS_DIR.glob("*_users.json")),
                         "BloodHound corpus not present")
    def test_corpus_users(self):
        path = sorted(CORPUS_DIR.glob("*_users.json"))[0]
        self.assertEqual(detect_source(path).format_id, "bloodhound_json")
        objects = list(self.extractor.extract(path, {}))
        self.assertEqual(len(objects), 19)
        self.assertTrue(all(o.object_type == "user" for o in objects))

    @unittest.skipUnless(list(CORPUS_DIR.glob("*.json")),
                         "BloodHound corpus not present")
    def test_corpus_all_collections(self):
        type_map = {"users": "user", "groups": "group",
                    "computers": "computer", "ous": "ou", "domains": "domain",
                    "gpos": "gpo", "containers": "container"}
        for path in sorted(CORPUS_DIR.glob("*.json")):
            with self.subTest(path=path.name):
                payload = json.loads(path.read_text(encoding="utf-8"))
                meta_type = payload["meta"]["type"]
                self.assertEqual(detect_source(path).format_id,
                                 "bloodhound_json")
                objects = list(self.extractor.extract(path, {}))
                self.assertEqual(len(objects), len(payload["data"]))
                self.assertTrue(
                    all(o.object_type == type_map[meta_type] for o in objects))
                json.dumps([o.to_dict() for o in objects])


if __name__ == "__main__":
    unittest.main()

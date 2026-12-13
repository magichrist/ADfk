import tempfile
import unittest
from pathlib import Path

from directory_extractor.core.correlation import correlate
from directory_extractor.core.models import (
    AttributeValue, DirectoryObject, DnsRecord, Relationship, SourceRef,
)
from directory_extractor.core.pipeline import ExtractionPipeline
from directory_extractor.core.registry import ParserRegistry

COMPUTER_DN = "CN=DC01,OU=Domain Controllers,DC=example,DC=com"
SRV_OWNER = "_ldap._tcp.dc._msdcs.example.com"


def _source():
    return SourceRef("test", "test", "hash")


def _computer(hostname="dc01.example.com", *, dn=COMPUTER_DN, attr_key="dNSHostName",
              relationships=None, decoded=None):
    if decoded is None:
        decoded = [hostname] if hostname is not None else []
    attributes = {}
    if hostname is not None or decoded:
        attributes[attr_key] = AttributeValue(
            attr_key, raw=list(decoded), decoded=list(decoded))
    attributes["cn"] = AttributeValue("cn", raw=["DC01"], decoded=["DC01"])
    return DirectoryObject(
        dn=dn,
        object_classes=["top", "computer"],
        attributes=attributes,
        source=_source(),
        object_type="computer",
        relationships=list(relationships or []),
    )


def _dns(owner, type_, rdata=None):
    if rdata is None:
        rdata = {"address": "192.168.10.10"} if type_.upper() in ("A", "AAAA") else {}
    return DnsRecord("example.com", owner, type_, "IN", 3600, rdata, "test", "hash")


def _a(owner="dc01.example.com", address="192.168.10.10"):
    return _dns(owner, "A", {"address": address})


def _aaaa(owner="dc01.example.com", address="2001:db8::10"):
    return _dns(owner, "AAAA", {"address": address})


def _srv(owner=SRV_OWNER, target="dc01.example.com"):
    return _dns(owner, "SRV", {
        "priority": 0, "weight": 100, "port": 389, "target": target})


def _key(rel):
    return (rel.source, rel.kind, rel.target.lower(), rel.evidence)


class TestCorrelateEdgeFixes(unittest.TestCase):
    def test_second_object_with_same_dn_still_gets_relationship(self):
        first, second = _computer(), _computer()
        result = correlate([first, second], [_a()])
        self.assertEqual(len(result), 1)
        self.assertEqual(len(first.relationships), 1)
        self.assertEqual(len(second.relationships), 1)

    def test_trailing_dot_owner_variants_deduped(self):
        result = correlate([_computer()],
                           [_a("dc01.example.com"), _a("dc01.example.com.")])
        self.assertEqual(len(result), 1)

    def test_object_without_dn_skipped(self):
        obj = _computer()
        obj.dn = ""
        self.assertEqual(correlate([obj], [_a()]), [])


class TestCorrelateMiniature(unittest.TestCase):
    def test_spec15_miniature(self):
        computer = _computer()
        records = [_a(), _srv()]
        result = correlate([computer], records)
        expected = {
            (COMPUTER_DN, "ResolvesTo", "dc01.example.com", "inferred"),
            (COMPUTER_DN, "advertisedBy", SRV_OWNER, "inferred"),
        }
        actual = {(r.source, r.kind, r.target, r.evidence) for r in result}
        self.assertEqual(actual, expected)
        self.assertEqual(
            {(r.source, r.kind, r.target, r.evidence)
             for r in computer.relationships},
            expected,
        )
        self.assertEqual(len(result), 2)
        self.assertTrue(all(r.evidence == "inferred" for r in result))
        self.assertTrue(all(r.source == COMPUTER_DN for r in result))

    def test_aaaa_also_resolves(self):
        computer = _computer()
        result = correlate([computer], [_aaaa()])
        self.assertEqual(
            result,
            [Relationship(COMPUTER_DN, "ResolvesTo", "dc01.example.com", "inferred")],
        )

    def test_case_insensitive_hostname_owner_and_srv_target(self):
        computer = _computer(hostname="DC01.Example.COM", attr_key="dnshostname")
        records = [
            _dns("dc01.EXAMPLE.com", "a", {"address": "192.168.10.10"}),
            _dns(SRV_OWNER, "srv", {"priority": 0, "weight": 100, "port": 389,
                                    "target": "Dc01.eXample.Com"}),
        ]
        result = correlate([computer], records)
        self.assertEqual({r.kind for r in result}, {"ResolvesTo", "advertisedBy"})
        self.assertTrue(all(r.evidence == "inferred" for r in result))

    def test_bytes_hostname_value_from_base64_style_decoding(self):
        computer = _computer(hostname=None, decoded=[b"dc01.example.com"])
        result = correlate([computer], [_a()])
        self.assertEqual([r.kind for r in result], ["ResolvesTo"])

    def test_trailing_dot_hostname_matches_normalized_owner(self):
        computer = _computer(hostname="dc01.example.com.")
        result = correlate([computer], [_a()])
        self.assertEqual([r.kind for r in result], ["ResolvesTo"])

    def test_no_relationship_without_hostname(self):
        computer = _computer(hostname=None)
        result = correlate([computer], [_a(), _srv()])
        self.assertEqual(result, [])
        self.assertEqual(computer.relationships, [])

    def test_no_relationship_with_empty_hostname_values(self):
        computer = _computer(hostname=None, decoded=[""])
        result = correlate([computer], [_a(), _srv()])
        self.assertEqual(result, [])
        self.assertEqual(computer.relationships, [])

    def test_no_partial_suffix_or_superstring_match(self):
        computer = _computer()
        records = [
            _a(owner="sub.dc01.example.com"),
            _a(owner="example.com"),
            _a(owner="dc01.example.com.evil.example"),
            _a(owner="dc02.example.com"),
            _srv(owner="_ldap._tcp.example.com", target="sub.dc01.example.com"),
            _srv(owner="_ldap._tcp.example.com", target="example.com"),
        ]
        result = correlate([computer], records)
        self.assertEqual(result, [])
        self.assertEqual(computer.relationships, [])

    def test_only_a_aaaa_owner_and_srv_target_types(self):
        computer = _computer()
        records = [
            _dns("dc01.example.com", "TXT", {"strings": ["x"]}),
            _dns("dc01.example.com", "CNAME", {"target": "elsewhere.example.com"}),
            _dns("dc01.example.com", "NS", {"target": "dc01.example.com"}),
            _dns(SRV_OWNER, "MX", {"preference": 10, "exchange": "dc01.example.com"}),
            _dns(SRV_OWNER, "CNAME", {"target": "dc01.example.com"}),
            _dns("other.example.com", "SRV",
                 {"priority": 0, "weight": 1, "port": 389,
                  "target": "dc01.example.com"}),
        ]
        result = correlate([computer], records)
        # Only the SRV-target match correlates; its owner is the target.
        self.assertEqual(
            result,
            [Relationship(COMPUTER_DN, "advertisedBy", "other.example.com", "inferred")],
        )

    def test_deduped_duplicate_records_and_hostnames(self):
        computer = _computer(decoded=["dc01.example.com", "DC01.EXAMPLE.COM",
                                      "dc01.example.com"])
        records = [_a(), _a(), _a(owner="DC01.example.com"), _srv(), _srv()]
        result = correlate([computer], records)
        keys = [_key(r) for r in result]
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(len(result), 2)
        self.assertEqual(len(computer.relationships), 2)

    def test_repeat_call_does_not_duplicate_object_relationships(self):
        computer = _computer()
        records = [_a(), _srv()]
        first = correlate([computer], records)
        snapshot = list(computer.relationships)
        second = correlate([computer], records)
        self.assertEqual(computer.relationships, snapshot)
        self.assertEqual([_key(r) for r in second], [_key(r) for r in first])

    def test_existing_relationships_preserved_and_not_duplicated(self):
        member = Relationship(COMPUTER_DN, "MemberOf", "CN=Computers,DC=example,DC=com",
                              "observed")
        already = Relationship(COMPUTER_DN, "ResolvesTo", "dc01.example.com", "inferred")
        computer = _computer(relationships=[member, already])
        result = correlate([computer], [_a(), _srv()])
        self.assertIn(member, computer.relationships)
        self.assertEqual(
            [_key(r) for r in computer.relationships].count(_key(already)), 1)
        self.assertEqual({r.kind for r in result}, {"ResolvesTo", "advertisedBy"})

    def test_multiple_objects_each_correlate_independently(self):
        first = _computer()
        second = _computer(dn="CN=DC02,DC=example,DC=com",
                           hostname="dc02.example.com")
        bare = _computer(dn="CN=WS01,DC=example,DC=com", hostname=None)
        result = correlate([first, second, bare],
                           [_a(), _a(owner="dc02.example.com")])
        self.assertEqual(len(result), 2)
        self.assertEqual({r.source for r in result}, {first.dn, second.dn})
        self.assertEqual(len(first.relationships), 1)
        self.assertEqual(len(second.relationships), 1)
        self.assertEqual(bare.relationships, [])

    def test_multiple_hostnames_on_one_object(self):
        computer = _computer(decoded=["dc01.example.com", "alias.example.com"])
        result = correlate([computer],
                           [_a(), _a(owner="alias.example.com"), _srv()])
        self.assertEqual(
            {(r.kind, r.target) for r in result},
            {("ResolvesTo", "dc01.example.com"),
             ("ResolvesTo", "alias.example.com"),
             ("advertisedBy", SRV_OWNER)},
        )

    def test_srv_without_target_and_malformed_rdata_do_not_invent(self):
        computer = _computer()
        records = [
            _dns(SRV_OWNER, "SRV", {}),
            _dns(SRV_OWNER, "SRV", {"target": ""}),
            _dns(SRV_OWNER, "SRV", {"target": None}),
            DnsRecord("example.com", "dc01.example.com", "SRV", "IN", 3600,
                      {"nope": 1}, "test", "hash"),
            _dns("", "SRV", {"priority": 0, "weight": 1, "port": 389,
                             "target": "dc01.example.com"}),
        ]
        result = correlate([computer], records)
        self.assertEqual(result, [])


class _CorrelatingFakeExtractor:
    name = "fake_correlated"

    def detect(self, source):
        from directory_extractor.core.detection import DetectionResult
        return DetectionResult("fake_correlated", 1.0, ["test fixture"])

    def validate(self, source):
        return []

    def extract(self, source, options):
        member = Relationship(
            COMPUTER_DN, "MemberOf", "CN=Servers,DC=example,DC=com", "observed")
        yield _computer(relationships=[member])
        yield _a()
        yield _aaaa()
        yield _srv()


class TestPipelineCorrelation(unittest.TestCase):
    def _run(self, options=None):
        registry = ParserRegistry()
        registry.register(_CorrelatingFakeExtractor())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.fake"
            path.write_bytes(b"fake")
            return ExtractionPipeline(registry).run(
                path, parser_name="fake_correlated", options=options)

    def test_pipeline_correlates_by_default_without_duplicating_internal(self):
        result = self._run()
        keys = [_key(r) for r in result.relationships]
        # Internal MemberOf appears once; A+AAAA owners dedupe to one
        # ResolvesTo; SRV adds advertisedBy.
        self.assertEqual(len(keys), len(set(keys)))
        self.assertEqual(
            {(r.kind, r.target, r.evidence) for r in result.relationships},
            {
                ("MemberOf", "CN=Servers,DC=example,DC=com", "observed"),
                ("ResolvesTo", "dc01.example.com", "inferred"),
                ("advertisedBy", SRV_OWNER, "inferred"),
            },
        )
        self.assertEqual(
            {(r.kind, r.target, r.evidence) for r in result.objects[0].relationships},
            {(r.kind, r.target, r.evidence) for r in result.relationships},
        )

    def test_pipeline_correlate_false_skips_correlation(self):
        result = self._run({"correlate": False})
        self.assertEqual(
            [(r.kind, r.evidence) for r in result.relationships],
            [("MemberOf", "observed")],
        )
        self.assertEqual(
            [(r.kind, r.evidence) for r in result.objects[0].relationships],
            [("MemberOf", "observed")],
        )

    def test_pipeline_correlate_true_explicit(self):
        result = self._run({"correlate": True})
        self.assertEqual(len(result.relationships), 3)


if __name__ == "__main__":
    unittest.main()

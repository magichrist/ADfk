import hashlib
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import dns.exception
import dns.rdata

from directory_extractor.core.detection import detect_source
from directory_extractor.core.models import DnsRecord
from directory_extractor.core.pipeline import ExtractionPipeline
from directory_extractor.core.registry import ParserRegistry
from directory_extractor.parsers.dns_zone import (
    DnsZoneExtractor,
    _infer_origin_candidates,
    rdata_to_dict,
)

FIXTURE = Path(__file__).parent / "fixtures" / "example.zone"
FIXTURES = Path(__file__).parent / "fixtures"
SNAPSHOT = Path(__file__).resolve().parents[2] / "File" / "Domain.dat"
SHA256_RE = re.compile(r"[0-9a-f]{64}")


def _records():
    return list(DnsZoneExtractor().extract(FIXTURE, {}))


class TestDnsZoneFixture(unittest.TestCase):
    def setUp(self):
        self.records = _records()

    def test_record_count_and_type_diversity(self):
        self.assertGreaterEqual(len(self.records), 80)
        self.assertGreaterEqual(len({r.type for r in self.records}), 10)
        self.assertTrue(all(isinstance(r, DnsRecord) for r in self.records))

    def test_fixture_exact_record_and_type_counts(self):
        # Review-fix guard: the origin-retry changes must not alter the
        # current fixture yield (178 records / 63 types).
        self.assertEqual(len(self.records), 178)
        self.assertEqual(len({r.type for r in self.records}), 63)

    def test_all_records_have_provenance_fields(self):
        for record in self.records:
            self.assertEqual(record.zone, "example")
            self.assertEqual(record.klass, "IN")
            self.assertEqual(record.source_type, "dns_zone")
            self.assertIsInstance(record.ttl, int)
            self.assertGreaterEqual(record.ttl, 0)
            self.assertIsNotNone(
                SHA256_RE.fullmatch(record.raw_data_sha256), record.raw_data_sha256
            )
            self.assertTrue(record.owner)

    def test_soa_for_example_with_serial_1(self):
        soa = [r for r in self.records if r.type == "SOA"]
        self.assertEqual(len(soa), 1)
        record = soa[0]
        self.assertEqual(record.owner, "example")
        self.assertEqual(record.zone, "example")
        self.assertEqual(record.ttl, 300)
        self.assertEqual(record.rdata["serial"], 1)
        self.assertEqual(record.rdata["mname"], "ns1.example")
        self.assertEqual(record.rdata["rname"], "hostmaster.example")
        self.assertEqual(record.rdata["refresh"], 2)
        self.assertEqual(record.rdata["retry"], 3)
        self.assertEqual(record.rdata["expire"], 4)
        self.assertEqual(record.rdata["minimum"], 5)

    def test_ns1_a_record(self):
        matches = [
            r for r in self.records
            if r.owner == "ns1.example" and r.type == "A"
        ]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].rdata, {"address": "10.53.0.1"})
        self.assertEqual(matches[0].ttl, 300)

    def test_mx_exchange_and_preference(self):
        mx = [
            r for r in self.records
            if r.type == "MX"
            and r.rdata.get("exchange") == "mail.example"
            and r.rdata.get("preference") == 10
        ]
        self.assertTrue(mx)
        self.assertTrue(all(r.rdata["preference"] == 10 for r in mx))

    def test_srv_structured(self):
        srv = [r for r in self.records if r.type == "SRV"]
        self.assertTrue(srv)
        for record in srv:
            self.assertEqual(
                set(record.rdata), {"priority", "weight", "port", "target"}
            )
        srv02 = [r for r in srv if r.owner == "srv02.example"]
        self.assertEqual(len(srv02), 1)
        self.assertEqual(srv02[0].rdata, {
            "priority": 65535,
            "weight": 65535,
            "port": 65535,
            "target": "old-slow-box.example.com",
        })

    def test_txt_strings(self):
        matches = [
            r for r in self.records
            if r.type == "TXT" and r.owner == "a.example"
        ]
        self.assertEqual(len(matches), 1)
        self.assertIn("foo foo foo", matches[0].rdata["strings"])

    def test_unknownish_types_preserve_text_and_sha256(self):
        gpos = [r for r in self.records if r.type == "GPOS"]
        self.assertTrue(gpos)
        for record in gpos:
            self.assertIn("text", record.rdata)
            self.assertIn("raw_sha256", record.rdata)
            self.assertIsNotNone(SHA256_RE.fullmatch(record.rdata["raw_sha256"]))
            self.assertEqual(record.rdata["raw_sha256"], record.raw_data_sha256)
        unknown = [r for r in self.records if r.type == "TYPE999"]
        self.assertTrue(unknown)
        self.assertIn("text", unknown[0].rdata)
        self.assertEqual(unknown[0].rdata["raw_sha256"], unknown[0].raw_data_sha256)

    def test_caa_and_ds_structured(self):
        caa = [
            r for r in self.records
            if r.type == "CAA" and r.owner == "caa01.example"
        ]
        self.assertEqual(len(caa), 1)
        self.assertEqual(caa[0].rdata, {
            "flags": 0, "tag": "issue", "value": "ca.example.net",
        })
        ds = [
            r for r in self.records
            if r.type == "DS" and r.owner == "ds01.example"
        ]
        self.assertEqual(len(ds), 1)
        self.assertEqual(ds[0].rdata, {
            "key_tag": 12345,
            "algorithm": 3,
            "digest_type": 1,
            "digest": "123456789abcdef67890123456789abcdef67890",
        })

    def test_name_targets_and_aaaa(self):
        ns = [
            r for r in self.records
            if r.type == "NS" and r.owner == "example"
            and r.rdata.get("target") == "ns1.example"
        ]
        self.assertEqual(len(ns), 1)
        cname = [r for r in self.records if r.owner == "b.example" and r.type == "CNAME"]
        self.assertEqual(cname[0].rdata, {"target": "foo.net"})
        ptr = [r for r in self.records if r.owner == "ptr01.example"]
        self.assertEqual(ptr[0].rdata, {"target": "example"})
        aaaa = [
            r.rdata["address"] for r in self.records
            if r.type == "AAAA"
        ]
        self.assertIn("::1", aaaa)


class TestDnsZoneDetection(unittest.TestCase):
    def test_fixture_detects_as_dns_zone(self):
        result = detect_source(FIXTURE)
        self.assertEqual(result.format_id, "dns_zone")
        self.assertEqual(result.confidence, 0.9)
        self.assertEqual(DnsZoneExtractor().detect(FIXTURE).format_id, "dns_zone")
        self.assertEqual(DnsZoneExtractor.name, "dns_zone")

    def test_minimal_zone_detects_as_dns_zone(self):
        text = (
            "$ORIGIN example.\n"
            "$TTL 300\n"
            "@\tIN\tSOA\tns1 hostmaster 1 2 3 4 5\n"
            "www\tIN\tA\t192.0.2.1\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "zone-without-extension"
            path.write_text(text, encoding="utf-8")
            result = detect_source(path)
            records = list(DnsZoneExtractor().extract(path, {}))
        self.assertEqual(result.format_id, "dns_zone")
        self.assertEqual([r.type for r in records], ["SOA", "A"])
        self.assertEqual(records[0].owner, "example")
        self.assertEqual(records[1].owner, "www.example")

    def _detect_text(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "probe"
            path.write_text(text, encoding="utf-8")
            return detect_source(path)

    def test_lowercase_zone_detects_as_dns_zone(self):
        result = self._detect_text(
            "$origin example.\n"
            "$ttl 300\n"
            "@ in soa ns1 hostmaster 1 2 3 4 5\n"
            "www in a 192.0.2.1\n"
        )
        self.assertEqual(result.format_id, "dns_zone")
        self.assertEqual(result.confidence, 0.9)

    def test_soa_in_type_position_variants_detect(self):
        variants = {
            "blank_owner_soa": (
                "$ORIGIN example.\n$TTL 300\n"
                "example IN NS ns1.example.\n"
                "\tIN SOA ns1.example. hostmaster.example. 1 2 3 4 5\n"
            ),
            "ttl_then_class_lowercase_soa": (
                "$ORIGIN .\n$TTL 300\n"
                "example 300 IN soa ns1.example. hostmaster.example. 1 2 3 4 5\n"
            ),
            "class_then_ttl_lowercase_soa": (
                "$ORIGIN .\n$TTL 300\n"
                "example in 300 soa ns1.example. hostmaster.example. 1 2 3 4 5\n"
            ),
            "quoted_semicolon_txt_before_real_soa": (
                "$ORIGIN example.\n$TTL 300\n"
                'www IN TXT "foo; SOA bar"\n'
                "@ IN SOA ns1 hostmaster 1 2 3 4 5\n"
            ),
        }
        for name, text in variants.items():
            with self.subTest(name=name):
                self.assertEqual(self._detect_text(text).format_id, "dns_zone")

    def test_prose_and_non_soa_mentions_do_not_detect(self):
        variants = {
            "prose": (
                "Notes about $ORIGIN and the SOA record type follow.\n"
                "This file explains $TTL and SOA in general terms.\n"
            ),
            "comment_only_soa": (
                "$ORIGIN example.\n$TTL 300\n"
                "; SOA is mentioned in this comment\n"
                "www IN A 192.0.2.1 ; SOA trailing comment\n"
            ),
            "quoted_soa_only": (
                "$ORIGIN example.\n$TTL 300\n"
                'www IN TXT "SOA"\n'
            ),
            "txt_soa_rdata_only": (
                "$ORIGIN example.\n$TTL 300\n"
                "x TXT SOA\n"
                "www IN A 192.0.2.1\n"
            ),
            "owner_named_soa_upper": (
                "$ORIGIN example.\n$TTL 300\n"
                "SOA IN A 192.0.2.1\n"
            ),
            "owner_named_soa_lower": (
                "$ORIGIN example.\n$TTL 300\n"
                "soa IN A 192.0.2.1\n"
            ),
        }
        for name, text in variants.items():
            with self.subTest(name=name):
                self.assertEqual(self._detect_text(text).format_id, "unknown")

    def test_zone_comment_stripping_respects_quotes(self):
        from directory_extractor.core.detection import _strip_zone_comment

        self.assertEqual(
            _strip_zone_comment('www IN TXT "a;b" ; trailing'),
            'www IN TXT "a;b" ',
        )
        self.assertEqual(
            _strip_zone_comment(r'www IN TXT "a\";b" ; trailing'),
            r'www IN TXT "a\";b" ',
        )
        self.assertEqual(_strip_zone_comment('; comment " SOA'), "")

    def test_ldif_fixtures_still_detect_as_ldif(self):
        for name in ("basic.ldif", "binary.ldif", "folded.ldif", "changes.ldif"):
            with self.subTest(name=name):
                self.assertEqual(detect_source(FIXTURES / name).format_id, "ldif")

    @unittest.skipUnless(SNAPSHOT.exists(), "AD/File/Domain.dat not present")
    def test_domain_dat_still_detects_as_adexplorer_snapshot(self):
        self.assertEqual(detect_source(SNAPSHOT).format_id, "adexplorer_snapshot")


class TestDnsZoneValidate(unittest.TestCase):
    def test_valid_fixture_has_no_issues(self):
        self.assertEqual(DnsZoneExtractor().validate(FIXTURE), [])

    def test_invalid_zone_is_issue_not_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.zone"
            path.write_text(
                "$ORIGIN example.\n@ IN SOA ns1 hostmaster 1 2 3 4 5\n"
                "www IN A 999.999.999.999\n",
                encoding="utf-8",
            )
            issues = DnsZoneExtractor().validate(path)
        self.assertTrue(any(
            issue.severity == "error" and issue.code == "invalid_zone"
            for issue in issues
        ))

    def test_missing_file_is_issue_not_exception(self):
        issues = DnsZoneExtractor().validate(Path("/nonexistent/nope.zone"))
        self.assertTrue(any(issue.code == "invalid_zone" for issue in issues))

    def test_validate_exercises_rdata_conversion(self):
        with mock.patch(
            "directory_extractor.parsers.dns_zone.rdata_to_dict",
            side_effect=RuntimeError("boom"),
        ):
            issues = DnsZoneExtractor().validate(FIXTURE)
        self.assertTrue(any(
            issue.severity == "error" and issue.code == "invalid_zone"
            for issue in issues
        ))


class TestDnsZoneOriginRetry(unittest.TestCase):
    """Reviewer probes: a wrong origin-retry candidate must never be
    accepted merely because dnspython loads without raising (it silently
    drops out-of-zone records under a wrong explicit origin)."""

    def _extract_and_validate(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "probe.zone"
            path.write_text(text, encoding="utf-8")
            records = list(DnsZoneExtractor().extract(path, {}))
            issues = DnsZoneExtractor().validate(path)
            candidates = _infer_origin_candidates(path)
        return records, issues, candidates

    def _assert_example_zone(self, records, issues):
        self.assertEqual(issues, [])
        self.assertEqual(len(records), 3)
        self.assertTrue(all(r.zone == "example" for r in records))
        types = [r.type for r in records]
        self.assertIn("SOA", types)
        self.assertIn("NS", types)
        soa = [r for r in records if r.type == "SOA"]
        self.assertEqual(len(soa), 1)
        self.assertEqual(soa[0].owner, "example")
        a_records = [r for r in records if r.type == "A"]
        self.assertEqual(
            [(r.owner, r.rdata) for r in a_records],
            [("ns1.example", {"address": "10.53.0.1"})],
        )

    def test_probe_a_txt_soa_rdata_before_real_soa(self):
        records, issues, candidates = self._extract_and_validate(
            "$ORIGIN .\n"
            "$TTL 300\n"
            "x TXT SOA\n"
            "example IN SOA ns1.example. hostmaster.example. 1 2 3 4 5\n"
            "example. NS ns1.example.\n"
            "ns1.example. A 10.53.0.1\n"
        )
        self.assertEqual(candidates, ["example."])
        self._assert_example_zone(records, issues)

    def test_probe_b_owner_named_soa_before_real_soa(self):
        for owner in ("soa", "SOA"):
            with self.subTest(owner=owner):
                records, issues, candidates = self._extract_and_validate(
                    "$ORIGIN .\n"
                    "$TTL 300\n"
                    f"{owner} IN A 192.0.2.1\n"
                    "example IN SOA ns1.example. hostmaster.example. 1 2 3 4 5\n"
                    "example. NS ns1.example.\n"
                    "ns1.example. A 10.53.0.1\n"
                )
                self.assertEqual(candidates, ["example."])
                self._assert_example_zone(records, issues)

    def test_probe_c_relative_origin_chain(self):
        text = (
            "$ORIGIN .\n"
            "$ORIGIN example\n"
            "$ORIGIN sub\n"
            "@ IN SOA ns1.example. hostmaster.example. 1 2 3 4 5\n"
            "@ NS ns1.example.\n"
            "www A 192.0.2.1\n"
        )
        records, issues, candidates = self._extract_and_validate(text)
        self.assertEqual(candidates, ["sub.example.", "example."])
        self.assertEqual(issues, [])
        self.assertEqual(len(records), 3)
        self.assertTrue(all(r.zone == "sub.example" for r in records))
        self.assertEqual(
            {(r.owner, r.type) for r in records},
            {
                ("sub.example", "SOA"),
                ("sub.example", "NS"),
                ("www.sub.example", "A"),
            },
        )

    def test_retry_candidate_without_soa_at_origin_is_rejected(self):
        # Even if inference returned a wrong first candidate, a zone
        # loaded under it that has no SOA at that origin (dnspython
        # silently drops the true records) must not be accepted.
        text = (
            "$ORIGIN .\n"
            "$ORIGIN example\n"
            "$ORIGIN sub\n"
            "@ IN SOA ns1.example. hostmaster.example. 1 2 3 4 5\n"
            "@ NS ns1.example.\n"
            "www A 192.0.2.1\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "probe.zone"
            path.write_text(text, encoding="utf-8")
            with mock.patch(
                "directory_extractor.parsers.dns_zone._infer_origin_candidates",
                return_value=["sub.", "sub.example."],
            ):
                records = list(DnsZoneExtractor().extract(path, {}))
                issues = DnsZoneExtractor().validate(path)
        self.assertEqual(issues, [])
        self.assertEqual(len(records), 3)
        self.assertTrue(all(r.zone == "sub.example" for r in records))

    def test_relative_origin_values_absolutized_in_candidates(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "probe.zone"
            path.write_text(
                "$ORIGIN example\n"
                "$ORIGIN sub\n"
                "@ IN SOA ns1.example. hostmaster.example. 1 2 3 4 5\n",
                encoding="utf-8",
            )
            candidates = _infer_origin_candidates(path)
        self.assertEqual(candidates, ["sub.example.", "example."])

    def test_quoted_semicolon_txt_before_real_soa_retained(self):
        records, issues, _candidates = self._extract_and_validate(
            "$ORIGIN .\n"
            "$TTL 300\n"
            'x.example. IN TXT "a;b SOA c"\n'
            "example IN SOA ns1.example. hostmaster.example. 1 2 3 4 5\n"
            "example. NS ns1.example.\n"
            "ns1.example. A 10.53.0.1\n"
        )
        self.assertEqual(issues, [])
        txt = [r for r in records if r.type == "TXT"]
        self.assertEqual(len(txt), 1)
        self.assertEqual(txt[0].owner, "x.example")
        self.assertEqual(txt[0].rdata["strings"], ["a;b SOA c"])


class TestDnsZoneIncludeForbidden(unittest.TestCase):
    def test_absolute_include_is_not_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            included = Path(tmp) / "included.zone"
            included.write_text("included IN A 192.0.2.99\n", encoding="utf-8")
            path = Path(tmp) / "main.zone"
            path.write_text(
                "$ORIGIN example.\n"
                "$TTL 300\n"
                "@ IN SOA ns1 hostmaster 1 2 3 4 5\n"
                "@ NS ns1\n"
                f"$INCLUDE {included}\n"
                "www IN A 192.0.2.1\n",
                encoding="utf-8",
            )
            with self.assertRaises((dns.exception.DNSException, ValueError)):
                list(DnsZoneExtractor().extract(path, {}))
            issues = DnsZoneExtractor().validate(path)
        self.assertTrue(any(issue.code == "invalid_zone" for issue in issues))

    def test_relative_include_is_not_read_from_cwd(self):
        with tempfile.TemporaryDirectory() as tmp:
            included = Path(tmp) / "included.zone"
            included.write_text("included IN A 192.0.2.99\n", encoding="utf-8")
            path = Path(tmp) / "main.zone"
            path.write_text(
                "$ORIGIN example.\n"
                "$TTL 300\n"
                "@ IN SOA ns1 hostmaster 1 2 3 4 5\n"
                "@ NS ns1\n"
                "$INCLUDE included.zone\n"
                "www IN A 192.0.2.1\n",
                encoding="utf-8",
            )
            old_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                with self.assertRaises((dns.exception.DNSException, ValueError)):
                    list(DnsZoneExtractor().extract(path, {}))
                issues = DnsZoneExtractor().validate(path)
            finally:
                os.chdir(old_cwd)
        self.assertTrue(any(issue.code == "invalid_zone" for issue in issues))


class TestRdataToDict(unittest.TestCase):
    def _rd(self, rdtype, text):
        return dns.rdata.from_text("IN", rdtype, text)

    def test_a_and_aaaa(self):
        self.assertEqual(
            rdata_to_dict(self._rd("A", "192.0.2.1")), {"address": "192.0.2.1"}
        )
        self.assertEqual(
            rdata_to_dict(self._rd("AAAA", "2001:db8::1")),
            {"address": "2001:db8::1"},
        )

    def test_name_targets(self):
        for rdtype in ("CNAME", "NS", "PTR"):
            with self.subTest(rdtype=rdtype):
                self.assertEqual(
                    rdata_to_dict(self._rd(rdtype, "host.example.")),
                    {"target": "host.example"},
                )

    def test_mx_and_srv(self):
        self.assertEqual(
            rdata_to_dict(self._rd("MX", "10 mail.example.")),
            {"preference": 10, "exchange": "mail.example"},
        )
        self.assertEqual(
            rdata_to_dict(self._rd("SRV", "0 5 389 ldap.example.")),
            {"priority": 0, "weight": 5, "port": 389, "target": "ldap.example"},
        )

    def test_soa_txt_caa_ds(self):
        self.assertEqual(
            rdata_to_dict(self._rd("SOA", "ns1 hostmaster 1 2 3 4 5")),
            {"mname": "ns1", "rname": "hostmaster", "serial": 1,
             "refresh": 2, "retry": 3, "expire": 4, "minimum": 5},
        )
        self.assertEqual(
            rdata_to_dict(self._rd("TXT", '"foo bar"')),
            {"strings": ["foo bar"]},
        )
        self.assertEqual(
            rdata_to_dict(self._rd("CAA", '0 issue "ca.example.net"')),
            {"flags": 0, "tag": "issue", "value": "ca.example.net"},
        )
        self.assertEqual(
            rdata_to_dict(self._rd(
                "DS", "12345 3 1 123456789abcdef67890123456789abcdef67890")),
            {"key_tag": 12345, "algorithm": 3, "digest_type": 1,
             "digest": "123456789abcdef67890123456789abcdef67890"},
        )

    def test_unknown_generic_preserves_text_and_sha256(self):
        result = rdata_to_dict(self._rd("TYPE999", r"\# 4 0a000001"))
        self.assertIn("#", result["text"])
        self.assertEqual(
            result["raw_sha256"],
            hashlib.sha256(b"\x0a\x00\x00\x01").hexdigest(),
        )


class TestDnsZonePipeline(unittest.TestCase):
    def test_pipeline_detects_and_extracts_fixture(self):
        registry = ParserRegistry()
        registry.register(DnsZoneExtractor())
        result = ExtractionPipeline(registry).run(FIXTURE)
        self.assertEqual(result.metadata.source_type, "dns_zone")
        self.assertGreaterEqual(len(result.dns_records), 80)
        self.assertEqual(result.objects, [])


if __name__ == "__main__":
    unittest.main()

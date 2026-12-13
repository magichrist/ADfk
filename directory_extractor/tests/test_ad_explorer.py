import ipaddress
import re
import struct
import tempfile
import unittest
from pathlib import Path

from directory_extractor.core.models import DirectoryObject, DnsRecord
from directory_extractor.parsers import ad_explorer as adapter_mod
from directory_extractor.parsers.ad_explorer import (
    ROOT_DNS_ZONE,
    AdExplorerExtractor,
    classify,
    derive_owner,
    derive_zone,
)

SNAPSHOT = Path(__file__).resolve().parents[2] / "File" / "Domain.dat"


class TestClassify(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(classify(["top", "person", "user"]), "user")
        self.assertEqual(classify(["top", "computer"]), "computer")
        self.assertEqual(classify(["top", "organizationalUnit"]), "ou")
        self.assertEqual(classify(["top", "dnsNode"]), "dns_node")
        self.assertEqual(classify(["top", "classSchema"]), "schema_class")
        self.assertEqual(classify(["top", "attributeSchema"]), "schema_attribute")
        self.assertEqual(classify(["top", "groupPolicyContainer"]), "gpo")
        self.assertEqual(classify(["top", "mystery"]), "unknown")

    def test_extended_kinds_case_insensitive(self):
        self.assertEqual(classify(["top", "pKICertificateTemplate"]), "certificate_template")
        self.assertEqual(classify(["top", "domain", "domainDNS"]), "domain")
        self.assertEqual(classify(["top", "server"]), "domain_controller")
        self.assertEqual(classify(["top", "NTDSSettings"]), "domain_controller")
        self.assertEqual(classify(["top", "nTDSDSA"]), "domain_controller")
        self.assertEqual(classify(["top", "foreignSecurityPrincipal"]), "foreign_security_principal")
        self.assertEqual(classify(["top", "trustedDomain"]), "trust")
        self.assertEqual(classify(["top", "subnet"]), "subnet")
        self.assertEqual(classify(["top", "site"]), "site")
        self.assertEqual(classify(["TOP", "USER"]), "user")

    def test_computer_takes_precedence_over_user(self):
        self.assertEqual(
            classify(["top", "person", "organizationalPerson", "user", "computer"]),
            "computer",
        )


class TestReaderUtf16Z(unittest.TestCase):
    def test_odd_offset_string_not_truncated(self):
        data = b"x" + "top".encode("utf-16-le") + b"\x00\x00"
        self.assertEqual(adapter_mod._Reader(data).utf16_z(1), "top")

    def test_even_offset_string(self):
        data = "dnsNode".encode("utf-16-le") + b"\x00\x00"
        self.assertEqual(adapter_mod._Reader(data).utf16_z(0), "dnsNode")

    def test_missing_file_is_issue_not_exception(self):
        issues = AdExplorerExtractor().validate(Path("/nonexistent/nope.dat"))
        self.assertTrue(any(i.code == "invalid_snapshot" for i in issues))


class TestValidate(unittest.TestCase):
    def test_invalid_snapshot_is_issue_not_exception(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bogus.dat"
            path.write_bytes(b"not an AD Explorer snapshot")
            issues = AdExplorerExtractor().validate(path)
        self.assertTrue(any(
            issue.severity == "error" and issue.code == "invalid_snapshot"
            for issue in issues
        ))


@unittest.skipUnless(SNAPSHOT.exists(), "AD/File/Domain.dat not present")
class TestAdapterIntegration(unittest.TestCase):
    def test_detect_and_validate(self):
        extractor = AdExplorerExtractor()
        self.assertEqual(extractor.detect(SNAPSHOT).format_id, "adexplorer_snapshot")
        self.assertEqual(extractor.validate(SNAPSHOT), [])

    def test_full_extraction(self):
        objects = [
            item for item in AdExplorerExtractor().extract(SNAPSHOT, {})
            if isinstance(item, DirectoryObject)
        ]
        self.assertEqual(len(objects), 3624)
        dns = [o for o in objects if o.object_type == "dns_node"]
        # Verified against the sample: 14 dnsNode objects (plus one dnsZone).
        self.assertEqual(len(dns), 14)
        for obj in dns:
            self.assertIn("dnsRecord", obj.attributes)
            self.assertTrue(obj.attributes["dnsRecord"].binary)
        users = [o for o in objects if o.object_type == "user"]
        self.assertTrue(users)
        self.assertTrue(any(o.object_sid and o.object_sid.startswith("S-1-5-21") for o in objects))


def _make_dns_record_bytes(type_code, data, *, ttl=0):
    header = struct.pack("<HHBBHI", len(data), type_code, 5, 8, 0, 0)
    header += struct.pack(">I", ttl)
    header += struct.pack("<I", 0)  # Reserved
    header += struct.pack("<I", 0)  # TimeStamp
    assert len(header) == 24
    return header + data


ROOT_DN = (
    "DC=@,DC=RootDNSServers,CN=MicrosoftDNS,CN=System,"
    "DC=securityworld,DC=local"
)


class TestDeriveZoneOwner(unittest.TestCase):
    def test_root_at_sign(self):
        self.assertEqual(ROOT_DNS_ZONE, "")
        self.assertEqual(derive_zone(ROOT_DN), "")
        self.assertEqual(derive_owner(ROOT_DN, derive_zone(ROOT_DN)), "@")

    def test_root_server_label(self):
        dn = (
            "DC=A.ROOT-SERVERS.NET,DC=RootDNSServers,CN=MicrosoftDNS,"
            "CN=System,DC=securityworld,DC=local"
        )
        self.assertEqual(derive_zone(dn), "")
        self.assertEqual(derive_owner(dn, derive_zone(dn)), "A.ROOT-SERVERS.NET")

    def test_domain_dns_zones_host_only(self):
        dn = "DC=dc01,CN=MicrosoftDNS,DC=DomainDnsZones,DC=example,DC=com"
        self.assertEqual(derive_zone(dn), "example.com")
        self.assertEqual(derive_owner(dn, derive_zone(dn)), "dc01.example.com")

    def test_domain_dns_zones_full_dc_chain(self):
        dn = (
            "DC=dc01,DC=example,DC=com,CN=MicrosoftDNS,"
            "DC=DomainDnsZones,DC=example,DC=com"
        )
        self.assertEqual(derive_zone(dn), "example.com")
        self.assertEqual(derive_owner(dn, derive_zone(dn)), "dc01.example.com")

    def test_forest_dns_zones_full_name_labels_before_cn(self):
        dn = (
            "DC=dc01,DC=example.com,CN=MicrosoftDNS,"
            "DC=ForestDnsZones,DC=example,DC=com"
        )
        self.assertEqual(derive_zone(dn), "example.com")
        self.assertEqual(derive_owner(dn, derive_zone(dn)), "dc01.example.com")

    def test_domain_dns_zones_zone_node_between_cn_and_marker(self):
        dn = (
            "DC=dc01,CN=MicrosoftDNS,DC=example,DC=com,"
            "DC=DomainDnsZones,DC=securityworld,DC=local"
        )
        self.assertEqual(derive_zone(dn), "example.com")
        self.assertEqual(derive_owner(dn, derive_zone(dn)), "dc01.example.com")

    def test_apex_and_at_sign_non_root(self):
        apex = (
            "DC=example,DC=com,CN=MicrosoftDNS,"
            "DC=ForestDnsZones,DC=example,DC=com"
        )
        self.assertEqual(derive_owner(apex, derive_zone(apex)), "example.com")
        at = "DC=@,CN=MicrosoftDNS,DC=DomainDnsZones,DC=example,DC=com"
        self.assertEqual(derive_owner(at, derive_zone(at)), "example.com")
        full_chain_at = ("DC=@,DC=example,DC=com,CN=MicrosoftDNS,"
                         "DC=DomainDnsZones,DC=example,DC=com")
        self.assertEqual(
            derive_owner(full_chain_at, derive_zone(full_chain_at)), "example.com")

    def test_no_marker_fallback_uses_all_dc_labels(self):
        dn = "DC=dc01,DC=example,DC=com"
        self.assertEqual(derive_zone(dn), "dc01.example.com")
        self.assertEqual(derive_owner(dn, derive_zone(dn)), "dc01.example.com")

    def test_marker_case_insensitive(self):
        dn = "DC=@,dc=rootdnsservers,CN=MicrosoftDNS,DC=securityworld,DC=local"
        self.assertEqual(derive_zone(dn), "")
        self.assertEqual(derive_owner(dn, derive_zone(dn)), "@")


class TestDnsRecordHelper(unittest.TestCase):
    def test_decodable_values_yield_records(self):
        raw_a = _make_dns_record_bytes(1, bytes([192, 0, 2, 1]), ttl=300)
        records = list(adapter_mod._dns_records_from_values("DC=dc01,DC=example,DC=com", []))
        self.assertEqual(records, [])
        dn = "DC=dc01,CN=MicrosoftDNS,DC=DomainDnsZones,DC=example,DC=com"
        records = list(adapter_mod._dns_records_from_values(dn, [raw_a]))
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertIsInstance(record, DnsRecord)
        self.assertEqual(record.zone, "example.com")
        self.assertEqual(record.owner, "dc01.example.com")
        self.assertEqual(record.type, "A")
        self.assertEqual(record.klass, "IN")
        self.assertEqual(record.ttl, 300)
        self.assertEqual(record.rdata, {"address": "192.0.2.1"})
        self.assertEqual(record.source_type, "ad_integrated_dns")
        self.assertIsNotNone(re.fullmatch(r"[0-9a-f]{64}", record.raw_data_sha256))

    def test_malformed_values_do_not_abort(self):
        valid_a = _make_dns_record_bytes(1, bytes([192, 0, 2, 1]))
        truncated_a = _make_dns_record_bytes(1, bytes([192, 0, 2, 1]))[:-1]
        unknown = _make_dns_record_bytes(65280, b"\xde\xad")
        # Short bytes, a truncated known type, and a non-bytes value are
        # skipped (raw attribute preservation happens on the yielded object);
        # decodable values around them still yield records in order.
        records = list(adapter_mod._dns_records_from_values(
            ROOT_DN, [b"\x00\x01", valid_a, truncated_a, "not-bytes", unknown]
        ))
        self.assertEqual([r.type for r in records], ["A", "TYPE65280"])
        self.assertTrue(all(r.owner == "@" for r in records))
        self.assertTrue(all(r.zone == "" for r in records))


@unittest.skipUnless(SNAPSHOT.exists(), "AD/File/Domain.dat not present")
class TestAdIntegratedDns(unittest.TestCase):
    def test_dns_records_from_snapshot(self):
        items = list(AdExplorerExtractor().extract(SNAPSHOT, {}))
        records = [item for item in items if isinstance(item, DnsRecord)]
        # Verified sample: 26 decodable dnsRecord values
        # (13 NS on DC=@, 2 A, 11 AAAA on A-M root servers).
        self.assertGreaterEqual(len(records), 26)
        self.assertEqual(len(records), 26)
        self.assertEqual(
            {t: sum(1 for r in records if r.type == t) for t in ("NS", "A", "AAAA")},
            {"NS": 13, "A": 2, "AAAA": 11},
        )
        ns_records = [r for r in records if r.type == "NS"]
        self.assertTrue(ns_records)
        self.assertEqual(ns_records[0].rdata, {"target": "M.ROOT-SERVERS.NET"})
        self.assertTrue(all(r.zone == ROOT_DNS_ZONE for r in records))
        self.assertTrue(all(r.owner == "@" for r in ns_records))
        self.assertTrue(all(
            r.owner in {f"{letter}.ROOT-SERVERS.NET" for letter in "ABCDEFGHIJKLM"}
            for r in records if r.type in ("A", "AAAA")
        ))
        a_records = [r for r in records if r.type == "A"]
        self.assertTrue(a_records)
        for record in a_records:
            ipaddress.IPv4Address(record.rdata["address"])
        for record in records:
            if record.type == "AAAA":
                ipaddress.IPv6Address(record.rdata["address"])
            self.assertEqual(record.source_type, "ad_integrated_dns")
            self.assertEqual(record.klass, "IN")
            self.assertIsNotNone(
                re.fullmatch(r"[0-9a-f]{64}", record.raw_data_sha256),
                record.raw_data_sha256,
            )


if __name__ == "__main__":
    unittest.main()

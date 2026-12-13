import base64
import hashlib
import struct
import unittest

from directory_extractor.decoders.dns_record import (
    TYPE_NAMES,
    decode_dns_name,
    decode_dns_record,
)


def make_record(type_code, data, *, ttl=0, serial=0, flags=0, rank=8,
                version=5, timestamp=0):
    header = struct.pack(
        "<HHBBHI", len(data), type_code, version, rank, flags, serial
    )
    header += struct.pack(">I", ttl)
    header += struct.pack("<I", 0)  # Reserved
    header += struct.pack("<I", timestamp)
    assert len(header) == 24
    return header + data


def plain_name(name):
    if not name:
        return b"\x00"
    out = b""
    for label in name.split("."):
        encoded = label.encode("ascii")
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def prefixed_name(name):
    label_bytes = plain_name(name)
    count = 0 if not name else len(name.split("."))
    return bytes([len(label_bytes), count]) + label_bytes


class TestDnsRecordHeader(unittest.TestCase):
    def test_ttl_is_big_endian_at_offset_12(self):
        raw = make_record(1, bytes([192, 0, 2, 1]), ttl=3600)
        self.assertEqual(raw[12:16], bytes.fromhex("00000e10"))
        self.assertEqual(decode_dns_record(raw).ttl, 3600)

    def test_header_fields(self):
        raw = make_record(1, bytes([192, 0, 2, 1]), ttl=300, serial=42,
                          flags=0x1234, rank=8, version=5, timestamp=99)
        rec = decode_dns_record(raw)
        self.assertEqual(rec.type_code, 1)
        self.assertEqual(rec.type_name, "A")
        self.assertEqual(rec.version, 5)
        self.assertEqual(rec.rank, 8)
        self.assertEqual(rec.flags, 0x1234)
        self.assertEqual(rec.serial, 42)
        self.assertEqual(rec.timestamp, 99)
        self.assertEqual(rec.raw_sha256, hashlib.sha256(raw).hexdigest())

    def test_type_names(self):
        for code, name in [(1, "A"), (2, "NS"), (5, "CNAME"), (6, "SOA"),
                           (12, "PTR"), (15, "MX"), (16, "TXT"),
                           (28, "AAAA"), (33, "SRV")]:
            self.assertEqual(TYPE_NAMES[code], name)


class TestDnsRecordRdata(unittest.TestCase):
    def test_a(self):
        rec = decode_dns_record(make_record(1, bytes([192, 0, 2, 1])))
        self.assertEqual(rec.rdata, {"address": "192.0.2.1"})

    def test_aaaa(self):
        data = bytes.fromhex("20010db8" + "0000" * 5 + "0001")
        rec = decode_dns_record(make_record(28, data))
        self.assertEqual(rec.type_name, "AAAA")
        self.assertEqual(rec.rdata, {"address": "2001:db8::1"})

    def test_ns_real_sample(self):
        # Real 46-byte value extracted from AD/File/Domain.dat. The brief's
        # hex transcription is 45 bytes (one header zero byte missing).
        raw = bytes.fromhex(
            "1600020005080000000000000000000000000000000000001403014d0c"
            "524f4f542d53455256455253034e455400"
        )
        rec = decode_dns_record(raw)
        self.assertEqual(rec.type_code, 2)
        self.assertEqual(rec.type_name, "NS")
        self.assertEqual(rec.version, 5)
        self.assertEqual(rec.ttl, 0)
        self.assertEqual(rec.rdata, {"target": "M.ROOT-SERVERS.NET"})

    def test_cname_and_ptr_plain_and_prefixed(self):
        rec = decode_dns_record(make_record(5, plain_name("alias.example.com")))
        self.assertEqual(rec.rdata, {"target": "alias.example.com"})
        rec = decode_dns_record(make_record(12, prefixed_name("host.example.com")))
        self.assertEqual(rec.rdata, {"target": "host.example.com"})

    def test_mx_prefixed_name_u16be_preference(self):
        data = struct.pack(">H", 10) + prefixed_name("mail.example.com")
        rec = decode_dns_record(make_record(15, data))
        self.assertEqual(rec.rdata,
                         {"preference": 10, "exchange": "mail.example.com"})

    def test_srv(self):
        data = struct.pack(">HHH", 0, 5, 389) + prefixed_name("_ldap._tcp.example.com")
        rec = decode_dns_record(make_record(33, data))
        self.assertEqual(rec.rdata, {"priority": 0, "weight": 5, "port": 389,
                                     "target": "_ldap._tcp.example.com"})

    def test_soa(self):
        numbers = (2024010101, 7200, 3600, 1209600, 300)
        data = (prefixed_name("ns1.example.com")
                + prefixed_name("hostmaster.example.com")
                + struct.pack(">IIIII", *numbers))
        rec = decode_dns_record(make_record(6, data))
        self.assertEqual(rec.rdata, {
            "mname": "ns1.example.com",
            "rname": "hostmaster.example.com",
            "serial": 2024010101,
            "refresh": 7200,
            "retry": 3600,
            "expire": 1209600,
            "minimum": 300,
        })

    def test_soa_plain_names(self):
        data = (plain_name("ns1.example.com") + plain_name("host.example.com")
                + struct.pack(">IIIII", 1, 2, 3, 4, 5))
        rec = decode_dns_record(make_record(6, data))
        self.assertEqual(rec.rdata, {
            "mname": "ns1.example.com",
            "rname": "host.example.com",
            "serial": 1,
            "refresh": 2,
            "retry": 3,
            "expire": 4,
            "minimum": 5,
        })

    def test_txt(self):
        data = b"\x05hello\x05world"
        rec = decode_dns_record(make_record(16, data))
        self.assertEqual(rec.rdata, {"strings": ["hello", "world"]})

    def test_unknown_type_preserved(self):
        payload = b"\xde\xad\xbe\xef"
        raw = make_record(65280, payload)
        rec = decode_dns_record(raw)
        self.assertEqual(rec.type_code, 65280)
        self.assertEqual(rec.rdata, {
            "raw_base64": base64.b64encode(payload).decode("ascii"),
            "raw_sha256": hashlib.sha256(payload).hexdigest(),
        })
        self.assertEqual(rec.raw_sha256, hashlib.sha256(raw).hexdigest())

    def test_named_but_unhandled_type_preserved_raw(self):
        # DS (43) is named in TYPE_NAMES but intentionally falls through to
        # raw preservation until a structured decoder is added.
        payload = b"\x30\x39\x08\x01\xaa\xbb"
        rec = decode_dns_record(make_record(43, payload))
        self.assertEqual(rec.type_name, "DS")
        self.assertEqual(rec.rdata["raw_base64"],
                         base64.b64encode(payload).decode("ascii"))

    def test_bytes_beyond_datalength_ignored_for_rdata_but_hashed(self):
        raw = make_record(1, b"\xc0\x00\x02\x01") + b"EXTRA"
        rec = decode_dns_record(raw)
        self.assertEqual(rec.rdata, {"address": "192.0.2.1"})
        self.assertEqual(rec.raw_sha256, hashlib.sha256(raw).hexdigest())


class TestDecodeDnsName(unittest.TestCase):
    def test_prefixed_name_with_trailing_data(self):
        data = prefixed_name("M.ROOT-SERVERS.NET") + b"TRAIL"
        name, nxt = decode_dns_name(data, 0)
        self.assertEqual(name, "M.ROOT-SERVERS.NET")
        self.assertEqual(nxt, len(data) - 5)

    def test_plain_name_with_offset(self):
        data = b"XX" + plain_name("www.example.com") + b"YY"
        name, nxt = decode_dns_name(data, 2)
        self.assertEqual(name, "www.example.com")
        self.assertEqual(nxt, 2 + len(plain_name("www.example.com")))

    def test_plain_single_label_name_not_mistaken_for_prefixed(self):
        name, nxt = decode_dns_name(plain_name("a.example.com"), 0)
        self.assertEqual(name, "a.example.com")
        self.assertEqual(nxt, len(plain_name("a.example.com")))

    def test_root_name(self):
        self.assertEqual(decode_dns_name(b"\x00", 0), ("", 1))

    def test_truncated_name_raises(self):
        with self.assertRaises(ValueError):
            decode_dns_name(b"\x03ab", 0)


class TestDnsRecordMalformed(unittest.TestCase):
    def test_truncated_header_raises(self):
        with self.assertRaises(ValueError):
            decode_dns_record(b"\x16\x00\x02")

    def test_truncated_data_raises(self):
        raw = make_record(2, prefixed_name("ns.example.com"))
        with self.assertRaises(ValueError):
            decode_dns_record(raw[:-1])

    def test_short_a_raises(self):
        with self.assertRaises(ValueError):
            decode_dns_record(make_record(1, b"\xc0\x00\x02"))

    def test_short_mx_raises(self):
        with self.assertRaises(ValueError):
            decode_dns_record(make_record(15, b"\x00"))

    def test_short_aaaa_and_truncated_txt_raise(self):
        with self.assertRaises(ValueError):
            decode_dns_record(make_record(28, b"\x20" * 15))
        with self.assertRaises(ValueError):
            decode_dns_record(make_record(16, b"\x05hel"))


if __name__ == "__main__":
    unittest.main()

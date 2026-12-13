import struct
import unittest
from pathlib import Path

from directory_extractor.decoders.registry_pol import decode_registry_pol

CORPUS_POL = (
    Path(__file__).resolve().parents[2] / "File" / "gpos" / "sysvols"
    / "sevenkingdoms.local" / "Policies"
    / "{04AA4434-1A57-4476-A9F4-CA09493E2E1A}" / "Machine" / "Registry.pol"
)


def _u16s(text: str) -> bytes:
    return text.encode("utf-16-le")


def make_entry(key: str, value: str, reg_type: int, data: bytes) -> bytes:
    return (
        _u16s("[")
        + _u16s(key) + _u16s("\x00;")
        + _u16s(value) + _u16s("\x00;")
        + struct.pack("<I", reg_type) + _u16s(";")
        + struct.pack("<I", len(data)) + _u16s(";")
        + data + _u16s("]")
    )


def make_pol(*entries: bytes) -> bytes:
    return b"PReg" + struct.pack("<I", 1) + b"".join(entries)


class TestRegistryPol(unittest.TestCase):
    def test_sz_and_dword_round_trip(self):
        blob = make_pol(
            make_entry("Software\\Policies\\Test", "Version", 1,
                       "1.0".encode("utf-16-le") + b"\x00\x00"),
            make_entry("Software\\Policies\\Test", "Enabled", 4,
                       struct.pack("<I", 0x2A)),
        )
        entries = decode_registry_pol(blob)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["key"], "Software\\Policies\\Test")
        self.assertEqual(entries[0]["value"], "Version")
        self.assertEqual(entries[0]["type_name"], "REG_SZ")
        self.assertEqual(entries[0]["data"], "1.0")
        self.assertEqual(entries[1]["type_name"], "REG_DWORD")
        self.assertEqual(entries[1]["data"], 0x2A)

    def test_bad_signature_raises(self):
        with self.assertRaises(ValueError):
            decode_registry_pol(b"XXXX" + b"\x00" * 8)

    def test_truncated_raises(self):
        blob = make_pol(make_entry("K", "V", 1, "x".encode("utf-16-le")))
        with self.assertRaises(ValueError):
            decode_registry_pol(blob[:-3])

    @unittest.skipUnless(CORPUS_POL.exists(), "corpus Registry.pol not present")
    def test_corpus_policy_decodes(self):
        entries = decode_registry_pol(CORPUS_POL.read_bytes())
        self.assertGreaterEqual(len(entries), 1)
        self.assertTrue(any("QoS" in e["key"] for e in entries))


if __name__ == "__main__":
    unittest.main()

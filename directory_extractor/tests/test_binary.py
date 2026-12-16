import unittest

from directory_extractor.decoders.binary import (
    decode_attribute,
    decode_group_type,
    decode_guid,
    decode_sid,
    decode_uac,
    filetime_to_iso,
)


class TestBinaryDecoders(unittest.TestCase):
    def test_sid(self):
        raw = bytes([1, 2, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 232, 3, 0, 0])
        self.assertEqual(decode_sid(raw), "S-1-5-21-1000")

    def test_guid(self):
        raw = bytes(range(16))
        self.assertEqual(decode_guid(raw), "03020100-0504-0706-0809-0a0b0c0d0e0f")

    def test_filetime(self):
        self.assertEqual(filetime_to_iso(0), "1601-01-01T00:00:00Z")
        self.assertIsNone(filetime_to_iso(-1))

    def test_uac_and_group_type(self):
        self.assertIn("ACCOUNTDISABLE", decode_uac(2))
        self.assertIn("GLOBAL_GROUP", decode_group_type(2))
        self.assertEqual(decode_uac(0), ["NORMAL_ACCOUNT"])

    def test_dispatch_unknown_is_preserved(self):
        raw = b"\xff\x00"
        self.assertEqual(decode_attribute("weirdBlob", raw), raw)
        self.assertEqual(decode_attribute("objectSid", bytes([1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0])),
                         "S-1-5-21")


if __name__ == "__main__":
    unittest.main()

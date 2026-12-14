import unittest

from directory_extractor.decoders.sam import decrypt_hash
from directory_extractor.decoders.sam_crypto import (
    aes128_decrypt_block,
    des_decrypt_block,
    des_encrypt_block,
    rc4,
    transform_key,
)

# Vectors built with an independent implementation (cryptography):
# rid=1001, hashed bootkey=00..0f, NT hash=00112233...eeff.
_RID = 1001
_HASHED = bytes(range(16))
_PLAIN_NT = bytes.fromhex("00112233445566778899aabbccddeeff")
_OLD_STYLE_BLOB = bytes.fromhex("01000100b650de8174fc72dc0b4025a9ac9956ae")
_NEW_STYLE_BLOB = bytes.fromhex(
    "0200020010000000101112131415161718191a1b1c1d1e1f"
    "f482b8f157d93605307911a4341cb326260b768bb9cefb53763376c2051977b1")


class TestSamCrypto(unittest.TestCase):
    def test_rc4_vectors(self):
        self.assertEqual(rc4(b"Key", b"Plaintext").hex(), "bbf316e8d940af0ad3")
        self.assertEqual(rc4(b"Wiki", b"pedia").hex(), "1021bf0420")

    def test_des_fips_vector(self):
        key = bytes.fromhex("133457799BBCDFF1")
        plain = bytes.fromhex("0123456789ABCDEF")
        cipher = bytes.fromhex("85E813540F0AB405")
        self.assertEqual(des_encrypt_block(key, plain), cipher)
        self.assertEqual(des_decrypt_block(key, cipher), plain)

    def test_des_now_is_the_time_vector(self):
        key = bytes.fromhex("0123456789ABCDEF")
        self.assertEqual(des_encrypt_block(key, b"Now is t").hex(),
                         "3fa40e8a984d4815")
        self.assertEqual(
            des_decrypt_block(key, bytes.fromhex("3FA40E8A984D4815")), b"Now is t")

    def test_aes128_nist_vector(self):
        key = bytes(range(16))
        cipher = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        self.assertEqual(aes128_decrypt_block(key, cipher).hex(),
                         "00112233445566778899aabbccddeeff")

    def test_transform_key(self):
        # MS-SAMR 5.1.3 expansion of 01..07 -> zero LSBs (parity-style).
        self.assertEqual(transform_key(bytes(range(1, 8))).hex(),
                         "008080604028180e")

    def test_decrypt_old_style_hash(self):
        result = decrypt_hash(_RID, _OLD_STYLE_BLOB, _HASHED, b"NTPASSWORD\x00")
        self.assertEqual(result, _PLAIN_NT)

    def test_decrypt_new_style_hash(self):
        result = decrypt_hash(_RID, _NEW_STYLE_BLOB, _HASHED, b"NTPASSWORD\x00")
        self.assertEqual(result, _PLAIN_NT)

    def test_new_style_empty_hash_blob_is_none(self):
        blob = bytes.fromhex("0200020000000000") + bytes(range(16))
        self.assertIsNone(
            decrypt_hash(_RID, blob, _HASHED, b"LMPASSWORD\x00"))


if __name__ == "__main__":
    unittest.main()

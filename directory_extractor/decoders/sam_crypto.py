"""Pure-stdlib crypto primitives for SAM hash decryption.

Implements RC4, single DES (encrypt/decrypt, FIPS 46-3 tables) and
AES-128 decryption (block + CBC) so SAM semantic extraction needs no
third-party crypto package. Only the operations the SAM formats use
are provided: RC4 (rev-1 syskey), AES-128-CBC (rev-2 syskey and
new-style hashes) and DES unwrapping of the resulting hash material
(MS-SAMR 2.2.11.1.1).
"""
from __future__ import annotations

# ---------------------------------------------------------------- RC4

def rc4(key: bytes, data: bytes) -> bytes:
    if not key:
        raise ValueError("RC4 key must not be empty")
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) & 0xFF
        state[i], state[j] = state[j], state[i]
    i = j = 0
    out = bytearray()
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        state[i], state[j] = state[j], state[i]
        out.append(byte ^ state[(state[i] + state[j]) & 0xFF])
    return bytes(out)


# ---------------------------------------------------------------- DES

_IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
       62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
       57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
       61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]
_IP_INV = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31,
           38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
           36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
           34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]
_E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13,
      14, 15, 16, 17, 16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25,
      24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]
_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
      2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]
_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2,
        59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36, 63, 55, 47, 39,
        31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37,
        29, 21, 13, 5, 28, 20, 12, 4]
_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4,
        26, 8, 16, 7, 27, 20, 13, 2, 41, 52, 31, 37, 47, 55, 30, 40,
        51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]
_ROTATIONS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
_SBOX = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7,
     0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0,
     15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10,
     3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15,
     13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8,
     13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7,
     1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15,
     13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4,
     3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9,
     14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14,
     11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11,
     10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6,
     4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1,
     13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2,
     6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7,
     1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8,
     2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
]


def _permute(value: int, table: list[int], in_bits: int) -> int:
    out = 0
    for pos in table:
        out = (out << 1) | ((value >> (in_bits - pos)) & 1)
    return out


def _des_subkeys(key8: bytes) -> list[int]:
    permuted = _permute(int.from_bytes(key8, "big"), _PC1, 64)
    c = (permuted >> 28) & 0x0FFFFFFF
    d = permuted & 0x0FFFFFFF
    subkeys = []
    for rot in _ROTATIONS:
        c = ((c << rot) | (c >> (28 - rot))) & 0x0FFFFFFF
        d = ((d << rot) | (d >> (28 - rot))) & 0x0FFFFFFF
        subkeys.append(_permute((c << 28) | d, _PC2, 56))
    return subkeys


def _des_crypt_block(key8: bytes, block8: bytes, decrypt: bool) -> bytes:
    if len(key8) != 8 or len(block8) != 8:
        raise ValueError("DES requires an 8-byte key and block")
    subkeys = _des_subkeys(key8)
    if decrypt:
        subkeys = subkeys[::-1]
    x = _permute(int.from_bytes(block8, "big"), _IP, 64)
    left, right = x >> 32, x & 0xFFFFFFFF
    for subkey in subkeys:
        expanded = _permute(right, _E, 32) ^ subkey
        f = 0
        for j in range(8):
            six = (expanded >> (42 - 6 * j)) & 0x3F
            row = ((six >> 5) << 1) | (six & 1)
            col = (six >> 1) & 0xF
            f = (f << 4) | _SBOX[j][row * 16 + col]
        f = _permute(f, _P, 32)
        left, right = right, left ^ f
    out = _permute((right << 32) | left, _IP_INV, 64)
    return out.to_bytes(8, "big")


def des_encrypt_block(key8: bytes, block8: bytes) -> bytes:
    return _des_crypt_block(key8, block8, decrypt=False)


def des_decrypt_block(key8: bytes, block8: bytes) -> bytes:
    return _des_crypt_block(key8, block8, decrypt=True)


def transform_key(input7: bytes) -> bytes:
    """MS-SAMR 5.1.3: expand 7 bytes to an 8-byte DES key."""
    if len(input7) != 7:
        raise ValueError("transformKey requires exactly 7 bytes")
    out = [
        input7[0] >> 1,
        ((input7[0] & 1) << 6) | (input7[1] >> 2),
        ((input7[1] & 3) << 5) | (input7[2] >> 3),
        ((input7[2] & 7) << 4) | (input7[3] >> 4),
        ((input7[3] & 15) << 3) | (input7[4] >> 5),
        ((input7[4] & 31) << 2) | (input7[5] >> 6),
        ((input7[5] & 63) << 1) | (input7[6] >> 7),
        input7[6] & 0x7F,
    ]
    return bytes((b << 1) & 0xFE for b in out)


def derive_des_keys(rid: int) -> tuple[bytes, bytes]:
    """MS-SAMR 2.2.11.1.3: derive Key1/Key2 from the little-endian RID."""
    import struct as _struct
    key = _struct.pack("<I", rid & 0xFFFFFFFF)
    key1 = bytes([key[0], key[1], key[2], key[3], key[0], key[1], key[2]])
    key2 = bytes([key[3], key[0], key[1], key[2], key[3], key[0], key[1]])
    return transform_key(key1), transform_key(key2)


def sam_des_unwrap(rid: int, material16: bytes) -> bytes:
    """DES-unwrap 16 bytes of hash material with the RID-derived keys."""
    if len(material16) != 16:
        raise ValueError("hash material must be 16 bytes")
    key1, key2 = derive_des_keys(rid)
    return (des_decrypt_block(key1, material16[:8])
            + des_decrypt_block(key2, material16[8:]))


# ---------------------------------------------------------------- AES-128

def _gf_mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        b >>= 1
        a = ((a << 1) ^ 0x11B) & 0xFF if a & 0x80 else (a << 1) & 0xFF
    return result


def _gf_pow(a: int, exponent: int) -> int:
    result = 1
    while exponent:
        if exponent & 1:
            result = _gf_mul(result, a)
        a = _gf_mul(a, a)
        exponent >>= 1
    return result


def _build_sboxes() -> tuple[list[int], list[int]]:
    sbox = [0] * 256
    for value in range(256):
        inv = 0 if value == 0 else _gf_pow(value, 254)
        s = inv
        for shift in (1, 2, 3, 4):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        sbox[value] = (s ^ 0x63) & 0xFF
    inv_sbox = [0] * 256
    for i, v in enumerate(sbox):
        inv_sbox[v] = i
    return sbox, inv_sbox


_SBOX_AES, _INV_SBOX_AES = _build_sboxes()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _aes128_expand_key(key16: bytes) -> bytes:
    if len(key16) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    words = [list(key16[i * 4:(i + 1) * 4]) for i in range(4)]
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]  # RotWord
            temp = [_SBOX_AES[b] for b in temp]  # SubWord
            temp[0] ^= _RCON[i // 4 - 1]
        words.append([words[i - 4][j] ^ temp[j] for j in range(4)])
    return bytes(b for word in words for b in word)


def aes128_decrypt_block(key16: bytes, block16: bytes) -> bytes:
    if len(block16) != 16:
        raise ValueError("AES block must be 16 bytes")
    expanded = _aes128_expand_key(key16)
    state = list(block16)  # state[r + 4c], column-major as in the input

    def add_round_key(round_index: int) -> None:
        base = round_index * 16
        for i in range(16):
            state[i] ^= expanded[base + i]

    def inv_shift_rows() -> None:
        for r in range(1, 4):
            row = [state[r + 4 * c] for c in range(4)]
            for c in range(4):
                state[r + 4 * c] = row[(c - r) % 4]

    def inv_mix_columns() -> None:
        for c in range(4):
            a = state[4 * c:4 * c + 4]
            state[4 * c + 0] = (_gf_mul(a[0], 14) ^ _gf_mul(a[1], 11)
                                ^ _gf_mul(a[2], 13) ^ _gf_mul(a[3], 9))
            state[4 * c + 1] = (_gf_mul(a[0], 9) ^ _gf_mul(a[1], 14)
                                ^ _gf_mul(a[2], 11) ^ _gf_mul(a[3], 13))
            state[4 * c + 2] = (_gf_mul(a[0], 13) ^ _gf_mul(a[1], 9)
                                ^ _gf_mul(a[2], 14) ^ _gf_mul(a[3], 11))
            state[4 * c + 3] = (_gf_mul(a[0], 11) ^ _gf_mul(a[1], 13)
                                ^ _gf_mul(a[2], 9) ^ _gf_mul(a[3], 14))

    add_round_key(10)
    for round_index in range(9, 0, -1):
        inv_shift_rows()
        for i in range(16):
            state[i] = _INV_SBOX_AES[state[i]]
        add_round_key(round_index)
        inv_mix_columns()
    inv_shift_rows()
    for i in range(16):
        state[i] = _INV_SBOX_AES[state[i]]
    add_round_key(0)
    return bytes(state)


def aes_cbc_decrypt(key16: bytes, iv16: bytes, data: bytes) -> bytes:
    """AES-128-CBC decrypt; a trailing partial block is zero-padded."""
    if len(iv16) != 16:
        raise ValueError("CBC IV must be 16 bytes")
    out = bytearray()
    previous = iv16
    for off in range(0, len(data), 16):
        block = data[off:off + 16].ljust(16, b"\x00")
        plain = aes128_decrypt_block(key16, block)
        out.extend(p ^ q for p, q in zip(plain, previous))
        previous = block
    return bytes(out)

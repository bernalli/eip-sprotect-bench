# SPDX-License-Identifier: CC0-1.0
"""Ethereum address helpers for the dependency-free builder."""

_MASK = (1 << 64) - 1
_ROTATIONS = (
    0,
    1,
    62,
    28,
    27,
    36,
    44,
    6,
    55,
    20,
    3,
    10,
    43,
    25,
    39,
    41,
    45,
    15,
    21,
    8,
    18,
    2,
    61,
    56,
    14,
)
_ROUNDS = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)


def _rotate(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK


def keccak256(data: bytes) -> bytes:
    """Keccak-f[1600], 136-byte rate and Ethereum's original 0x01 suffix."""
    padded = bytearray(data + b"\x01")
    padded.extend(bytes(-len(padded) % 136))
    padded[-1] |= 0x80
    a = [0] * 25
    for start in range(0, len(padded), 136):
        for i in range(17):
            offset = start + i * 8
            a[i] ^= int.from_bytes(padded[offset : offset + 8], "little")
        for rc in _ROUNDS:
            c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
            b = [0] * 25
            for i, rot in enumerate(_ROTATIONS):
                y, x = divmod(i, 5)
                d = c[x - 1] ^ _rotate(c[(x + 1) % 5], 1)
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotate(a[i] ^ d, rot)
            for i in range(25):
                row, x = divmod(i, 5)
                a[i] = b[i] ^ (~b[row * 5 + (x + 1) % 5] & b[row * 5 + (x + 2) % 5])
            a[0] ^= rc
    return b"".join(word.to_bytes(8, "little") for word in a[:4])


def create_address(sender: bytes, nonce: int) -> bytes:
    """Hash the short RLP list [20-byte address, canonical nonce]."""
    raw = nonce.to_bytes((nonce.bit_length() + 7) // 8, "big")
    encoded = raw if 0 < nonce < 128 else bytes([0x80 + len(raw)]) + raw
    return keccak256(bytes([0xD5 + len(encoded), 0x94]) + sender + encoded)[-20:]


def create2_address(sender: bytes, salt: int, initcode: bytes) -> bytes:
    """Derive the EIP-1014 destination from the exact memory slice."""
    return keccak256(b"\xff" + sender + salt.to_bytes(32, "big") + keccak256(initcode))[-20:]

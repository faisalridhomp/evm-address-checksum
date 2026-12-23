"""EIP-55 checksummed EVM addresses, with a pure-Python Keccak-256.

Note: ``hashlib.sha3_256`` is NIST SHA-3, *not* Keccak-256 (different
padding suffix: 0x06 vs 0x01), so it cannot be used for EIP-55. The
Keccak-f[1600] permutation below is implemented from the Keccak spec
using only the standard library.
"""

import argparse
import re
import sys

_MASK64 = (1 << 64) - 1

_ROUND_CONSTANTS = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

# Rotation offsets r[x][y].
_ROTATION_OFFSETS = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]


def _rotl(value: int, shift: int) -> int:
    if shift == 0:
        return value & _MASK64
    return ((value << shift) | (value >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    """Run the 24-round Keccak-f[1600] permutation in place.

    ``state`` is 25 lanes; lane (x, y) lives at index ``x + 5 * y``.
    """
    for rc in _ROUND_CONSTANTS:
        # Theta
        columns = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        for x in range(5):
            delta = columns[(x - 1) % 5] ^ _rotl(columns[(x + 1) % 5], 1)
            for y in range(5):
                state[x + 5 * y] ^= delta
        # Rho and Pi
        moved = [0] * 25
        for x in range(5):
            for y in range(5):
                new_x, new_y = y, (2 * x + 3 * y) % 5
                moved[new_x + 5 * new_y] = _rotl(
                    state[x + 5 * y], _ROTATION_OFFSETS[x][y]
                )
        # Chi
        for y in range(5):
            row = moved[5 * y:5 * y + 5]
            for x in range(5):
                state[x + 5 * y] = row[x] ^ (
                    (~row[(x + 1) % 5] & _MASK64) & row[(x + 2) % 5]
                )
        # Iota
        state[0] ^= rc


def keccak256(data: bytes = b"") -> bytes:
    """Return the Keccak-256 digest of ``data`` (rate 1088, suffix 0x01)."""
    rate = 136  # bytes: (1600 - 2 * 256) / 8
    # pad10*1 with the Keccak domain suffix bit pattern 01.
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)

    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset:offset + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        _keccak_f1600(state)

    output = bytearray()
    while len(output) < 32:
        for i in range(rate // 8):
            output += state[i].to_bytes(8, "little")
        if len(output) < 32:
            _keccak_f1600(state)
    return bytes(output[:32])


_ADDRESS_RE = re.compile(r"^(0[xX])?[0-9a-fA-F]{40}$")


def _normalize(address: str) -> str:
    if not isinstance(address, str) or not _ADDRESS_RE.match(address.strip()):
        raise ValueError(f"not a 20-byte hex address: {address!r}")
    text = address.strip()
    if text[:2].lower() == "0x":
        text = text[2:]
    return text.lower()


def to_checksum_address(address: str) -> str:
    """Encode ``address`` (any casing, optional 0x) as EIP-55 checksummed."""
    lower = _normalize(address)
    digest = keccak256(lower.encode("ascii")).hex()
    chars = [
        char.upper() if char in "abcdef" and int(digest[i], 16) >= 8 else char
        for i, char in enumerate(lower)
    ]
    return "0x" + "".join(chars)


def is_valid_checksum(address: str) -> bool:
    """True if ``address`` is well-formed and carries a valid EIP-55 checksum.

    All-lowercase and all-uppercase addresses carry no checksum information;
    per EIP-55 they are accepted as valid (unchecksummed) addresses.
    """
    try:
        lower = _normalize(address)
    except ValueError:
        return False
    text = address.strip()
    body = text[2:] if text[:2].lower() == "0x" else text
    if body == lower or body == lower.upper():
        return True
    return to_checksum_address(lower) == "0x" + body


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Encode or validate EIP-55 checksummed EVM addresses."
    )
    parser.add_argument("address", help="20-byte hex address, with or without 0x")
    parser.add_argument(
        "--check", action="store_true",
        help="validate the checksum instead of encoding (exit 1 if invalid)",
    )
    args = parser.parse_args(argv)
    try:
        if args.check:
            valid = is_valid_checksum(args.address)
            print("valid" if valid else "invalid")
            return 0 if valid else 1
        print(to_checksum_address(args.address))
        return 0
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

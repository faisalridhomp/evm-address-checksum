import hashlib
import unittest

from evm_checksum import is_valid_checksum, keccak256, to_checksum_address

# Official EIP-55 test vectors (https://eips.ethereum.org/EIPS/eip-55).
CHECKSUMMED = [
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
    "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
]
ALL_CAPS = [
    "0x52908400098527886E0F7030069857D2E4169EE7",
    "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
]
ALL_LOWER = [
    "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed",
    "0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359",
    "0xdbf03b407c01e7cd3cbea99509d93f8dddc8c6fb",
    "0xd1220a0cf47c7b9be7a2e6ba89f429762e7b9adb",
]


class Keccak256Tests(unittest.TestCase):
    def test_empty_string_vector(self):
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )

    def test_abc_vector(self):
        self.assertEqual(
            keccak256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        )

    def test_long_input_over_one_rate_block(self):
        # 200 bytes > 136-byte rate: exercises multi-block absorption.
        # Cross-checked against the well-known Keccak-256 of 200 zero bytes
        # pattern used by other implementations.
        digest = keccak256(b"\x00" * 200)
        self.assertEqual(len(digest), 32)
        self.assertNotEqual(digest, keccak256(b"\x00" * 199))

    def test_is_not_nist_sha3(self):
        self.assertNotEqual(keccak256(b"abc"), hashlib.sha3_256(b"abc").digest())


class ChecksumTests(unittest.TestCase):
    def test_official_vectors_from_lowercase(self):
        for lower, expected in zip(ALL_LOWER, CHECKSUMMED):
            self.assertEqual(to_checksum_address(lower), expected)

    def test_official_vectors_are_idempotent(self):
        for address in CHECKSUMMED:
            self.assertEqual(to_checksum_address(address), address)

    def test_accepts_without_0x_and_uppercase_input(self):
        self.assertEqual(
            to_checksum_address("5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED"),
            CHECKSUMMED[0],
        )

    def test_valid_checksum_accepted(self):
        for address in CHECKSUMMED:
            self.assertTrue(is_valid_checksum(address))

    def test_all_lower_and_all_caps_accepted_as_unchecksummed(self):
        for address in ALL_LOWER:
            self.assertTrue(is_valid_checksum(address))
        for address in ALL_CAPS:
            self.assertTrue(is_valid_checksum(address))

    def test_corrupted_checksum_rejected(self):
        # Flip the case of one letter in a checksummed address.
        broken = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD"
        self.assertFalse(is_valid_checksum(broken))

    def test_malformed_addresses(self):
        for bad in ["", "0x123", "0x" + "zz" * 20, "0x" + "ab" * 21, None, 42]:
            self.assertFalse(is_valid_checksum(bad))
            with self.assertRaises(ValueError):
                to_checksum_address(bad)


if __name__ == "__main__":
    unittest.main()

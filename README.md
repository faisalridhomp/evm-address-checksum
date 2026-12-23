# evm-address-checksum

Encode and validate [EIP-55](https://eips.ethereum.org/EIPS/eip-55)
checksummed EVM addresses in pure Python (standard library only).

The catch most implementations get wrong: `hashlib.sha3_256` is NIST
SHA-3, **not** Keccak-256 — different padding suffix, different digest,
wrong checksum casing. This project implements Keccak-f[1600] from the
spec in ~80 lines, so there are zero dependencies.

## Usage

```bash
python3 evm_checksum.py 0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed
python3 evm_checksum.py --check 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed
```

Actual output:

```
0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed
valid
```

`--check` exits 0 for valid, 1 for invalid, 2 for malformed input.
Per EIP-55, all-lowercase and all-uppercase addresses carry no
checksum and are accepted as valid (unchecksummed).

As a library:

```python
from evm_checksum import keccak256, to_checksum_address, is_valid_checksum

to_checksum_address("0xdbf03b407c01e7cd3cbea99509d93f8dddc8c6fb")
# '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB'
is_valid_checksum("0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB")  # True
keccak256(b"").hex()
# 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
```

## Tests

```bash
python3 -m unittest -v
```

11 tests: the official EIP-55 test vectors, Keccak-256 known digests
(empty string, `"abc"`), a check that the digest differs from NIST
SHA3-256, corrupted-checksum rejection, and malformed-input handling.

## Limitations

- Pure Python Keccak is slow compared to a native implementation —
  fine for address checksums, not for hashing megabytes.
- Addresses only: no ICAP, no EIP-1191 chain-specific checksums.

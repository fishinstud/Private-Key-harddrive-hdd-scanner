from hashlib import sha256
import tempfile
import unittest
from pathlib import Path

from Scanner import BASE58_ALPHABET, parse_wif, scan_directory_for_private_keys


def _base58_encode(payload: bytes) -> str:
    number = int.from_bytes(payload, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = BASE58_ALPHABET[remainder] + encoded
    leading_zeroes = len(payload) - len(payload.lstrip(b"\x00"))
    return ("1" * leading_zeroes) + encoded


def _base58check(payload: bytes) -> str:
    checksum = sha256(sha256(payload).digest()).digest()[:4]
    return _base58_encode(payload + checksum)


VALID_UNCOMPRESSED = _base58check(b"\x80" + (1).to_bytes(32, "big"))
VALID_COMPRESSED = _base58check(b"\x80" + (1).to_bytes(32, "big") + b"\x01")
BAD_CHECKSUM = VALID_UNCOMPRESSED[:-1] + ("1" if VALID_UNCOMPRESSED[-1] != "1" else "2")


class ScannerTests(unittest.TestCase):
    def test_parse_wif_validates_compression_metadata(self):
        self.assertFalse(parse_wif(VALID_UNCOMPRESSED).compressed)
        self.assertTrue(parse_wif(VALID_COMPRESSED).compressed)

    def test_parse_wif_rejects_bad_checksum(self):
        with self.assertRaises(ValueError):
            parse_wif(BAD_CHECKSUM)

    def test_scan_reports_only_valid_unique_wif_keys(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "keys.txt").write_text(
                f"valid={VALID_UNCOMPRESSED}\nagain={VALID_UNCOMPRESSED}\ninvalid={BAD_CHECKSUM}\ncompressed={VALID_COMPRESSED}\n",
                encoding="utf-8",
            )
            (root / "empty.bin").write_bytes(b"")

            keys = scan_directory_for_private_keys(root, quiet=True, workers=2, max_size_mb=None)

        self.assertEqual([key.value for key in keys], sorted([VALID_UNCOMPRESSED, VALID_COMPRESSED]))

    def test_negative_max_size_is_rejected(self):
        with self.assertRaises(ValueError):
            scan_directory_for_private_keys(Path.cwd(), quiet=True, workers=1, max_size_mb=-1)


if __name__ == "__main__":
    unittest.main()

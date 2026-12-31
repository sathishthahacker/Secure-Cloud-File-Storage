"""Unit tests for AES-256-GCM encryption and offline IAM/S3 policy checks."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT_DIR / "src"
sys.path.insert(0, str(SRC_DIR))

from cryptography.exceptions import InvalidTag  # noqa: E402

from crypto_utils import decrypt_bytes, decrypt_file, encrypt_bytes, encrypt_file, sha256_file  # noqa: E402
from policy_checker import check_bucket_policy, check_iam_policy, validate_policy_file  # noqa: E402


class TestCryptoUtils(unittest.TestCase):
    def test_encrypt_decrypt_bytes_roundtrip(self) -> None:
        plaintext = b"top-secret cloud payload \x00\xff"
        blob = encrypt_bytes(plaintext, "correct-horse-battery-staple")
        self.assertTrue(blob.startswith(b"SCFS\x01"))
        self.assertNotEqual(blob, plaintext)
        self.assertEqual(decrypt_bytes(blob, "correct-horse-battery-staple"), plaintext)

    def test_wrong_passphrase_fails(self) -> None:
        blob = encrypt_bytes(b"hello", "right-pass")
        with self.assertRaises(InvalidTag):
            decrypt_bytes(blob, "wrong-pass")

    def test_tampered_ciphertext_fails(self) -> None:
        blob = bytearray(encrypt_bytes(b"integrity check", "my-pass"))
        blob[-1] ^= 0xFF
        with self.assertRaises(InvalidTag):
            decrypt_bytes(bytes(blob), "my-pass")

    def test_file_roundtrip_preserves_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "doc.txt"
            enc = Path(tmp) / "doc.scfs"
            dec = Path(tmp) / "doc.restored.txt"
            src.write_text("AWS S3 + IAM + AES-256-GCM", encoding="utf-8")

            encrypt_file(src, enc, "test-passphrase")
            decrypt_file(enc, dec, "test-passphrase")
            self.assertEqual(sha256_file(src), sha256_file(dec))


class TestPolicyChecker(unittest.TestCase):
    def test_shipped_policies_pass_checks(self) -> None:
        iam_findings = validate_policy_file(ROOT_DIR / "policies" / "iam-least-privilege.json", "iam")
        bucket_findings = validate_policy_file(ROOT_DIR / "policies" / "s3-bucket-policy.json", "bucket")
        self.assertEqual(iam_findings, [])
        self.assertEqual(bucket_findings, [])

    def test_detects_wildcard_iam_policy(self) -> None:
        bad = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
        findings = check_iam_policy(bad)
        self.assertEqual(len(findings), 2)

    def test_detects_missing_tls_and_sse_deny(self) -> None:
        bad = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]}
        findings = check_bucket_policy(bad)
        self.assertEqual(len(findings), 3)


if __name__ == "__main__":
    unittest.main()

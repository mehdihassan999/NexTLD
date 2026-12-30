"""Unit tests for scanner.tls.monitor."""

import unittest
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from scanner.tls.monitor import classify_certificate_expiry, parse_x509_certificate


def _make_test_cert_der(
    cn: str = "example.com",
    san_names=None,
    days_valid: int = 90,
    key_size: int = 2048,
) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    now = datetime.now(timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days_valid))
    )
    if san_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(n) for n in san_names]),
            critical=False,
        )
    cert = builder.sign(key, hashes.SHA256())
    return cert.public_bytes(serialization.Encoding.DER)


class TestTlsMonitor(unittest.TestCase):
    def test_classify_certificate_expiry(self):
        now = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(classify_certificate_expiry(now - timedelta(days=1), now)["expiry_status"], "expired")
        self.assertEqual(classify_certificate_expiry(now + timedelta(days=5), now)["expiry_status"], "critical")
        self.assertEqual(classify_certificate_expiry(now + timedelta(days=12), now)["expiry_status"], "high")
        self.assertEqual(classify_certificate_expiry(now + timedelta(days=20), now)["expiry_status"], "upcoming")
        self.assertEqual(classify_certificate_expiry(now + timedelta(days=60), now)["expiry_status"], "healthy")

    def test_parse_x509_certificate_valid_and_mismatch(self):
        der = _make_test_cert_der(cn="example.com", san_names=["example.com", "*.example.com"], days_valid=45)
        parsed = parse_x509_certificate(der, hostname="sub.example.com")
        self.assertEqual(parsed["common_name"], "example.com")
        self.assertEqual(parsed["key_algorithm"], "RSA")
        self.assertEqual(parsed["key_size"], 2048)
        self.assertEqual(parsed["signature_algorithm"], "sha256")
        self.assertTrue(parsed["hostname_match"])
        self.assertEqual(parsed["expiry_status"], "healthy")

        mismatch = parse_x509_certificate(der, hostname="other.org")
        self.assertFalse(mismatch["hostname_match"])


if __name__ == "__main__":
    unittest.main()

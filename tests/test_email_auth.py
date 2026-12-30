"""Unit tests for scanner.email_auth modules."""

import base64
import unittest
from unittest.mock import MagicMock, patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from scanner.email_auth.dkim import parse_dkim_record
from scanner.email_auth.dmarc import parse_dmarc_record
from scanner.email_auth.spf import analyze_spf, parse_spf_tokens


class TestEmailAuth(unittest.TestCase):
    def test_parse_spf_tokens_valid_and_invalid(self):
        parsed = parse_spf_tokens("v=spf1 ip4:192.0.2.0/24 include:_spf.google.com ~all")
        self.assertTrue(parsed["valid_version"])
        self.assertEqual(parsed["errors"], [])
        self.assertEqual(len(parsed["mechanisms"]), 3)

        bad = parse_spf_tokens("v=spf1 ip4:not-an-ip bogusmech +all")
        self.assertTrue(len(bad["errors"]) >= 2)

    @patch("scanner.email_auth.spf._fetch_spf_txt_records")
    def test_spf_plus_all_and_lookup_limit(self, mock_fetch):
        mock_fetch.side_effect = lambda dom, resolver=None: (
            ["v=spf1 include:a.com include:b.com include:c.com include:d.com include:e.com include:f.com include:g.com include:h.com include:i.com include:j.com include:k.com +all"]
            if dom == "example.com"
            else ["v=spf1 -all"]
        )
        res = analyze_spf("example.com")
        codes = {obs["code"] for obs in res["observations"]}
        self.assertIn("spf_plus_all", codes)
        self.assertIn("spf_lookup_limit_exceeded", codes)
        self.assertGreater(res["lookup_count"], 10)

    def test_parse_dkim_record_rsa_and_revoked(self):
        revoked = parse_dkim_record("v=DKIM1; k=rsa; p=")
        self.assertTrue(revoked["valid"])
        self.assertTrue(revoked["revoked"])

        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        der = priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        b64 = base64.b64encode(der).decode("ascii")
        parsed = parse_dkim_record(f"v=DKIM1; k=rsa; p={b64}")
        self.assertTrue(parsed["valid"])
        self.assertEqual(parsed["key_type"], "rsa")
        self.assertEqual(parsed["key_bits"], 2048)
        self.assertIsNotNone(parsed["public_key_hash"])

    def test_parse_dmarc_record(self):
        res = parse_dmarc_record("v=DMARC1; p=reject; sp=quarantine; aspf=s; adkim=r; pct=100; rua=mailto:dmarc@example.com")
        self.assertTrue(res["valid"])
        self.assertEqual(res["policy"], "reject")
        self.assertEqual(res["subdomain_policy"], "quarantine")
        self.assertEqual(res["aspf"], "s")

        bad = parse_dmarc_record("v=DMARC1; p=invalid; pct=200")
        self.assertFalse(bad["valid"])
        self.assertEqual(len(bad["errors"]), 2)


if __name__ == "__main__":
    unittest.main()

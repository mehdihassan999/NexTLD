"""Unit tests for scanner.dns modules."""

import unittest
from unittest.mock import MagicMock, patch
import dns.exception
import dns.query
import dns.resolver

from scanner.dns.analyzer import analyze_dns_security, check_axfr
from scanner.dns.collector import collect_dns_records
from scanner.dns.dnssec import assess_dnssec


class TestDnsModule(unittest.TestCase):
    def test_collect_dns_records_nxdomain(self):
        mock_res = MagicMock()
        mock_res.resolve.side_effect = dns.resolver.NXDOMAIN()
        result = collect_dns_records("nonexistent.example.com", record_types=["A", "MX"], resolver=mock_res)
        self.assertTrue(result["nxdomain"])
        self.assertEqual(result["errors"]["A"], "NXDOMAIN")

    def test_assess_dnssec_not_deployed(self):
        mock_res = MagicMock()
        mock_ans = MagicMock()
        mock_ans.rrset = None
        mock_res.resolve.return_value = mock_ans

        res = assess_dnssec("example.com", resolver=mock_res)
        self.assertFalse(res["dnssec_enabled"])
        self.assertEqual(res["validation_status"], "not_deployed")

    @patch("scanner.dns.analyzer.resolve_public_ips")
    @patch("scanner.dns.analyzer.dns.query.xfr")
    def test_check_axfr_refused_vs_exposed(self, mock_xfr, mock_resolve_ips):
        mock_resolve_ips.return_value = ["198.51.100.10"]
        mock_xfr.side_effect = dns.query.TransferError(5)
        refused = check_axfr("example.com", "ns1.example.com")
        self.assertEqual(refused["status"], "refused")

        mock_xfr.side_effect = dns.exception.Timeout()
        timed_out = check_axfr("example.com", "ns1.example.com")
        self.assertEqual(timed_out["status"], "timeout")

    @patch("scanner.dns.analyzer.check_axfr")
    @patch("scanner.dns.analyzer.assess_dnssec")
    @patch("scanner.dns.analyzer.collect_dns_records")
    def test_analyze_dns_security_detects_axfr_and_missing_caa(
        self, mock_collect, mock_dnssec, mock_axfr
    ):
        mock_collect.return_value = {
            "domain": "example.com",
            "nxdomain": False,
            "records": {
                "A": [{"value": "93.184.216.34", "ttl": 300, "priority": None}],
                "NS": [{"value": "ns1.example.com", "ttl": 300, "priority": None}],
                "CAA": [],
                "CNAME": [],
            },
            "errors": {},
        }
        mock_dnssec.return_value = {
            "dnssec_enabled": False,
            "validation_status": "not_deployed",
            "weak_algorithms": [],
            "errors": [],
        }
        mock_axfr.return_value = {
            "nameserver": "ns1.example.com",
            "ip": "93.184.216.34",
            "status": "unauthorized_transfer",
            "record_count": 12,
        }

        analysis = analyze_dns_security("example.com")
        codes = {obs["code"] for obs in analysis["observations"]}
        self.assertIn("dns_axfr_exposed", codes)
        self.assertIn("dns_missing_caa", codes)
        self.assertIn("dns_insufficient_ns", codes)


if __name__ == "__main__":
    unittest.main()

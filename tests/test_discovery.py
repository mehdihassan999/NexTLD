"""Unit tests for scanner.discovery modules."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from scanner.discovery.ct_logs import discover_domains_from_ct, extract_registrable_domain
from scanner.discovery.domain_discovery import DomainDiscoveryManager
from scanner.discovery.tld_discovery import discover_rdap_tlds


class TestDiscovery(unittest.TestCase):
    def test_extract_registrable_domain(self):
        self.assertEqual(extract_registrable_domain("*.api.example.com", "com"), "example.com")
        self.assertEqual(extract_registrable_domain("sub.example.co.uk", "co.uk"), "example.co.uk")
        self.assertIsNone(extract_registrable_domain("example.org", "com"))
        self.assertIsNone(extract_registrable_domain("com", "com"))

    @patch("scanner.discovery.ct_logs.requests.get")
    def test_discover_domains_from_ct(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.json.return_value = [
            {"common_name": "*.alpha.com", "name_value": "alpha.com\nwww.alpha.com"},
            {"common_name": "beta.com", "name_value": "beta.com"},
        ]
        mock_get.return_value = mock_resp

        domains = discover_domains_from_ct("com", limit=10)
        self.assertEqual(domains, ["alpha.com", "beta.com"])

    @patch("scanner.discovery.tld_discovery.get_bootstrap_data")
    def test_discover_rdap_tlds(self, mock_bootstrap):
        mock_bootstrap.return_value = {
            "services": [
                [["com", "net"], ["https://rdap.verisign.com/com/v1/"]],
                [["org"], ["https://rdap.publicinterestregistry.org/rdap/"]],
            ]
        }
        tlds = discover_rdap_tlds()
        self.assertEqual(tlds["com"], "https://rdap.verisign.com/com/v1/")
        self.assertEqual(tlds["org"], "https://rdap.publicinterestregistry.org/rdap/")

    @patch("scanner.discovery.domain_discovery.discover_domains_from_ct")
    def test_discovery_manager_deduplication(self, mock_ct):
        mock_ct.return_value = ["example.com", "test.com"]
        with tempfile.TemporaryDirectory() as tmpdir:
            dataset = Path(tmpdir) / "seeds.txt"
            dataset.write_text("example.com\n# comment\nnewsite.org\n", encoding="utf-8")

            manager = DomainDiscoveryManager(tlds=["com"])
            results = manager.discover(dataset_path=dataset)

        by_name = {r["domain_name"]: r for r in results}
        self.assertEqual(sorted(by_name.keys()), ["example.com", "newsite.org", "test.com"])
        self.assertEqual(len(by_name["example.com"]["sources"]), 2)


if __name__ == "__main__":
    unittest.main()

"""Unit tests for scanner.rdap.client."""

import unittest
from unittest.mock import MagicMock, patch
import requests

from scanner.rdap.client import build_rdap_url, lookup_domain, normalize_domain


class TestRdapClient(unittest.TestCase):
    def test_normalize_domain_valid(self):
        self.assertEqual(normalize_domain("  Example.COM. "), "example.com")

    def test_normalize_domain_invalid(self):
        with self.assertRaises(ValueError):
            normalize_domain("not_a_domain")
        with self.assertRaises(ValueError):
            normalize_domain("")

    def test_build_rdap_url(self):
        self.assertEqual(
            build_rdap_url("https://rdap.verisign.com/com/v1/", "example.com"),
            "https://rdap.verisign.com/com/v1/domain/example.com",
        )
        self.assertEqual(
            build_rdap_url("https://rdap.org", "example.org"),
            "https://rdap.org/domain/example.org",
        )

    def test_lookup_domain_invalid_input(self):
        result = lookup_domain("invalid")
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "invalid_domain")

    @patch("scanner.rdap.client.find_rdap_server")
    def test_lookup_domain_unsupported_tld(self, mock_find_server):
        mock_find_server.side_effect = LookupError("No RDAP server found")
        result = lookup_domain("example.unknown")
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "unsupported_tld")

    @patch("scanner.rdap.client.find_rdap_server")
    @patch("scanner.rdap.client.requests.get")
    def test_lookup_domain_success(self, mock_get, mock_find_server):
        mock_find_server.return_value = "https://rdap.verisign.com/com/v1/"
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.ok = True
        mock_response.json.return_value = {"ldhName": "EXAMPLE.COM", "events": []}
        mock_get.return_value = mock_response

        result = lookup_domain("example.com")
        self.assertTrue(result["success"])
        self.assertEqual(result["domain"], "example.com")
        self.assertEqual(result["status_code"], 200)
        self.assertEqual(result["raw_data"]["ldhName"], "EXAMPLE.COM")

    @patch("scanner.rdap.client.find_rdap_server")
    @patch("scanner.rdap.client.requests.get")
    def test_lookup_domain_not_found(self, mock_get, mock_find_server):
        mock_find_server.return_value = "https://rdap.verisign.com/com/v1/"
        mock_response = MagicMock()
        mock_response.status_code = 404
        mock_response.ok = False
        mock_get.return_value = mock_response

        result = lookup_domain("nonexistent-example-12345.com")
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "not_found")
        self.assertEqual(result["status_code"], 404)

    @patch("scanner.rdap.client.find_rdap_server")
    @patch("scanner.rdap.client.requests.get")
    def test_lookup_domain_timeout(self, mock_get, mock_find_server):
        mock_find_server.return_value = "https://rdap.verisign.com/com/v1/"
        mock_get.side_effect = requests.Timeout("timed out")

        result = lookup_domain("example.com", timeout=5)
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "timeout")

    @patch("scanner.rdap.client.find_rdap_server")
    @patch("scanner.rdap.client.requests.get")
    def test_lookup_domain_rate_limited(self, mock_get, mock_find_server):
        mock_find_server.return_value = "https://rdap.verisign.com/com/v1/"
        mock_response = MagicMock()
        mock_response.status_code = 429
        mock_response.ok = False
        mock_get.return_value = mock_response

        result = lookup_domain("example.com")
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "rate_limited")

    @patch("scanner.rdap.client.find_rdap_server")
    @patch("scanner.rdap.client.requests.get")
    def test_lookup_domain_invalid_json(self, mock_get, mock_find_server):
        mock_find_server.return_value = "https://rdap.verisign.com/com/v1/"
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.ok = True
        mock_response.json.side_effect = ValueError("No JSON")
        mock_get.return_value = mock_response

        result = lookup_domain("example.com")
        self.assertFalse(result["success"])
        self.assertEqual(result["error_type"], "invalid_json")


if __name__ == "__main__":
    unittest.main()

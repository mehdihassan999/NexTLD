"""Unit tests for scanner.security.guards."""

import socket
import unittest
from unittest.mock import patch

from scanner.security.guards import (
    SecurityValidationError,
    is_domain_in_scope,
    is_restricted_ip,
    resolve_public_ips,
    validate_domain_input,
)


class TestSecurityGuards(unittest.TestCase):
    def test_validate_domain_input_accepts_valid_domains(self):
        self.assertEqual(validate_domain_input("  Example.COM. "), "example.com")
        self.assertEqual(validate_domain_input("sub.domain.co.uk"), "sub.domain.co.uk")

    def test_validate_domain_input_rejects_malformed_and_internal(self):
        for bad in ["127.0.0.1", "http://example.com", "test.local", "host.internal", "bad domain.com", ""]:
            with self.assertRaises(SecurityValidationError):
                validate_domain_input(bad)

    def test_is_restricted_ip(self):
        self.assertTrue(is_restricted_ip("127.0.0.1"))
        self.assertTrue(is_restricted_ip("10.0.0.5"))
        self.assertTrue(is_restricted_ip("172.16.0.1"))
        self.assertTrue(is_restricted_ip("192.168.1.1"))
        self.assertTrue(is_restricted_ip("169.254.169.254"))
        self.assertTrue(is_restricted_ip("::1"))
        self.assertFalse(is_restricted_ip("93.184.216.34"))

    @patch("scanner.security.guards.socket.getaddrinfo")
    def test_resolve_public_ips_blocks_private_resolution(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))
        ]
        with self.assertRaises(SecurityValidationError):
            resolve_public_ips("rebind.example.com")

    @patch("scanner.security.guards.socket.getaddrinfo")
    def test_resolve_public_ips_allows_public(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ]
        self.assertEqual(resolve_public_ips("example.com"), ["93.184.216.34"])

    def test_is_domain_in_scope(self):
        self.assertTrue(is_domain_in_scope("sub.example.com", ["example.com"]))
        self.assertFalse(is_domain_in_scope("other.com", ["example.com"]))
        self.assertTrue(is_domain_in_scope("anything.com", []))


if __name__ == "__main__":
    unittest.main()

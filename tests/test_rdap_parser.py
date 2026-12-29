"""Unit tests for scanner.rdap.parser."""

import unittest
from datetime import timezone

from scanner.rdap.parser import parse_rdap_response


class TestRdapParser(unittest.TestCase):
    def test_parse_full_rdap_response(self):
        sample = {
            "ldhName": "EXAMPLE.COM",
            "status": ["client delete prohibited", "client transfer prohibited"],
            "events": [
                {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
                {"eventAction": "last changed", "eventDate": "2026-08-14T07:01:44Z"},
            ],
            "entities": [
                {
                    "roles": ["registrar"],
                    "vcardArray": [
                        "vcard",
                        [
                            ["version", {}, "text", "4.0"],
                            ["fn", {}, "text", "Example Registrar Inc."],
                        ],
                    ],
                }
            ],
            "nameservers": [
                {"ldhName": "A.IANA-SERVERS.NET"},
                {"ldhName": "B.IANA-SERVERS.NET"},
            ],
        }

        parsed = parse_rdap_response(sample)
        self.assertEqual(parsed["domain_name"], "example.com")
        self.assertEqual(parsed["registrar"], "Example Registrar Inc.")
        self.assertEqual(parsed["registration_date"].year, 1995)
        self.assertEqual(parsed["expiration_date"].year, 2027)
        self.assertEqual(parsed["expiration_date"].tzinfo, timezone.utc)
        self.assertEqual(parsed["nameservers"], ["a.iana-servers.net", "b.iana-servers.net"])
        self.assertEqual(
            parsed["statuses"],
            ["client delete prohibited", "client transfer prohibited"],
        )

    def test_parse_missing_dates_and_entities(self):
        parsed = parse_rdap_response({"ldhName": "minimal.org"})
        self.assertEqual(parsed["domain_name"], "minimal.org")
        self.assertIsNone(parsed["registrar"])
        self.assertIsNone(parsed["registration_date"])
        self.assertIsNone(parsed["expiration_date"])
        self.assertIsNone(parsed["last_updated_date"])
        self.assertEqual(parsed["nameservers"], [])
        self.assertEqual(parsed["statuses"], [])


if __name__ == "__main__":
    unittest.main()

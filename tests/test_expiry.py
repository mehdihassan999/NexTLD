"""Unit tests for scanner.expiry modules."""

import unittest
from datetime import datetime, timedelta, timezone

from scanner.expiry.expiry_checker import calculate_days_remaining, classify_expiration
from scanner.expiry.expiry_filter import (
    filter_expired,
    filter_expiring_24_hours,
    filter_expiring_30_days,
    filter_expiring_7_days,
    filter_expiring_within,
    filter_unverified,
    summarize_expiration_buckets,
)


class TestExpiry(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
        self.records = [
            {"domain_name": "past.com", "expiration_date": self.now - timedelta(days=2)},
            {"domain_name": "soon12h.com", "expiration_date": self.now + timedelta(hours=12)},
            {"domain_name": "soon5d.com", "expiration_date": self.now + timedelta(days=5)},
            {"domain_name": "soon20d.com", "expiration_date": self.now + timedelta(days=20)},
            {"domain_name": "active.com", "expiration_date": self.now + timedelta(days=90)},
            {"domain_name": "missing.com", "expiration_date": None},
        ]

    def test_classify_expiration(self):
        self.assertEqual(classify_expiration(None, self.now)["expiry_status"], "unknown")
        self.assertFalse(classify_expiration(None, self.now)["is_verified"])
        self.assertEqual(
            classify_expiration(self.now - timedelta(hours=1), self.now)["expiry_status"],
            "expired",
        )
        self.assertEqual(
            classify_expiration(self.now + timedelta(hours=12), self.now)["expiry_status"],
            "expiring_24h",
        )
        self.assertEqual(
            classify_expiration(self.now + timedelta(days=5), self.now)["expiry_status"],
            "expiring_7d",
        )
        self.assertEqual(
            classify_expiration(self.now + timedelta(days=20), self.now)["expiry_status"],
            "expiring_30d",
        )
        self.assertEqual(
            classify_expiration(self.now + timedelta(days=60), self.now)["expiry_status"],
            "active",
        )

    def test_calculate_days_remaining(self):
        self.assertIsNone(calculate_days_remaining(None, self.now))
        self.assertEqual(calculate_days_remaining(self.now + timedelta(days=10), self.now), 10)

    def test_filters_and_summary(self):
        self.assertEqual([r["domain_name"] for r in filter_expired(self.records, self.now)], ["past.com"])
        self.assertEqual([r["domain_name"] for r in filter_expiring_24_hours(self.records, self.now)], ["soon12h.com"])
        self.assertEqual(
            [r["domain_name"] for r in filter_expiring_7_days(self.records, self.now)],
            ["soon12h.com", "soon5d.com"],
        )
        self.assertEqual(
            [r["domain_name"] for r in filter_expiring_30_days(self.records, self.now)],
            ["soon12h.com", "soon5d.com", "soon20d.com"],
        )
        self.assertEqual([r["domain_name"] for r in filter_unverified(self.records)], ["missing.com"])

        summary = summarize_expiration_buckets(self.records, self.now)
        self.assertEqual(summary["total"], 6)
        self.assertEqual(summary["expired"], 1)
        self.assertEqual(summary["expiring_24h"], 1)
        self.assertEqual(summary["expiring_7d"], 1)
        self.assertEqual(summary["expiring_30d"], 1)
        self.assertEqual(summary["active"], 1)
        self.assertEqual(summary["unknown"], 1)

    def test_filter_by_tld_and_custom_days(self):
        mixed = [
            {"domain_name": "alpha.com", "expiration_date": self.now + timedelta(days=2)},
            {"domain_name": "beta.org", "expiration_date": self.now + timedelta(days=2)},
            {"domain_name": "gamma.com", "expiration_date": self.now + timedelta(days=25)},
            {"domain_name": "delta.com", "expiration_date": self.now + timedelta(days=45)},
        ]
        com_2d = filter_expiring_within(mixed, days=2, reference_time=self.now, tld=".com")
        self.assertEqual([r["domain_name"] for r in com_2d], ["alpha.com"])

        com_30d = filter_expiring_within(mixed, days=30, reference_time=self.now, tld="com")
        self.assertEqual([r["domain_name"] for r in com_30d], ["alpha.com", "gamma.com"])

        gam = filter_expiring_within(mixed, days=30, reference_time=self.now, tld="com", domain_query="gamma")
        self.assertEqual([r["domain_name"] for r in gam], ["gamma.com"])


if __name__ == "__main__":
    unittest.main()

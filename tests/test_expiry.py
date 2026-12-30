"""Unit tests for scanner.expiry modules."""

import unittest
from datetime import datetime, timedelta, timezone

from scanner.expiry.expiry_checker import calculate_days_remaining, classify_expiration
from scanner.expiry.expiry_filter import (
    filter_by_tld,
    filter_expired,
    filter_expiring_15_days,
    filter_expiring_24_hours,
    filter_expiring_30_days,
    filter_expiring_7_days,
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
            {"domain_name": "soon12d.org", "expiration_date": self.now + timedelta(days=12)},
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
            classify_expiration(self.now + timedelta(days=5), self.now)["expiry_status"],
            "critical",
        )
        self.assertEqual(
            classify_expiration(self.now + timedelta(days=12), self.now)["expiry_status"],
            "high",
        )
        self.assertEqual(
            classify_expiration(self.now + timedelta(days=20), self.now)["expiry_status"],
            "upcoming",
        )
        self.assertEqual(
            classify_expiration(self.now + timedelta(days=60), self.now)["expiry_status"],
            "healthy",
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
            [r["domain_name"] for r in filter_expiring_15_days(self.records, self.now)],
            ["soon12h.com", "soon5d.com", "soon12d.org"],
        )
        self.assertEqual(
            [r["domain_name"] for r in filter_expiring_30_days(self.records, self.now)],
            ["soon12h.com", "soon5d.com", "soon12d.org", "soon20d.com"],
        )
        self.assertEqual([r["domain_name"] for r in filter_unverified(self.records)], ["missing.com"])
        self.assertEqual([r["domain_name"] for r in filter_by_tld(self.records, "org")], ["soon12d.org"])

        summary = summarize_expiration_buckets(self.records, self.now)
        self.assertEqual(summary["total"], 7)
        self.assertEqual(summary["expired"], 1)
        self.assertEqual(summary["critical"], 2)
        self.assertEqual(summary["high"], 1)
        self.assertEqual(summary["upcoming"], 1)
        self.assertEqual(summary["healthy"], 1)
        self.assertEqual(summary["unknown"], 1)


if __name__ == "__main__":
    unittest.main()

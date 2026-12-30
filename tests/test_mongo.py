"""Unit tests for database.mongo using mocked pymongo collections."""

import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

from database.mongo import ensure_mongo_indexes, query_expiring_domains_mongo, save_assessment_to_mongo


class TestMongoPersistence(unittest.TestCase):
    def test_ensure_mongo_indexes(self):
        mock_db = MagicMock()
        ensure_mongo_indexes(mock_db)
        mock_db.domains.create_index.assert_called()
        mock_db.security_findings.create_index.assert_called()
        mock_db.alerts.create_index.assert_called()

    def test_save_assessment_to_mongo(self):
        mock_db = MagicMock()
        assessment = {
            "domain": "example.com",
            "rdap": {
                "success": True,
                "parsed": {"registrar": "Example Reg", "nameservers": ["ns1.example.com"], "statuses": []},
                "expiry": {"days_remaining": 10, "expiry_status": "high"},
            },
            "dns": {"dnssec": {"validation_status": "not_deployed"}},
            "email_auth": {"posture_grade": "moderate", "spf": {"present": True, "lookup_count": 2}, "dmarc": {"policy": "none"}},
            "tls": {"success": False},
            "findings": [
                {
                    "finding_uid": "abc123",
                    "title": "Test Finding",
                    "category": "dns",
                    "description": "desc",
                    "technical_evidence": "ev",
                    "severity": "medium",
                    "confidence": "high",
                    "verification_status": "verified_misconfiguration",
                    "risk_score": 4.5,
                    "potential_impact": "impact",
                    "remediation": "fix",
                    "status": "open",
                }
            ],
            "risk_summary": {"overall_risk": "medium", "risk_score": 4.5},
            "alerts": [
                {
                    "alert_key": "example.com:domain_expiry_high",
                    "alert_type": "domain_expiry_high",
                    "severity": "high",
                    "title": "Expiring",
                    "message": "10 days left",
                }
            ],
        }

        save_assessment_to_mongo(mock_db, assessment)
        mock_db.domains.update_one.assert_called_once()
        mock_db.security_findings.update_one.assert_called_once()
        mock_db.alerts.update_one.assert_called_once()

    def test_query_expiring_domains_mongo_computes_live_days(self):
        now = datetime(2026, 12, 30, 12, 0, 0, tzinfo=timezone.utc)
        mock_db = MagicMock()
        mock_db.domains.find.return_value.sort.return_value = [
            {"domain_name": "soon5d.com", "expiration_date": now + timedelta(days=5)},
            {"domain_name": "soon25d.com", "expiration_date": now + timedelta(days=25)},
        ]

        rows = query_expiring_domains_mongo(mock_db, days=30, reference_time=now)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["days_remaining"], 5)
        self.assertEqual(rows[1]["days_remaining"], 25)


if __name__ == "__main__":
    unittest.main()

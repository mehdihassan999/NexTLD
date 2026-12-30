"""Unit tests for change detection, findings risk scoring, and alerting."""

import unittest

from scanner.alerts.engine import generate_alerts_for_domain
from scanner.findings.change_detector import detect_configuration_changes
from scanner.findings.engine import build_finding, compute_finding_score, summarize_domain_risk


class TestFindingsAndAlerts(unittest.TestCase):
    def test_detect_configuration_changes(self):
        prev = {
            "a_records": ["93.184.216.34"],
            "dmarc_policy": "reject",
            "registrar": "Registrar A",
        }
        curr = {
            "a_records": ["93.184.216.35"],
            "dmarc_policy": "none",
            "registrar": "Registrar A",
        }
        changes = detect_configuration_changes("example.com", prev, curr)
        cats = {c["change_category"]: c for c in changes}
        self.assertIn("a_records", cats)
        self.assertFalse(cats["a_records"]["is_suspicious"])
        self.assertIn("dmarc_policy", cats)
        self.assertTrue(cats["dmarc_policy"]["is_suspicious"])

    def test_risk_scoring_and_finding_builder(self):
        score_confirmed = compute_finding_score("high", "high", "confirmed_vulnerability")
        score_inconclusive = compute_finding_score("high", "low", "inconclusive_result")
        self.assertGreater(score_confirmed, score_inconclusive)

        finding = build_finding(
            "example.com",
            "dns",
            {
                "code": "dns_axfr_exposed",
                "severity": "high",
                "confidence": "high",
                "verification_status": "confirmed_vulnerability",
                "title": "AXFR exposed",
                "evidence": "ns1 allowed AXFR",
            },
        )
        summary = summarize_domain_risk([finding])
        self.assertEqual(summary["overall_risk"], "high")
        self.assertEqual(summary["finding_count"], 1)

    def test_alert_deduplication(self):
        alerts = generate_alerts_for_domain(
            "example.com",
            expiry_info={"is_verified": True, "expiry_status": "critical", "days_remaining": 4},
            findings=[
                {"code": "dns_axfr_exposed", "severity": "high", "title": "AXFR", "technical_evidence": "open"},
                {"code": "dns_axfr_exposed", "severity": "high", "title": "AXFR", "technical_evidence": "open"},
            ],
        )
        self.assertEqual(len(alerts), 2)


if __name__ == "__main__":
    unittest.main()

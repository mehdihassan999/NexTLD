"""Unit tests for FastAPI endpoints and PDF report generation."""

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from fastapi.testclient import TestClient

from api.app import app
from config.settings import settings
from scanner.reporting.pdf_report import generate_domain_report_pdf


class TestApiAndPdf(unittest.TestCase):
    def test_health_endpoint(self):
        client = TestClient(app)
        resp = client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "ok")

    def test_api_key_enforcement(self):
        client = TestClient(app)
        with patch("api.app.settings", replace(settings, api_key="secret-token")):
            resp = client.get("/api/v1/rdap/example.com")
        self.assertEqual(resp.status_code, 401)

    def test_api_rejects_private_or_internal_domain(self):
        client = TestClient(app)
        resp = client.get("/api/v1/dns/test.local")
        self.assertEqual(resp.status_code, 400)

    def test_generate_domain_report_pdf(self):
        sample = {
            "domain": "example.com",
            "assessed_at": "2026-12-30T12:00:00+00:00",
            "rdap": {"success": False, "error": "Not run"},
            "dns": {"dnssec": {"validation_status": "not_deployed"}},
            "email_auth": {"spf": {"present": True}, "dmarc": {"policy": "reject"}, "posture_grade": "strong"},
            "tls": {"success": False, "error": "Not run"},
            "findings": [
                {
                    "title": "Missing CAA record",
                    "category": "dns",
                    "severity": "informational",
                    "confidence": "high",
                    "verification_status": "informational_observation",
                    "risk_score": 0.25,
                    "technical_evidence": "No CAA record found.",
                    "remediation": "Publish a CAA record.",
                }
            ],
            "risk_summary": {"overall_risk": "informational", "risk_score": 0.25},
            "alerts": [],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            out = Path(tmpdir) / "example.pdf"
            generated = generate_domain_report_pdf(sample, out)
            self.assertTrue(generated.exists())
            self.assertGreater(generated.stat().st_size, 500)


if __name__ == "__main__":
    unittest.main()

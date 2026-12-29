"""Unit tests for scanner.scheduler and CLI runner."""

import io
import json
import unittest
from contextlib import contextmanager, redirect_stdout
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from scanner.scheduler import ScanScheduler
from scripts import run_scanner


class TestScanScheduler(unittest.TestCase):
    def test_load_runtime_config_applies_db_overrides(self):
        mock_conn = MagicMock()

        @contextmanager
        def fake_session():
            yield mock_conn

        db_overrides = {
            "discovery_tlds": "io, .dev, app",
            "rdap_rate_limit_delay": "0.5",
            "batch_check_limit": "75",
            "recheck_interval_hours": "12",
            "scan_interval_seconds": "1800",
        }

        scheduler = ScanScheduler()
        with patch("scanner.scheduler.db_session", fake_session), patch(
            "scanner.scheduler.get_system_settings", return_value=db_overrides
        ):
            scheduler._load_runtime_config()

        self.assertEqual(scheduler.tlds, ["io", "dev", "app"])
        self.assertEqual(scheduler.rate_limit_delay, 0.5)
        self.assertEqual(scheduler.batch_check_limit, 75)
        self.assertEqual(scheduler.recheck_interval_hours, 12)
        self.assertEqual(scheduler.scan_interval_seconds, 1800)

    def test_run_once_completes_cycle(self):
        mock_conn = MagicMock()

        @contextmanager
        def fake_session():
            yield mock_conn

        scheduler = ScanScheduler(tlds=["com"], rate_limit_delay=0.0)
        with patch("scanner.scheduler.db_session", fake_session), patch(
            "scanner.scheduler.get_system_settings", return_value={}
        ), patch("scanner.scheduler.create_scan_record", return_value=99), patch(
            "scanner.scheduler.complete_scan_record"
        ) as mock_complete, patch.object(
            scheduler, "sync_tlds", return_value=1
        ), patch.object(
            scheduler, "run_discovery", return_value=5
        ), patch.object(
            scheduler,
            "check_due_domains",
            return_value={"checked": 5, "succeeded": 4, "failed": 1},
        ):
            summary = scheduler.run_once()

        self.assertEqual(summary, {"discovered": 5, "checked": 5, "succeeded": 4, "failed": 1})
        mock_complete.assert_called_once()
        self.assertEqual(mock_complete.call_args.kwargs["status"], "completed")
        self.assertEqual(mock_complete.call_args.kwargs["scan_id"], 99)

    def test_run_once_logs_failure_and_reraises(self):
        mock_conn = MagicMock()

        @contextmanager
        def fake_session():
            yield mock_conn

        scheduler = ScanScheduler(tlds=["com"], rate_limit_delay=0.0)
        with patch("scanner.scheduler.db_session", fake_session), patch(
            "scanner.scheduler.get_system_settings", return_value={}
        ), patch("scanner.scheduler.create_scan_record", return_value=101), patch(
            "scanner.scheduler.complete_scan_record"
        ) as mock_complete, patch(
            "scanner.scheduler.log_error"
        ) as mock_log_err, patch.object(
            scheduler, "sync_tlds", side_effect=RuntimeError("boom")
        ):
            with self.assertRaises(RuntimeError):
                scheduler.run_once()

        self.assertEqual(mock_complete.call_args.kwargs["status"], "failed")
        mock_log_err.assert_called_once()


class TestCliRunner(unittest.TestCase):
    def test_check_single_domain_success(self):
        fake_lookup = {
            "success": True,
            "domain": "example.com",
            "rdap_server": "https://rdap.verisign.com/com/v1/",
            "raw_data": {"ldhName": "example.com"},
        }
        fake_parsed = {
            "domain_name": "example.com",
            "registrar": "IANA",
            "registration_date": datetime(1995, 8, 14, tzinfo=timezone.utc),
            "expiration_date": datetime(2028, 8, 13, tzinfo=timezone.utc),
            "last_updated_date": datetime(2025, 8, 14, tzinfo=timezone.utc),
            "nameservers": ["a.iana-servers.net"],
            "statuses": ["client delete prohibited"],
        }

        buf = io.StringIO()
        with patch("scripts.run_scanner.lookup_domain", return_value=fake_lookup), patch(
            "scripts.run_scanner.parse_rdap_response", return_value=fake_parsed
        ), redirect_stdout(buf):
            code = run_scanner.check_single_domain("example.com")

        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["domain"], "example.com")
        self.assertEqual(payload["registrar"], "IANA")
        self.assertTrue(payload["is_verified"])


if __name__ == "__main__":
    unittest.main()

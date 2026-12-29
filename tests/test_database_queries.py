"""Unit tests for MongoDB database.queries using mocked collections."""

import unittest
from datetime import datetime, timezone
from unittest.mock import MagicMock

from database.queries import (
    get_system_settings,
    save_rdap_result,
    upsert_system_setting,
    upsert_tld,
)


class TestDatabaseQueries(unittest.TestCase):
    def test_upsert_tld(self):
        mock_tlds = MagicMock()
        mock_db = {"tlds": mock_tlds}

        tld = upsert_tld(mock_db, ".COM", "https://rdap.verisign.com/com/v1/", True)
        self.assertEqual(tld, "com")
        mock_tlds.update_one.assert_called_once()
        filter_arg, update_arg = mock_tlds.update_one.call_args[0]
        self.assertEqual(filter_arg, {"tld_name": "com"})
        self.assertEqual(update_arg["$set"]["rdap_server"], "https://rdap.verisign.com/com/v1/")
        self.assertTrue(update_arg["$set"]["rdap_supported"])

    def test_save_rdap_result_records_history_on_change(self):
        mock_domains = MagicMock()
        mock_domains.find_one.return_value = {
            "_id": "dom-1",
            "registrar": "Old Registrar",
            "expiration_date": datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc),
            "expiry_status": "expiring_7d",
        }
        mock_rdap = MagicMock()
        mock_history = MagicMock()
        mock_db = {
            "domains": mock_domains,
            "rdap_records": mock_rdap,
            "domain_history": mock_history,
        }

        rdap_result = {
            "success": True,
            "rdap_server": "https://rdap.verisign.com/com/v1/",
            "status_code": 200,
            "raw_data": {"ldhName": "example.com"},
            "error_type": None,
            "error": None,
        }
        parsed = {
            "registrar": "New Registrar",
            "registration_date": datetime(2020, 1, 1, tzinfo=timezone.utc),
            "expiration_date": datetime(2027, 12, 1, tzinfo=timezone.utc),
            "last_updated_date": datetime(2026, 12, 2, tzinfo=timezone.utc),
            "nameservers": ["ns1.example.com"],
            "statuses": ["active"],
        }
        expiry = {"days_remaining": 365, "expiry_status": "active"}

        save_rdap_result(mock_db, "dom-1", rdap_result, parsed, expiry)
        mock_rdap.insert_one.assert_called_once()
        self.assertEqual(mock_history.insert_one.call_count, 3)
        mock_domains.update_one.assert_called_once()

    def test_get_and_upsert_system_settings(self):
        mock_settings = MagicMock()
        mock_settings.find.return_value = [
            {"setting_key": "batch_check_limit", "setting_value": "25"},
            {"setting_key": "discovery_tlds", "setting_value": "com,io"},
        ]
        mock_db = {"system_settings": mock_settings}

        cfg = get_system_settings(mock_db)
        self.assertEqual(cfg, {"batch_check_limit": "25", "discovery_tlds": "com,io"})

        upsert_system_setting(mock_db, " batch_check_limit ", "100")
        mock_settings.update_one.assert_called_once()
        filter_arg, update_arg = mock_settings.update_one.call_args[0]
        self.assertEqual(filter_arg, {"setting_key": "batch_check_limit"})
        self.assertEqual(update_arg["$set"]["setting_value"], "100")


if __name__ == "__main__":
    unittest.main()

"""Database package for NexTLD."""

from database.connection import db_session, ensure_database_exists, get_connection
from database.queries import (
    complete_scan_record,
    create_scan_record,
    get_domains_due_for_check,
    get_system_settings,
    init_database,
    log_error,
    save_rdap_result,
    upsert_discovered_domain,
    upsert_discovery_source,
    upsert_system_setting,
    upsert_tld,
)

__all__ = [
    "complete_scan_record",
    "create_scan_record",
    "db_session",
    "ensure_database_exists",
    "get_connection",
    "get_domains_due_for_check",
    "get_system_settings",
    "init_database",
    "log_error",
    "save_rdap_result",
    "upsert_discovered_domain",
    "upsert_discovery_source",
    "upsert_system_setting",
    "upsert_tld",
]

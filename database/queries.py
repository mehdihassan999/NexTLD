"""MongoDB persistence helpers and index setup for NexTLD."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from pymongo import ASCENDING, DESCENDING
from pymongo.database import Database

from config.settings import settings


def _to_utc_dt(dt: Optional[datetime]) -> Optional[datetime]:
    """Normalize a datetime to timezone-aware UTC."""
    if dt is None:
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def init_database(db: Database) -> None:
    """Create MongoDB collections and indexes for NexTLD."""
    db["tlds"].create_index([("tld_name", ASCENDING)], unique=True)
    db["discovery_sources"].create_index([("name", ASCENDING)], unique=True)

    db["domains"].create_index([("domain_name", ASCENDING)], unique=True)
    db["domains"].create_index([("expiration_date", ASCENDING)])
    db["domains"].create_index([("expiry_status", ASCENDING)])
    db["domains"].create_index([("rdap_status", ASCENDING)])
    db["domains"].create_index([("next_check_at", ASCENDING)])
    db["domains"].create_index([("tld_name", ASCENDING)])

    db["rdap_records"].create_index([("domain_id", ASCENDING), ("checked_at", DESCENDING)])
    db["domain_history"].create_index([("domain_id", ASCENDING), ("changed_at", DESCENDING)])
    db["scan_history"].create_index([("started_at", DESCENDING)])
    db["error_logs"].create_index([("created_at", DESCENDING)])
    db["system_settings"].create_index([("setting_key", ASCENDING)], unique=True)


def upsert_tld(
    db: Database,
    tld_name: str,
    rdap_server: Optional[str] = None,
    rdap_supported: bool = False,
) -> str:
    """Insert or update a TLD record and return the normalized TLD name."""
    cleaned = tld_name.strip().lower().lstrip(".")
    now = datetime.now(timezone.utc)
    db["tlds"].update_one(
        {"tld_name": cleaned},
        {
            "$set": {
                "rdap_server": rdap_server,
                "rdap_supported": bool(rdap_supported),
                "updated_at": now,
            },
            "$setOnInsert": {
                "tld_name": cleaned,
                "created_at": now,
            },
        },
        upsert=True,
    )
    return cleaned


def upsert_discovery_source(
    db: Database,
    name: str,
    source_type: str = "public_api",
    description: Optional[str] = None,
) -> str:
    """Insert or update a discovery source and return its name."""
    now = datetime.now(timezone.utc)
    set_fields: Dict[str, Any] = {"source_type": source_type}
    if description is not None:
        set_fields["description"] = description

    db["discovery_sources"].update_one(
        {"name": name},
        {
            "$set": set_fields,
            "$setOnInsert": {
                "name": name,
                "is_active": True,
                "created_at": now,
            },
        },
        upsert=True,
    )
    return name


def upsert_discovered_domain(
    db: Database,
    domain_name: str,
    tld_name: str,
    source_name: str,
) -> Any:
    """
    Insert a discovered domain (if new) and link it to its discovery source
    without creating duplicate documents. Returns the domain _id.
    """
    cleaned_tld = upsert_tld(db, tld_name)
    upsert_discovery_source(db, source_name)
    now = datetime.now(timezone.utc)

    db["domains"].update_one(
        {"domain_name": domain_name},
        {
            "$set": {
                "tld_name": cleaned_tld,
                "updated_at": now,
            },
            "$addToSet": {
                "sources": source_name,
            },
            "$setOnInsert": {
                "domain_name": domain_name,
                "registrar": None,
                "registration_date": None,
                "expiration_date": None,
                "last_updated_date": None,
                "days_remaining": None,
                "expiry_status": "unknown",
                "rdap_status": "pending",
                "nameservers": [],
                "statuses": [],
                "last_checked_at": None,
                "next_check_at": None,
                "created_at": now,
            },
        },
        upsert=True,
    )
    doc = db["domains"].find_one({"domain_name": domain_name}, {"_id": 1})
    return doc["_id"] if doc else None


def get_domains_due_for_check(db: Database, limit: int = 50) -> List[Dict[str, Any]]:
    """
    Fetch domains that have never been checked or whose next_check_at has passed.
    """
    now = datetime.now(timezone.utc)
    cursor = (
        db["domains"]
        .find(
            {
                "$or": [
                    {"last_checked_at": None},
                    {"next_check_at": None},
                    {"next_check_at": {"$lte": now}},
                ]
            },
            {
                "_id": 1,
                "domain_name": 1,
                "registrar": 1,
                "expiration_date": 1,
                "expiry_status": 1,
            },
        )
        .sort([("last_checked_at", ASCENDING), ("next_check_at", ASCENDING)])
        .limit(int(limit))
    )

    results: List[Dict[str, Any]] = []
    for doc in cursor:
        doc["id"] = doc["_id"]
        results.append(doc)
    return results


def _record_field_change(
    db: Database,
    domain_id: Any,
    field_name: str,
    old_val: Optional[str],
    new_val: Optional[str],
) -> None:
    """Insert a domain_history document if the tracked field value actually changed."""
    if (old_val or None) == (new_val or None):
        return
    db["domain_history"].insert_one(
        {
            "domain_id": domain_id,
            "field_name": field_name,
            "old_value": old_val,
            "new_value": new_val,
            "changed_at": datetime.now(timezone.utc),
        }
    )


def save_rdap_result(
    db: Database,
    domain_id: Any,
    rdap_result: Dict[str, Any],
    parsed_data: Optional[Dict[str, Any]] = None,
    expiry_info: Optional[Dict[str, Any]] = None,
    recheck_hours: Optional[int] = None,
) -> None:
    """
    Persist RDAP lookup result, parsed domain metadata, nameservers, statuses,
    and historical field changes.
    """
    now_utc = datetime.now(timezone.utc)
    hours = recheck_hours if recheck_hours is not None else settings.recheck_interval_hours
    next_check = now_utc + timedelta(hours=hours)

    existing = (
        db["domains"].find_one(
            {"_id": domain_id},
            {"registrar": 1, "expiration_date": 1, "expiry_status": 1},
        )
        or {}
    )

    db["rdap_records"].insert_one(
        {
            "domain_id": domain_id,
            "rdap_server": rdap_result.get("rdap_server"),
            "http_status": rdap_result.get("status_code"),
            "raw_json": rdap_result.get("raw_data"),
            "lookup_success": bool(rdap_result.get("success")),
            "error_type": rdap_result.get("error_type"),
            "error_message": rdap_result.get("error"),
            "checked_at": now_utc,
        }
    )

    if rdap_result.get("success") and parsed_data is not None:
        exp_dt = _to_utc_dt(parsed_data.get("expiration_date"))
        reg_dt = _to_utc_dt(parsed_data.get("registration_date"))
        upd_dt = _to_utc_dt(parsed_data.get("last_updated_date"))
        registrar = parsed_data.get("registrar")
        days_rem = expiry_info.get("days_remaining") if expiry_info else None
        exp_status = expiry_info.get("expiry_status", "unknown") if expiry_info else "unknown"

        old_exp_dt = existing.get("expiration_date")
        old_exp = (
            old_exp_dt.strftime("%Y-%m-%d %H:%M:%S")
            if isinstance(old_exp_dt, datetime)
            else (str(old_exp_dt) if old_exp_dt else None)
        )
        new_exp = exp_dt.strftime("%Y-%m-%d %H:%M:%S") if exp_dt else None

        _record_field_change(db, domain_id, "registrar", existing.get("registrar"), registrar)
        _record_field_change(db, domain_id, "expiration_date", old_exp, new_exp)
        _record_field_change(
            db, domain_id, "expiry_status", existing.get("expiry_status"), exp_status
        )

        db["domains"].update_one(
            {"_id": domain_id},
            {
                "$set": {
                    "registrar": registrar,
                    "registration_date": reg_dt,
                    "expiration_date": exp_dt,
                    "last_updated_date": upd_dt,
                    "days_remaining": days_rem,
                    "expiry_status": exp_status,
                    "rdap_status": "success",
                    "nameservers": list(parsed_data.get("nameservers", [])),
                    "statuses": list(parsed_data.get("statuses", [])),
                    "last_checked_at": now_utc,
                    "next_check_at": next_check,
                    "updated_at": now_utc,
                }
            },
        )
    else:
        rdap_status = (rdap_result.get("error_type") or "failed")[:32]
        db["domains"].update_one(
            {"_id": domain_id},
            {
                "$set": {
                    "rdap_status": rdap_status,
                    "last_checked_at": now_utc,
                    "next_check_at": next_check,
                    "updated_at": now_utc,
                }
            },
        )


def create_scan_record(
    db: Database, scan_type: str, source_name: Optional[str] = None
) -> Any:
    """Create a scan_history entry and return its _id."""
    res = db["scan_history"].insert_one(
        {
            "scan_type": scan_type,
            "source_name": source_name,
            "domains_discovered": 0,
            "domains_checked": 0,
            "domains_succeeded": 0,
            "domains_failed": 0,
            "status": "running",
            "started_at": datetime.now(timezone.utc),
            "completed_at": None,
            "notes": None,
        }
    )
    return res.inserted_id


def complete_scan_record(
    db: Database,
    scan_id: Any,
    domains_discovered: int = 0,
    domains_checked: int = 0,
    domains_succeeded: int = 0,
    domains_failed: int = 0,
    status: str = "completed",
    notes: Optional[str] = None,
) -> None:
    """Update a scan_history entry when a scan completes or fails."""
    db["scan_history"].update_one(
        {"_id": scan_id},
        {
            "$set": {
                "domains_discovered": domains_discovered,
                "domains_checked": domains_checked,
                "domains_succeeded": domains_succeeded,
                "domains_failed": domains_failed,
                "status": status,
                "completed_at": datetime.now(timezone.utc),
                "notes": notes,
            }
        },
    )


def log_error(
    db: Database,
    module: str,
    message: str,
    domain_name: Optional[str] = None,
    error_type: Optional[str] = None,
) -> None:
    """Insert an error log entry into error_logs."""
    db["error_logs"].insert_one(
        {
            "module": module,
            "domain_name": domain_name,
            "error_type": error_type,
            "message": message,
            "created_at": datetime.now(timezone.utc),
        }
    )


def get_system_settings(db: Database) -> Dict[str, str]:
    """Fetch all persisted key/value overrides from system_settings."""
    return {
        str(doc["setting_key"]): str(doc["setting_value"])
        for doc in db["system_settings"].find({}, {"setting_key": 1, "setting_value": 1})
        if doc.get("setting_key") is not None
    }


def upsert_system_setting(db: Database, key: str, value: str) -> None:
    """Insert or update a single system_settings entry."""
    db["system_settings"].update_one(
        {"setting_key": key.strip()},
        {
            "$set": {
                "setting_value": str(value),
                "updated_at": datetime.now(timezone.utc),
            },
            "$setOnInsert": {"setting_key": key.strip()},
        },
        upsert=True,
    )

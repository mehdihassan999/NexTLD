"""Filtering helpers for domain expiration monitoring windows."""

from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from scanner.expiry.expiry_checker import classify_expiration


def _get_expiration(record: Dict[str, Any]) -> Optional[datetime]:
    return record.get("expiration_date")


def filter_expiring_within(
    records: Iterable[Dict[str, Any]],
    days: int,
    reference_time: Optional[datetime] = None,
    tld: Optional[str] = None,
    domain_query: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Return domains with verified expiration dates expiring within `days` days (0 <= delta <= days),
    optionally filtered by TLD (e.g. 'com') and/or domain substring.
    Excludes already-expired and unverified domains.
    """
    if days < 0:
        raise ValueError("days must be non-negative.")

    ref_utc = reference_time or datetime.now(timezone.utc)
    if ref_utc.tzinfo is None:
        ref_utc = ref_utc.replace(tzinfo=timezone.utc)

    target_tld = tld.strip().lower().lstrip(".") if tld else None
    target_query = domain_query.strip().lower() if domain_query else None

    matched: List[Dict[str, Any]] = []
    max_seconds = days * 86400

    for record in records:
        domain_name = str(record.get("domain_name") or "").lower()
        record_tld = str(record.get("tld") or record.get("tld_name") or "").lower().lstrip(".")
        if not record_tld and "." in domain_name:
            record_tld = domain_name.rsplit(".", 1)[-1]

        if target_tld and record_tld != target_tld:
            continue
        if target_query and target_query not in domain_name:
            continue

        exp_dt = _get_expiration(record)
        if exp_dt is None:
            continue
        exp_utc = exp_dt if exp_dt.tzinfo else exp_dt.replace(tzinfo=timezone.utc)
        seconds = (exp_utc - ref_utc).total_seconds()
        if 0 <= seconds <= max_seconds:
            matched.append(record)

    return sorted(matched, key=lambda r: _get_expiration(r))


def filter_expiring_30_days(
    records: Iterable[Dict[str, Any]],
    reference_time: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Return domains expiring within 30 days."""
    return filter_expiring_within(records, days=30, reference_time=reference_time)


def filter_expiring_7_days(
    records: Iterable[Dict[str, Any]],
    reference_time: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Return domains expiring within 7 days."""
    return filter_expiring_within(records, days=7, reference_time=reference_time)


def filter_expiring_24_hours(
    records: Iterable[Dict[str, Any]],
    reference_time: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Return domains expiring within 24 hours."""
    return filter_expiring_within(records, days=1, reference_time=reference_time)


def filter_expired(
    records: Iterable[Dict[str, Any]],
    reference_time: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Return domains whose verified expiration date is in the past."""
    ref_utc = reference_time or datetime.now(timezone.utc)
    matched: List[Dict[str, Any]] = []

    for record in records:
        classification = classify_expiration(_get_expiration(record), reference_time=ref_utc)
        if classification["expiry_status"] == "expired":
            matched.append(record)

    return sorted(matched, key=lambda r: _get_expiration(r))


def filter_unverified(records: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return domains whose expiration date is missing or unverified."""
    return [record for record in records if _get_expiration(record) is None]


def summarize_expiration_buckets(
    records: Iterable[Dict[str, Any]],
    reference_time: Optional[datetime] = None,
) -> Dict[str, int]:
    """Count domains across expiration status buckets."""
    counts = {
        "total": 0,
        "expired": 0,
        "expiring_24h": 0,
        "expiring_7d": 0,
        "expiring_30d": 0,
        "active": 0,
        "unknown": 0,
    }
    for record in records:
        counts["total"] += 1
        status = classify_expiration(
            _get_expiration(record),
            reference_time=reference_time,
        )["expiry_status"]
        counts[status] = counts.get(status, 0) + 1

    return counts

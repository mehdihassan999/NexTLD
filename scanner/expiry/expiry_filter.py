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
) -> List[Dict[str, Any]]:
    """
    Return domains with verified expiration dates expiring within `days` days (0 <= delta <= days).
    Excludes already-expired and unverified domains.
    """
    if days < 0:
        raise ValueError("days must be non-negative.")

    ref_utc = reference_time or datetime.now(timezone.utc)
    if ref_utc.tzinfo is None:
        ref_utc = ref_utc.replace(tzinfo=timezone.utc)

    matched: List[Dict[str, Any]] = []
    max_seconds = days * 86400

    for record in records:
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


def filter_expiring_15_days(
    records: Iterable[Dict[str, Any]],
    reference_time: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Return domains expiring within 15 days."""
    return filter_expiring_within(records, days=15, reference_time=reference_time)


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


def filter_by_tld(records: Iterable[Dict[str, Any]], tld: str) -> List[Dict[str, Any]]:
    """Return domain records matching a specific TLD."""
    target = tld.strip().lower().lstrip(".")
    return [
        record
        for record in records
        if str(record.get("domain_name", "")).lower().endswith(f".{target}")
    ]


def summarize_expiration_buckets(
    records: Iterable[Dict[str, Any]],
    reference_time: Optional[datetime] = None,
) -> Dict[str, int]:
    """Count domains across expiration status buckets."""
    counts = {
        "total": 0,
        "expired": 0,
        "critical": 0,
        "high": 0,
        "upcoming": 0,
        "healthy": 0,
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

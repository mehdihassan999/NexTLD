"""Expiration date calculation and status classification."""

from datetime import datetime, timezone
from typing import Any, Dict, Optional


def _ensure_utc(dt: datetime) -> datetime:
    """Normalize a datetime to UTC-aware."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def calculate_days_remaining(
    expiration_date: Optional[datetime],
    reference_time: Optional[datetime] = None,
) -> Optional[int]:
    """
    Calculate whole days remaining until `expiration_date`.
    Returns None if `expiration_date` is missing/unverified.
    Negative values indicate the domain has already expired.
    """
    if expiration_date is None:
        return None

    exp_utc = _ensure_utc(expiration_date)
    ref_utc = _ensure_utc(reference_time) if reference_time else datetime.now(timezone.utc)
    return (exp_utc - ref_utc).days


def classify_expiration(
    expiration_date: Optional[datetime],
    reference_time: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Classify a domain's expiration state without treating missing dates as confirmed.

    Statuses:
    - 'unknown': expiration_date is None / unverified
    - 'expired': expiration_date is in the past
    - 'expiring_24h': expires within 24 hours
    - 'expiring_7d': expires within 7 days
    - 'expiring_30d': expires within 30 days
    - 'active': expires in more than 30 days
    """
    if expiration_date is None:
        return {
            "days_remaining": None,
            "hours_remaining": None,
            "expiry_status": "unknown",
            "is_verified": False,
        }

    exp_utc = _ensure_utc(expiration_date)
    ref_utc = _ensure_utc(reference_time) if reference_time else datetime.now(timezone.utc)
    delta = exp_utc - ref_utc
    seconds_remaining = delta.total_seconds()
    days_remaining = delta.days
    hours_remaining = round(seconds_remaining / 3600.0, 2)

    if seconds_remaining < 0:
        status = "expired"
    elif seconds_remaining <= 86400:
        status = "expiring_24h"
    elif seconds_remaining <= 7 * 86400:
        status = "expiring_7d"
    elif seconds_remaining <= 30 * 86400:
        status = "expiring_30d"
    else:
        status = "active"

    return {
        "days_remaining": days_remaining,
        "hours_remaining": hours_remaining,
        "expiry_status": status,
        "is_verified": True,
    }

"""Historical configuration change detection across DNS, Email, TLS, and RDAP."""

from typing import Any, Dict, List

SUSPICIOUS_CATEGORIES = {
    "ns_records",
    "dmarc_policy",
    "spf_policy",
    "dkim_keys",
    "dnssec_status",
    "tls_certificate",
    "registrar",
}


def _normalize_list(values: Any) -> List[str]:
    if not values:
        return []
    return sorted({str(v).strip().lower() for v in values if v is not None and str(v).strip()})


def detect_configuration_changes(
    domain: str,
    previous: Dict[str, Any],
    current: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """
    Compare `previous` and `current` scan snapshots for `domain` and return
    a list of structured change events.
    """
    if not previous:
        return []

    changes: List[Dict[str, Any]] = []

    list_fields = [
        ("a_records", "dns"),
        ("aaaa_records", "dns"),
        ("ns_records", "dns"),
        ("mx_records", "dns"),
        ("txt_records", "dns"),
        ("dkim_keys", "email_auth"),
    ]
    for field, source in list_fields:
        if field in previous and field in current:
            prev_vals = _normalize_list(previous[field])
            curr_vals = _normalize_list(current[field])
            if prev_vals != curr_vals:
                changes.append({
                    "domain": domain,
                    "change_category": field,
                    "previous_value": ", ".join(prev_vals) or "(none)",
                    "new_value": ", ".join(curr_vals) or "(none)",
                    "source": source,
                    "is_suspicious": field in SUSPICIOUS_CATEGORIES,
                })

    scalar_fields = [
        ("spf_policy", "email_auth"),
        ("dmarc_policy", "email_auth"),
        ("dnssec_status", "dnssec"),
        ("tls_certificate", "tls"),
        ("expiration_date", "rdap"),
        ("registrar", "rdap"),
    ]
    for field, source in scalar_fields:
        if field in previous and field in current:
            prev_val = str(previous[field]) if previous[field] is not None else None
            curr_val = str(current[field]) if current[field] is not None else None
            if prev_val != curr_val:
                changes.append({
                    "domain": domain,
                    "change_category": field,
                    "previous_value": prev_val or "(none)",
                    "new_value": curr_val or "(none)",
                    "source": source,
                    "is_suspicious": field in SUSPICIOUS_CATEGORIES,
                })

    return changes

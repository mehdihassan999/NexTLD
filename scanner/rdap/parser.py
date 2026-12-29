"""RDAP JSON response parser for extracting registration and expiration metadata."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from dateutil import parser as date_parser


def parse_rdap_datetime(value: Optional[str]) -> Optional[datetime]:
    """
    Parse an ISO-8601 RDAP timestamp into a UTC-aware datetime.
    Returns None if the value is missing or invalid.
    """
    if not value or not isinstance(value, str):
        return None

    try:
        parsed = date_parser.isoparse(value.strip())
    except (ValueError, TypeError, OverflowError):
        return None

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _extract_vcard_name(entity: Dict[str, Any]) -> Optional[str]:
    """Extract organization/full name from an RDAP entity's jCard (vcardArray)."""
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2:
        return None

    properties = vcard[1]
    if not isinstance(properties, list):
        return None

    fallback_org = None
    for prop in properties:
        if not isinstance(prop, list) or len(prop) < 4:
            continue
        field_name = str(prop[0]).lower()
        field_value = prop[3]
        if isinstance(field_value, str) and field_value.strip():
            if field_name == "fn":
                return field_value.strip()
            if field_name == "org" and fallback_org is None:
                fallback_org = field_value.strip()

    return fallback_org


def extract_registrar(raw_data: Dict[str, Any]) -> Optional[str]:
    """
    Extract the registrar name from RDAP entities (searching top-level and nested entities).
    """
    entities = raw_data.get("entities")
    if not isinstance(entities, list):
        return None

    def _search(entity_list: List[Dict[str, Any]]) -> Optional[str]:
        for entity in entity_list:
            if not isinstance(entity, dict):
                continue
            roles = [str(role).lower() for role in entity.get("roles", []) if role]
            if "registrar" in roles:
                name = _extract_vcard_name(entity)
                if name:
                    return name
                handle = entity.get("handle")
                if isinstance(handle, str) and handle.strip():
                    return handle.strip()

            nested = entity.get("entities")
            if isinstance(nested, list):
                found = _search(nested)
                if found:
                    return found
        return None

    return _search(entities)


def extract_events(raw_data: Dict[str, Any]) -> Dict[str, Optional[datetime]]:
    """
    Extract registration, expiration, and last-updated dates from RDAP events.
    """
    result: Dict[str, Optional[datetime]] = {
        "registration_date": None,
        "expiration_date": None,
        "last_updated_date": None,
    }

    events = raw_data.get("events")
    if not isinstance(events, list):
        return result

    rdap_db_update: Optional[datetime] = None

    for event in events:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).strip().lower()
        event_dt = parse_rdap_datetime(event.get("eventDate"))
        if event_dt is None:
            continue

        if action == "registration" and result["registration_date"] is None:
            result["registration_date"] = event_dt
        elif action == "expiration" and result["expiration_date"] is None:
            result["expiration_date"] = event_dt
        elif action == "last changed" and result["last_updated_date"] is None:
            result["last_updated_date"] = event_dt
        elif action == "last update of rdap database" and rdap_db_update is None:
            rdap_db_update = event_dt

    if result["last_updated_date"] is None and rdap_db_update is not None:
        result["last_updated_date"] = rdap_db_update

    return result


def extract_nameservers(raw_data: Dict[str, Any]) -> List[str]:
    """Extract a deduplicated list of lowercase nameserver hostnames."""
    nameservers = raw_data.get("nameservers")
    if not isinstance(nameservers, list):
        return []

    seen = set()
    extracted: List[str] = []
    for ns in nameservers:
        if not isinstance(ns, dict):
            continue
        ldh = ns.get("ldhName") or ns.get("unicodeName")
        if isinstance(ldh, str):
            cleaned = ldh.strip().rstrip(".").lower()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                extracted.append(cleaned)
    return extracted


def extract_status(raw_data: Dict[str, Any]) -> List[str]:
    """Extract normalized RDAP domain status strings."""
    statuses = raw_data.get("status")
    if not isinstance(statuses, list):
        return []

    seen = set()
    extracted: List[str] = []
    for status in statuses:
        if isinstance(status, str):
            cleaned = status.strip().lower()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                extracted.append(cleaned)
    return extracted


def parse_rdap_response(raw_data: Dict[str, Any], domain: Optional[str] = None) -> Dict[str, Any]:
    """
    Parse a raw RDAP domain response dictionary into structured domain intelligence.
    """
    if not isinstance(raw_data, dict):
        raise ValueError("raw_data must be a dictionary.")

    ldh_name = raw_data.get("ldhName") or raw_data.get("unicodeName") or domain or ""
    normalized_domain = str(ldh_name).strip().rstrip(".").lower()

    events = extract_events(raw_data)

    return {
        "domain_name": normalized_domain,
        "registrar": extract_registrar(raw_data),
        "registration_date": events["registration_date"],
        "expiration_date": events["expiration_date"],
        "last_updated_date": events["last_updated_date"],
        "nameservers": extract_nameservers(raw_data),
        "statuses": extract_status(raw_data),
    }

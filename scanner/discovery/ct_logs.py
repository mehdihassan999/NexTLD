"""Certificate Transparency (CT) log domain discovery via crt.sh."""

import re
from typing import Dict, List, Optional, Set
import requests

from config.logging_config import get_logger
from config.settings import settings

logger = get_logger(__name__)

CRTSH_URL = "https://crt.sh/"
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def extract_registrable_domain(hostname: str, target_tld: str) -> Optional[str]:
    """
    Extract the registrable domain under `target_tld` from a certificate hostname.
    Example: 'api.sub.example.com' with target_tld 'com' -> 'example.com'.
    """
    if not hostname or not target_tld:
        return None

    cleaned = hostname.strip().lower().rstrip(".")
    if cleaned.startswith("*."):
        cleaned = cleaned[2:]

    if not cleaned or "@" in cleaned or " " in cleaned:
        return None

    tld = target_tld.strip().lower().lstrip(".")
    tld_labels = tld.split(".")
    host_labels = cleaned.split(".")

    if len(host_labels) <= len(tld_labels):
        return None

    if host_labels[-len(tld_labels):] != tld_labels:
        return None

    # Registrable domain is one label immediately before the target TLD
    registrable_labels = host_labels[-(len(tld_labels) + 1):]
    if any(not DOMAIN_LABEL_RE.match(label) for label in registrable_labels):
        return None

    return ".".join(registrable_labels)


def discover_domains_from_ct(
    tld: str,
    limit: Optional[int] = None,
    timeout: Optional[int] = None,
    session: Optional[requests.Session] = None,
) -> List[str]:
    """
    Query crt.sh Certificate Transparency logs for domains ending in `tld`.
    Returns a sorted list of unique, normalized registrable domains.
    """
    cleaned_tld = tld.strip().lower().lstrip(".")
    if not cleaned_tld:
        raise ValueError("TLD must not be empty.")

    max_results = limit if limit is not None else settings.ct_max_results_per_tld
    req_timeout = timeout if timeout is not None else settings.ct_log_timeout
    http_client = session or requests

    params: Dict[str, str] = {
        "q": f"%.{cleaned_tld}",
        "output": "json",
    }
    headers = {
        "User-Agent": "NexTLD-CT-Discovery/1.0",
        "Accept": "application/json",
    }

    try:
        response = http_client.get(
            CRTSH_URL,
            params=params,
            headers=headers,
            timeout=req_timeout,
        )
        response.raise_for_status()
        entries = response.json()
    except requests.Timeout:
        logger.warning("CT log request timed out for .%s", cleaned_tld)
        return []
    except requests.RequestException as error:
        logger.warning("CT log request failed for .%s: %s", cleaned_tld, error)
        return []
    except ValueError as error:
        logger.warning("Invalid JSON from CT log for .%s: %s", cleaned_tld, error)
        return []

    if not isinstance(entries, list):
        return []

    discovered: Set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue

        candidates: List[str] = []
        common_name = entry.get("common_name")
        if isinstance(common_name, str):
            candidates.append(common_name)

        name_value = entry.get("name_value")
        if isinstance(name_value, str):
            candidates.extend(name_value.splitlines())

        for candidate in candidates:
            domain = extract_registrable_domain(candidate, cleaned_tld)
            if domain:
                discovered.add(domain)
                if max_results > 0 and len(discovered) >= max_results:
                    return sorted(discovered)

    return sorted(discovered)

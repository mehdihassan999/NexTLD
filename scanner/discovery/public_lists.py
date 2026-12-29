"""Public domain dataset discovery (OpenDNS top domains list)."""

from typing import List, Optional, Set
import requests

from config.logging_config import get_logger
from config.settings import settings
from scanner.rdap.client import normalize_domain

logger = get_logger(__name__)

OPENDNS_TOP_DOMAINS_URL = (
    "https://raw.githubusercontent.com/opendns/public-domain-lists/master/opendns-top-domains.txt"
)


def discover_domains_from_public_list(
    tlds: List[str],
    limit_per_tld: Optional[int] = None,
    timeout: Optional[int] = None,
) -> List[str]:
    """
    Fetch domains from the public OpenDNS top-domains list and filter by target TLDs.
    Returns normalized, deduplicated domain names.
    """
    per_tld_limit = limit_per_tld or settings.ct_max_results_per_tld
    req_timeout = timeout or settings.ct_log_timeout
    target_tlds = {t.strip().lower().lstrip(".") for t in tlds if t and t.strip()}

    try:
        response = requests.get(
            OPENDNS_TOP_DOMAINS_URL,
            headers={"User-Agent": "NexTLD/1.0"},
            timeout=req_timeout,
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        logger.warning("Public domain list request failed: %s", exc)
        return []

    counts: dict[str, int] = {tld: 0 for tld in target_tlds}
    discovered: Set[str] = set()

    for raw_line in response.text.splitlines():
        candidate = raw_line.strip().lower()
        if not candidate or candidate.startswith("#"):
            continue
        try:
            norm = normalize_domain(candidate)
        except ValueError:
            continue
        parts = norm.split(".")
        if len(parts) < 2:
            continue
        tld = parts[-1]
        if tld not in target_tlds:
            continue
        if counts[tld] >= per_tld_limit:
            continue
        if norm not in discovered:
            discovered.add(norm)
            counts[tld] += 1

    return sorted(discovered)

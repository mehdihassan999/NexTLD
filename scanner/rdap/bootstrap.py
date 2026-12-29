
import time
from typing import Any, Dict, Optional
import requests

from config.settings import settings

# Official IANA RDAP bootstrap registry
BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"

_bootstrap_cache: Dict[str, Any] = {
    "data": None,
    "fetched_at": 0.0,
}


def clear_bootstrap_cache() -> None:
    """Clear the cached IANA RDAP bootstrap payload."""
    _bootstrap_cache["data"] = None
    _bootstrap_cache["fetched_at"] = 0.0


def get_bootstrap_data(force_refresh: bool = False) -> Dict[str, Any]:
    """
    Download the official IANA RDAP bootstrap data, using an in-memory TTL cache.
    """
    now = time.monotonic()
    ttl = settings.rdap_bootstrap_cache_ttl

    if (
        not force_refresh
        and _bootstrap_cache["data"] is not None
        and (now - _bootstrap_cache["fetched_at"]) < ttl
    ):
        return _bootstrap_cache["data"]

    try:
        response = requests.get(BOOTSTRAP_URL, timeout=20)
        response.raise_for_status()

        data = response.json()

        if not isinstance(data, dict) or "services" not in data:
            raise ValueError("Invalid RDAP bootstrap data.")

        _bootstrap_cache["data"] = data
        _bootstrap_cache["fetched_at"] = now
        return data

    except requests.RequestException as error:
        raise RuntimeError(
            f"Could not download IANA bootstrap data: {error}"
        ) from error


def find_rdap_server(domain):
    """
    Find the RDAP server responsible for a domain.
    """

    # Normalize the domain name
    domain = domain.strip().rstrip(".").lower()

    if not domain or " " in domain:
        raise ValueError("Please provide a valid domain name.")

    # Convert internationalized domain names to ASCII
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError("Invalid internationalized domain name.") from error

    labels = domain.split(".")

    if len(labels) < 2 or any(not label for label in labels):
        raise ValueError("Please provide a fully qualified domain name.")

    data = get_bootstrap_data()

    best_match = None
    best_match_length = 0

    # Search the IANA services list
    for entries, server_urls in data["services"]:

        for tld in entries:

            # Match the domain's ending labels
            tld_labels = tld.lower().split(".")

            if (
                len(tld_labels) > best_match_length
                and labels[-len(tld_labels):] == tld_labels
            ):
                best_match = server_urls
                best_match_length = len(tld_labels)

    if not best_match:
        raise LookupError(
            f"No RDAP server found for domain: {domain}"
        )

    # Use the first advertised RDAP server
    return best_match[0]

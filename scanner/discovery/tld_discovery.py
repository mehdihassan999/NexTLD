"""Dynamic TLD discovery using official IANA RDAP bootstrap and TLD zone lists."""

from typing import Dict, List, Optional
import requests

from config.logging_config import get_logger
from scanner.rdap.bootstrap import get_bootstrap_data

logger = get_logger(__name__)

IANA_TLD_LIST_URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"


def discover_rdap_tlds(force_refresh: bool = False) -> Dict[str, str]:
    """
    Discover all TLDs that advertise an official RDAP server in IANA bootstrap.
    Returns a mapping of lowercase TLD -> primary RDAP server URL.
    """
    data = get_bootstrap_data(force_refresh=force_refresh)
    tld_map: Dict[str, str] = {}

    for entries, server_urls in data.get("services", []):
        if not server_urls:
            continue
        primary_server = str(server_urls[0]).strip()
        for tld in entries:
            cleaned = str(tld).strip().lstrip(".").lower()
            if cleaned and cleaned not in tld_map:
                tld_map[cleaned] = primary_server

    return dict(sorted(tld_map.items()))


def discover_iana_tlds(timeout: int = 20) -> List[str]:
    """
    Fetch the official IANA list of all delegated top-level domains.
    """
    try:
        response = requests.get(IANA_TLD_LIST_URL, timeout=timeout)
        response.raise_for_status()
    except requests.RequestException as error:
        logger.warning("Could not fetch IANA TLD list: %s", error)
        return []

    tlds: List[str] = []
    for line in response.text.splitlines():
        stripped = line.strip().lower()
        if not stripped or stripped.startswith("#"):
            continue
        tlds.append(stripped)

    return sorted(set(tlds))


def get_tld_catalog(include_non_rdap: bool = False) -> List[Dict[str, Optional[str]]]:
    """
    Build a combined catalog of discovered TLDs with RDAP support metadata.
    """
    rdap_tlds = discover_rdap_tlds()
    catalog: List[Dict[str, Optional[str]]] = []

    if include_non_rdap:
        iana_tlds = discover_iana_tlds()
        all_tlds = sorted(set(rdap_tlds.keys()) | set(iana_tlds))
    else:
        all_tlds = sorted(rdap_tlds.keys())

    for tld in all_tlds:
        server = rdap_tlds.get(tld)
        catalog.append(
            {
                "tld_name": tld,
                "rdap_server": server,
                "rdap_supported": server is not None,
            }
        )

    return catalog

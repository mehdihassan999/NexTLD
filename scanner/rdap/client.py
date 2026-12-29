"""RDAP HTTP client for querying domain registration data."""

from typing import Any, Dict, Optional
import requests

from scanner.rdap.bootstrap import find_rdap_server

DEFAULT_TIMEOUT = 15
DEFAULT_HEADERS = {
    "Accept": "application/rdap+json, application/json",
    "User-Agent": "NexTLD-RDAP-Client/1.0",
}


def normalize_domain(domain: str) -> str:
    """
    Validate and normalize a domain name to lowercase ASCII (punycode for IDNs).
    """
    if not isinstance(domain, str):
        raise ValueError("Domain name must be a string.")

    cleaned = domain.strip().rstrip(".").lower()
    if not cleaned or " " in cleaned:
        raise ValueError("Please provide a valid domain name.")

    try:
        ascii_domain = cleaned.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError("Invalid internationalized domain name.") from error

    labels = ascii_domain.split(".")
    if len(labels) < 2 or any(not label for label in labels):
        raise ValueError("Please provide a fully qualified domain name.")

    return ascii_domain


def build_rdap_url(server_url: str, domain: str) -> str:
    """
    Build the full RDAP domain query URL from a registry base URL and domain.
    """
    if not server_url or not isinstance(server_url, str):
        raise ValueError("RDAP server URL must be a non-empty string.")

    base = server_url.strip().rstrip("/")
    return f"{base}/domain/{domain}"


def _error_response(
    domain: str,
    error_type: str,
    message: str,
    rdap_server: Optional[str] = None,
    status_code: Optional[int] = None,
) -> Dict[str, Any]:
    """Create a consistent error dictionary for failed RDAP lookups."""
    return {
        "success": False,
        "domain": domain,
        "rdap_server": rdap_server,
        "status_code": status_code,
        "error_type": error_type,
        "error": message,
        "raw_data": None,
    }


def lookup_domain(
    domain: str,
    timeout: int = DEFAULT_TIMEOUT,
    session: Optional[requests.Session] = None,
) -> Dict[str, Any]:
    """
    Query the authoritative RDAP server for a domain and return the raw JSON payload.

    Returns a structured dictionary with:
    - success (bool)
    - domain (str)
    - rdap_server (str | None)
    - status_code (int | None)
    - error_type (str | None)
    - error (str | None)
    - raw_data (dict | None)
    """
    try:
        normalized_domain = normalize_domain(domain)
    except ValueError as error:
        return _error_response(str(domain), "invalid_domain", str(error))

    try:
        server_url = find_rdap_server(normalized_domain)
    except LookupError as error:
        return _error_response(normalized_domain, "unsupported_tld", str(error))
    except (ValueError, RuntimeError) as error:
        return _error_response(normalized_domain, "bootstrap_error", str(error))

    request_url = build_rdap_url(server_url, normalized_domain)
    http_client = session or requests

    try:
        response = http_client.get(
            request_url,
            headers=DEFAULT_HEADERS,
            timeout=timeout,
        )
    except requests.Timeout:
        return _error_response(
            normalized_domain,
            "timeout",
            f"RDAP request timed out after {timeout}s.",
            rdap_server=server_url,
        )
    except requests.RequestException as error:
        return _error_response(
            normalized_domain,
            "connection_error",
            f"RDAP network request failed: {error}",
            rdap_server=server_url,
        )

    status_code = response.status_code

    if status_code == 404:
        return _error_response(
            normalized_domain,
            "not_found",
            f"Domain '{normalized_domain}' was not found in RDAP.",
            rdap_server=server_url,
            status_code=status_code,
        )

    if status_code == 429:
        return _error_response(
            normalized_domain,
            "rate_limited",
            "RDAP server rate limit exceeded (HTTP 429).",
            rdap_server=server_url,
            status_code=status_code,
        )

    if status_code >= 500:
        return _error_response(
            normalized_domain,
            "server_error",
            f"RDAP server returned server error (HTTP {status_code}).",
            rdap_server=server_url,
            status_code=status_code,
        )

    if not response.ok:
        return _error_response(
            normalized_domain,
            "http_error",
            f"Unexpected RDAP HTTP status: {status_code}.",
            rdap_server=server_url,
            status_code=status_code,
        )

    try:
        raw_data = response.json()
    except ValueError as error:
        return _error_response(
            normalized_domain,
            "invalid_json",
            f"RDAP response was not valid JSON: {error}",
            rdap_server=server_url,
            status_code=status_code,
        )

    if not isinstance(raw_data, dict):
        return _error_response(
            normalized_domain,
            "invalid_json",
            "RDAP response JSON must be an object.",
            rdap_server=server_url,
            status_code=status_code,
        )

    return {
        "success": True,
        "domain": normalized_domain,
        "rdap_server": server_url,
        "status_code": status_code,
        "error_type": None,
        "error": None,
        "raw_data": raw_data,
    }

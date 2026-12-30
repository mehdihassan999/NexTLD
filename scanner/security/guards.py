"""Security guards for NexTLD: input validation, SSRF/private-IP blocking, and scope control."""

import ipaddress
import re
import socket
from typing import Iterable, List, Optional

from config.settings import settings

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$"
)
_BLOCKED_TLDS = {"local", "localhost", "internal", "localdomain", "arpa", "lan", "home"}


class SecurityValidationError(ValueError):
    """Raised when a domain or target fails security validation."""


def validate_domain_input(domain: str) -> str:
    """
    Strictly validate and normalize a domain name.
    Rejects URLs, IP literals, internal/reserved TLDs, and malformed hostnames.
    """
    if not isinstance(domain, str):
        raise SecurityValidationError("Domain must be a string.")

    cleaned = domain.strip().rstrip(".").lower()
    if not cleaned or any(ch in cleaned for ch in ("/", "\\", ":", "@", "?", "#", " ")):
        raise SecurityValidationError(f"Invalid domain format: {domain!r}")

    # Reject raw IP addresses
    try:
        ipaddress.ip_address(cleaned)
        raise SecurityValidationError("IP addresses are not permitted as domain targets.")
    except ValueError:
        pass

    try:
        ascii_domain = cleaned.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise SecurityValidationError("Invalid internationalized domain name.") from exc

    if not _DOMAIN_RE.match(ascii_domain):
        raise SecurityValidationError(f"Invalid domain name: {domain!r}")

    tld = ascii_domain.rsplit(".", 1)[-1]
    if tld in _BLOCKED_TLDS:
        raise SecurityValidationError(f"Internal or reserved TLD '.{tld}' is not permitted.")

    return ascii_domain


def is_restricted_ip(ip_str: str) -> bool:
    """
    Return True if an IP address is private, loopback, link-local (including cloud metadata),
    multicast, reserved, or unspecified.
    """
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return True

    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    )


def resolve_public_ips(hostname: str, port: int = 443) -> List[str]:
    """
    Resolve a validated hostname and ensure every returned IP is public.
    Prevents SSRF and DNS rebinding attacks against internal/metadata networks.
    """
    validated = validate_domain_input(hostname)
    try:
        infos = socket.getaddrinfo(validated, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SecurityValidationError(f"DNS resolution failed for {validated}: {exc}") from exc

    public_ips: List[str] = []
    for info in infos:
        ip_str = info[4][0]
        if is_restricted_ip(ip_str):
            raise SecurityValidationError(
                f"Target {validated} resolved to restricted IP {ip_str}."
            )
        if ip_str not in public_ips:
            public_ips.append(ip_str)

    if not public_ips:
        raise SecurityValidationError(f"No public IP addresses resolved for {validated}.")

    return public_ips


def is_domain_in_scope(
    domain: str,
    allowed_domains: Optional[Iterable[str]] = None,
) -> bool:
    """
    Verify that `domain` is authorized for scanning when an allowlist is configured.
    If no allowlist is configured, returns True for valid public domains.
    """
    validated = validate_domain_input(domain)
    scope = list(allowed_domains) if allowed_domains is not None else list(
        getattr(settings, "allowed_scan_domains", ())
    )
    if not scope:
        return True

    normalized_scope = {s.strip().lower().lstrip(".") for s in scope if s and s.strip()}
    for entry in normalized_scope:
        if validated == entry or validated.endswith(f".{entry}"):
            return True
    return False

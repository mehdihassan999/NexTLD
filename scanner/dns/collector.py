"""DNS record collector and multi-resolver propagation checker using dnspython."""

import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import dns.exception
import dns.rdatatype
import dns.resolver

from config.settings import settings
from scanner.security.guards import validate_domain_input

PUBLIC_RESOLVERS = (
    {"name": "Cloudflare", "ip": "1.1.1.1", "location": "Global Anycast (US/EU/APAC)"},
    {"name": "Google Public DNS", "ip": "8.8.8.8", "location": "Global Anycast"},
    {"name": "Quad9", "ip": "9.9.9.9", "location": "Global Anycast (Security Filtered)"},
    {"name": "OpenDNS", "ip": "208.67.222.222", "location": "Global Anycast (Cisco)"},
)

SUPPORTED_RECORD_TYPES = (
    "A",
    "AAAA",
    "NS",
    "SOA",
    "MX",
    "TXT",
    "CNAME",
    "PTR",
    "SRV",
    "CAA",
    "DS",
    "DNSKEY",
    "RRSIG",
    "NSEC",
    "NSEC3",
)


def _format_rdata(rtype: str, rdata: Any) -> Dict[str, Any]:
    """Convert a dnspython rdata object into a normalized dictionary."""
    entry: Dict[str, Any] = {"value": rdata.to_text(), "priority": None}
    if rtype == "MX":
        entry["priority"] = int(rdata.preference)
        entry["value"] = str(rdata.exchange).rstrip(".").lower()
    elif rtype == "SRV":
        entry["priority"] = int(rdata.priority)
        entry["value"] = f"{rdata.weight} {rdata.port} {str(rdata.target).rstrip('.').lower()}"
    elif rtype in ("NS", "CNAME", "PTR"):
        entry["value"] = str(rdata.target).rstrip(".").lower()
    elif rtype == "TXT":
        parts = [
            p.decode("utf-8", errors="replace") if isinstance(p, bytes) else str(p)
            for p in getattr(rdata, "strings", [])
        ]
        entry["value"] = "".join(parts) if parts else rdata.to_text().strip('"')
    return entry


def collect_dns_records(
    domain: str,
    record_types: Optional[List[str]] = None,
    resolver: Optional[dns.resolver.Resolver] = None,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Query DNS records for a validated domain.
    Returns structured records, TTLs, and per-type query status without fabricating missing data.
    """
    validated = validate_domain_input(domain)
    types_to_query = record_types or list(SUPPORTED_RECORD_TYPES)

    res = resolver or dns.resolver.Resolver()
    res.lifetime = timeout if timeout is not None else settings.dns_timeout

    records: Dict[str, List[Dict[str, Any]]] = {rt: [] for rt in types_to_query}
    errors: Dict[str, str] = {}
    nxdomain = False

    for rtype in types_to_query:
        try:
            # RRSIG requires want_dnssec=True on some resolvers; query directly with raise_on_no_answer
            answer = res.resolve(validated, rtype, raise_on_no_answer=False)
            if answer.rrset is not None:
                ttl = int(answer.rrset.ttl)
                for rdata in answer.rrset:
                    formatted = _format_rdata(rtype, rdata)
                    formatted["ttl"] = ttl
                    records[rtype].append(formatted)
        except dns.resolver.NXDOMAIN:
            nxdomain = True
            errors[rtype] = "NXDOMAIN"
            break
        except dns.resolver.NoNameservers as exc:
            errors[rtype] = f"NoNameservers: {exc}"
        except dns.exception.Timeout:
            errors[rtype] = "Timeout"
        except dns.exception.DNSException as exc:
            errors[rtype] = str(exc)

    return {
        "domain": validated,
        "nxdomain": nxdomain,
        "records": records,
        "errors": errors,
    }


def check_dns_propagation(
    domain: str,
    record_type: str = "A",
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Query multiple public DNS resolvers for `record_type` and return per-resolver
    responses, query time (ms), and UTC timestamps.
    """
    validated = validate_domain_input(domain)
    rtype = record_type.strip().upper()
    if rtype not in SUPPORTED_RECORD_TYPES:
        raise ValueError(f"Unsupported record type: {rtype}")

    req_timeout = timeout if timeout is not None else settings.dns_timeout
    results: List[Dict[str, Any]] = []

    for info in PUBLIC_RESOLVERS:
        res = dns.resolver.Resolver(configure=False)
        res.nameservers = [info["ip"]]
        res.lifetime = req_timeout
        started = time.perf_counter()
        checked_at = datetime.now(timezone.utc).isoformat()
        values: List[str] = []
        ttl: Optional[int] = None
        status = "NOERROR"

        try:
            ans = res.resolve(validated, rtype, raise_on_no_answer=False)
            if ans.rrset is not None:
                ttl = int(ans.rrset.ttl)
                values = [_format_rdata(rtype, r)["value"] for r in ans.rrset]
            else:
                status = "NOANSWER"
        except dns.resolver.NXDOMAIN:
            status = "NXDOMAIN"
        except dns.exception.Timeout:
            status = "TIMEOUT"
        except dns.exception.DNSException as exc:
            status = f"ERROR: {type(exc).__name__}"

        elapsed_ms = round((time.perf_counter() - started) * 1000, 1)
        results.append({
            "resolver": info["name"],
            "resolver_ip": info["ip"],
            "location": info["location"],
            "status": status,
            "ttl": ttl,
            "values": values,
            "query_time_ms": elapsed_ms,
            "checked_at": checked_at,
        })

    return {
        "domain": validated,
        "record_type": rtype,
        "note": "Differences across resolvers (e.g., GeoDNS or CDN load balancing) are normal and not inherently vulnerabilities.",
        "resolvers": results,
    }

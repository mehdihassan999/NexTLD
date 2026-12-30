"""DNS security analyzer: AXFR exposure, dangling CNAMEs, CAA, TTLs, and internal leaks."""

import re
from typing import Any, Dict, List, Optional
import dns.exception
import dns.query
import dns.resolver
import dns.zone

from config.settings import settings
from scanner.dns.collector import collect_dns_records
from scanner.dns.dnssec import assess_dnssec
from scanner.security.guards import SecurityValidationError, resolve_public_ips, validate_domain_input

INTERNAL_HINT_RE = re.compile(
    r"(?:\.local\b|\.internal\b|\.lan\b|localhost|\b10\.\d+\.\d+\.\d+|\b192\.168\.\d+\.\d+|\b172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)",
    re.IGNORECASE,
)


def check_axfr(
    domain: str,
    nameserver: str,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Non-destructively test whether a nameserver permits unauthorized AXFR zone transfers.
    Differentiates refused, timeout, inconclusive, and unauthorized_transfer.
    """
    validated_domain = validate_domain_input(domain)
    ns_host = nameserver.strip().rstrip(".").lower()
    req_timeout = timeout if timeout is not None else settings.dns_timeout

    try:
        public_ips = resolve_public_ips(ns_host, port=53)
    except SecurityValidationError as exc:
        return {
            "nameserver": ns_host,
            "status": "inconclusive",
            "detail": str(exc),
            "record_count": 0,
        }

    target_ip = public_ips[0]
    try:
        zone = dns.zone.from_xfr(
            dns.query.xfr(target_ip, validated_domain, timeout=req_timeout, lifetime=req_timeout)
        )
        node_count = len(zone.nodes)
        return {
            "nameserver": ns_host,
            "ip": target_ip,
            "status": "unauthorized_transfer",
            "detail": f"Zone transfer succeeded with {node_count} node(s).",
            "record_count": node_count,
        }
    except dns.query.TransferError as exc:
        return {
            "nameserver": ns_host,
            "ip": target_ip,
            "status": "refused",
            "detail": f"Transfer refused: {exc}",
            "record_count": 0,
        }
    except dns.exception.FormError:
        return {
            "nameserver": ns_host,
            "ip": target_ip,
            "status": "refused",
            "detail": "Nameserver rejected AXFR request.",
            "record_count": 0,
        }
    except dns.exception.Timeout:
        return {
            "nameserver": ns_host,
            "ip": target_ip,
            "status": "timeout",
            "detail": "AXFR connection timed out.",
            "record_count": 0,
        }
    except Exception as exc:
        return {
            "nameserver": ns_host,
            "ip": target_ip,
            "status": "inconclusive",
            "detail": f"AXFR test inconclusive: {exc}",
            "record_count": 0,
        }


def analyze_dns_security(
    domain: str,
    resolver: Optional[dns.resolver.Resolver] = None,
    test_axfr: bool = True,
) -> Dict[str, Any]:
    """
    Perform a full DNS security assessment for `domain`.
    """
    validated = validate_domain_input(domain)
    res = resolver or dns.resolver.Resolver()
    res.lifetime = settings.dns_timeout

    collected = collect_dns_records(validated, resolver=res)
    records = collected["records"]
    dnssec = assess_dnssec(validated, resolver=res)

    observations: List[Dict[str, Any]] = []

    if collected["nxdomain"]:
        observations.append({
            "code": "dns_nxdomain",
            "severity": "high",
            "confidence": "high",
            "verification_status": "confirmed_observation",
            "title": "Domain returns NXDOMAIN",
            "evidence": f"{validated} did not resolve (NXDOMAIN).",
        })

    ns_records = records.get("NS", [])
    if not collected["nxdomain"] and len(ns_records) < 2:
        observations.append({
            "code": "dns_insufficient_ns",
            "severity": "low" if len(ns_records) == 1 else "medium",
            "confidence": "high",
            "verification_status": "verified_misconfiguration",
            "title": "Insufficient or missing authoritative nameservers",
            "evidence": f"Found {len(ns_records)} NS record(s); at least 2 independent NS records are recommended.",
        })

    if not collected["nxdomain"] and not records.get("CAA"):
        observations.append({
            "code": "dns_missing_caa",
            "severity": "informational",
            "confidence": "high",
            "verification_status": "informational_observation",
            "title": "No CAA records configured",
            "evidence": f"No CAA records found for {validated}; any public CA could issue certificates if authorized.",
        })

    # Dangling CNAME check
    for cname in records.get("CNAME", []):
        target = cname["value"]
        try:
            res.resolve(target, "A", raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN:
            observations.append({
                "code": "dns_dangling_cname",
                "severity": "high",
                "confidence": "medium",
                "verification_status": "potential_security_issue",
                "title": "Potentially dangling CNAME record",
                "evidence": f"CNAME target '{target}' returned NXDOMAIN.",
            })
        except dns.exception.DNSException:
            pass

    # TTL anomalies & internal naming exposure
    for rtype, rlist in records.items():
        for rec in rlist:
            ttl = rec.get("ttl")
            if isinstance(ttl, int) and (ttl < 60 or ttl > 604800):
                observations.append({
                    "code": "dns_ttl_anomaly",
                    "severity": "informational",
                    "confidence": "high",
                    "verification_status": "informational_observation",
                    "title": f"Unusual DNS TTL on {rtype} record",
                    "evidence": f"{rtype} record '{rec['value']}' has TTL={ttl}s.",
                })
                break

            if INTERNAL_HINT_RE.search(str(rec.get("value", ""))):
                observations.append({
                    "code": "dns_internal_exposure",
                    "severity": "low",
                    "confidence": "medium",
                    "verification_status": "potential_security_issue",
                    "title": f"Internal naming or private IP hint in {rtype} record",
                    "evidence": f"{rtype} record contains '{rec['value']}'.",
                })

    # DNSSEC observations
    if dnssec["validation_status"] in ("validation_failed", "expired_or_invalid_signature"):
        observations.append({
            "code": "dnssec_validation_failure",
            "severity": "high",
            "confidence": "high",
            "verification_status": "verified_misconfiguration",
            "title": "DNSSEC validation or signature failure",
            "evidence": f"Status={dnssec['validation_status']}; errors={dnssec['errors']}",
        })
    elif dnssec["weak_algorithms"]:
        observations.append({
            "code": "dnssec_weak_algorithm",
            "severity": "medium",
            "confidence": "high",
            "verification_status": "verified_misconfiguration",
            "title": "Deprecated DNSSEC algorithm in use",
            "evidence": ", ".join(dnssec["weak_algorithms"]),
        })
    elif not dnssec["dnssec_enabled"] and not collected["nxdomain"]:
        observations.append({
            "code": "dnssec_not_deployed",
            "severity": "informational",
            "confidence": "high",
            "verification_status": "informational_observation",
            "title": "DNSSEC is not deployed",
            "evidence": "No DNSKEY, DS, or RRSIG records observed.",
        })

    # Non-destructive AXFR check on up to 3 authoritative nameservers
    axfr_results: List[Dict[str, Any]] = []
    if test_axfr and ns_records:
        for ns_entry in ns_records[:3]:
            axfr_res = check_axfr(validated, ns_entry["value"])
            axfr_results.append(axfr_res)
            if axfr_res["status"] == "unauthorized_transfer":
                observations.append({
                    "code": "dns_axfr_exposed",
                    "severity": "high",
                    "confidence": "high",
                    "verification_status": "confirmed_vulnerability",
                    "title": "Unauthorized DNS Zone Transfer (AXFR) permitted",
                    "evidence": f"Nameserver {axfr_res['nameserver']} ({axfr_res.get('ip')}) allowed AXFR ({axfr_res['record_count']} nodes).",
                })

    return {
        "domain": validated,
        "collected": collected,
        "dnssec": dnssec,
        "axfr_results": axfr_results,
        "observations": observations,
    }

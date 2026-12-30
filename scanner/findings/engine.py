"""Centralized security finding and documented risk-scoring engine."""

import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List

SEVERITY_WEIGHTS = {
    "critical": 9.5,
    "high": 7.5,
    "medium": 5.0,
    "low": 2.5,
    "informational": 0.5,
}

CONFIDENCE_MULTIPLIERS = {
    "high": 1.0,
    "medium": 0.8,
    "low": 0.5,
}

VERIFICATION_MULTIPLIERS = {
    "confirmed_vulnerability": 1.0,
    "verified_misconfiguration": 0.9,
    "confirmed_observation": 0.85,
    "potential_security_issue": 0.7,
    "informational_observation": 0.5,
    "inconclusive_result": 0.3,
}

REMEDIATION_GUIDE = {
    "dns_axfr_exposed": (
        "Zone transfer (AXFR) exposes internal DNS records to unauthorized parties.",
        "Restrict AXFR transfers on authoritative nameservers to authorized secondary IPs using ACLs/TSIG.",
    ),
    "dns_dangling_cname": (
        "A CNAME pointing to an unregistered external resource can enable subdomain takeover.",
        "Remove the stale CNAME record or reclaim the target service resource.",
    ),
    "dnssec_validation_failure": (
        "Broken DNSSEC signatures cause validating resolvers to return SERVFAIL.",
        "Re-sign the zone, verify DS/DNSKEY alignment at the registrar, and monitor RRSIG expiration.",
    ),
    "spf_plus_all": (
        "An SPF '+all' mechanism authorizes any host on the internet to spoof the domain.",
        "Replace '+all' with '-all' (or '~all' during transition) and authorize only legitimate mail senders.",
    ),
    "spf_lookup_limit_exceeded": (
        "Exceeding 10 DNS lookups causes SPF PermError, breaking SPF evaluation.",
        "Flatten nested includes or remove unused SPF mechanisms to stay at or below 10 DNS lookups.",
    ),
    "dmarc_missing": (
        "Without DMARC, receiving servers lack domain-level alignment and spoofing enforcement policy.",
        "Publish a _dmarc TXT record starting with 'v=DMARC1; p=none; rua=...' and progress to quarantine/reject.",
    ),
    "tls_cert_expired": (
        "Expired TLS certificates cause browser security warnings and break automated clients.",
        "Renew and deploy a valid TLS certificate immediately and automate renewal.",
    ),
    "tls_hostname_mismatch": (
        "Clients cannot verify the server identity when the domain is absent from SANs.",
        "Reissue the certificate with all active hostnames included in Subject Alternative Names.",
    ),
    "tls_invalid_chain": (
        "Untrusted or incomplete certificate chains cause TLS validation failures.",
        "Install the full intermediate certificate chain from a publicly trusted CA.",
    ),
}


def compute_finding_score(
    severity: str,
    confidence: str,
    verification_status: str,
) -> float:
    """
    Documented risk score (0.0 - 10.0) combining technical severity, confidence,
    and verification status.
    """
    base = SEVERITY_WEIGHTS.get(severity.lower(), 1.0)
    conf_m = CONFIDENCE_MULTIPLIERS.get(confidence.lower(), 0.7)
    ver_m = VERIFICATION_MULTIPLIERS.get(verification_status.lower(), 0.6)
    return round(min(10.0, base * conf_m * ver_m), 2)


def build_finding(
    domain: str,
    category: str,
    observation: Dict[str, Any],
) -> Dict[str, Any]:
    """Convert a scanner observation into a standardized security finding."""
    code = str(observation.get("code", "generic_observation"))
    severity = str(observation.get("severity", "informational")).lower()
    confidence = str(observation.get("confidence", "medium")).lower()
    verification = str(observation.get("verification_status", "informational_observation")).lower()

    impact, remediation = REMEDIATION_GUIDE.get(
        code,
        (
            "May weaken domain security posture or visibility if left unaddressed.",
            "Review the technical evidence and apply least-privilege / hardening best practices.",
        ),
    )

    uid_seed = f"{domain.lower()}:{code}"
    finding_uid = hashlib.sha256(uid_seed.encode("utf-8")).hexdigest()[:24]
    score = compute_finding_score(severity, confidence, verification)

    return {
        "finding_uid": finding_uid,
        "domain": domain.lower(),
        "code": code,
        "title": observation.get("title", code),
        "category": category,
        "description": observation.get("evidence", ""),
        "technical_evidence": observation.get("evidence", ""),
        "detection_timestamp": datetime.now(timezone.utc),
        "severity": severity,
        "confidence": confidence,
        "verification_status": verification,
        "risk_score": score,
        "potential_impact": impact,
        "remediation": remediation,
        "status": "open",
    }


def summarize_domain_risk(findings: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Aggregate findings into an overall domain risk level and max/composite score."""
    items = list(findings)
    if not items:
        return {"overall_risk": "informational", "risk_score": 0.0, "finding_count": 0}

    order = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}
    top_sev = max(items, key=lambda f: order.get(str(f.get("severity", "informational")), 0))["severity"]
    max_score = max(float(f.get("risk_score", 0.0)) for f in items)
    return {
        "overall_risk": top_sev,
        "risk_score": round(max_score, 2),
        "finding_count": len(items),
    }

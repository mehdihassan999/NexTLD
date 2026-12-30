"""Unified domain security assessment orchestrator."""

from datetime import datetime, timezone
from typing import Any, Dict, List

from scanner.alerts.engine import generate_alerts_for_domain
from scanner.dns.analyzer import analyze_dns_security
from scanner.email_auth.analyzer import analyze_email_security
from scanner.expiry.expiry_checker import classify_expiration
from scanner.findings.engine import build_finding, summarize_domain_risk
from scanner.rdap.client import lookup_domain
from scanner.rdap.parser import parse_rdap_response
from scanner.security.guards import SecurityValidationError, is_domain_in_scope, validate_domain_input
from scanner.tls.monitor import inspect_tls_certificate


def assess_domain(
    domain: str,
    include_rdap: bool = True,
    include_dns: bool = True,
    include_email: bool = True,
    include_tls: bool = True,
    test_axfr: bool = True,
) -> Dict[str, Any]:
    """
    Run a comprehensive, authorized security assessment across RDAP, DNS, Email Auth, and TLS.
    """
    validated = validate_domain_input(domain)
    if not is_domain_in_scope(validated):
        raise SecurityValidationError(
            f"Domain '{validated}' is outside the configured ALLOWED_SCAN_DOMAINS scope."
        )

    assessed_at = datetime.now(timezone.utc)
    rdap_section: Dict[str, Any] = {}
    expiry_info: Dict[str, Any] = {}
    dns_section: Dict[str, Any] = {}
    email_section: Dict[str, Any] = {}
    tls_section: Dict[str, Any] = {}
    findings: List[Dict[str, Any]] = []

    if include_rdap:
        raw_rdap = lookup_domain(validated)
        if raw_rdap["success"] and raw_rdap.get("raw_data"):
            parsed = parse_rdap_response(raw_rdap["raw_data"], domain=validated)
            expiry_info = classify_expiration(parsed.get("expiration_date"), reference_time=assessed_at)
            rdap_section = {"success": True, "rdap_server": raw_rdap["rdap_server"], "parsed": parsed, "expiry": expiry_info}
        else:
            rdap_section = {"success": False, "error": raw_rdap.get("error"), "error_type": raw_rdap.get("error_type")}

    if include_dns:
        dns_section = analyze_dns_security(validated, test_axfr=test_axfr)
        for obs in dns_section.get("observations", []):
            findings.append(build_finding(validated, "dns", obs))

    if include_email:
        email_section = analyze_email_security(validated)
        for obs in email_section.get("observations", []):
            findings.append(build_finding(validated, "email_auth", obs))

    if include_tls:
        tls_section = inspect_tls_certificate(validated)
        for obs in tls_section.get("observations", []):
            findings.append(build_finding(validated, "tls", obs))

    risk_summary = summarize_domain_risk(findings)
    alerts = generate_alerts_for_domain(
        validated,
        expiry_info=expiry_info or None,
        findings=findings,
        tls_info=tls_section or None,
    )

    return {
        "domain": validated,
        "assessed_at": assessed_at.isoformat(),
        "rdap": rdap_section,
        "dns": dns_section,
        "email_auth": email_section,
        "tls": tls_section,
        "findings": findings,
        "risk_summary": risk_summary,
        "alerts": alerts,
    }

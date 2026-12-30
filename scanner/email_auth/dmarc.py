"""RFC 7489 DMARC parser and policy analyzer."""

from typing import Any, Dict, List, Optional
import dns.exception
import dns.resolver

from config.settings import settings
from scanner.security.guards import validate_domain_input

VALID_POLICIES = {"none", "quarantine", "reject"}
VALID_ALIGNMENT = {"r", "s"}


def parse_dmarc_record(raw_record: str) -> Dict[str, Any]:
    """Parse DMARC tag=value pairs and validate policy syntax."""
    tags: Dict[str, str] = {}
    errors: List[str] = []

    for part in raw_record.split(";"):
        piece = part.strip()
        if not piece:
            continue
        if "=" not in piece:
            errors.append(f"Malformed DMARC tag: {piece}")
            continue
        k, v = piece.split("=", 1)
        tags[k.strip().lower()] = v.strip()

    if tags.get("v") != "DMARC1":
        errors.append("Missing or invalid v=DMARC1 tag.")

    policy = tags.get("p", "").lower()
    if policy not in VALID_POLICIES:
        errors.append(f"Invalid or missing DMARC policy p={policy!r}.")

    sub_policy = tags.get("sp", policy).lower()
    if "sp" in tags and sub_policy not in VALID_POLICIES:
        errors.append(f"Invalid subdomain policy sp={sub_policy!r}.")

    aspf = tags.get("aspf", "r").lower()
    adkim = tags.get("adkim", "r").lower()
    if aspf not in VALID_ALIGNMENT:
        errors.append(f"Invalid aspf alignment mode: {aspf!r}.")
    if adkim not in VALID_ALIGNMENT:
        errors.append(f"Invalid adkim alignment mode: {adkim!r}.")

    pct = 100
    if "pct" in tags:
        try:
            pct = int(tags["pct"])
            if not (0 <= pct <= 100):
                errors.append(f"pct out of range (0-100): {pct}")
        except ValueError:
            errors.append(f"Non-integer pct value: {tags['pct']!r}")

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "policy": policy or None,
        "subdomain_policy": sub_policy or None,
        "aspf": aspf,
        "adkim": adkim,
        "pct": pct,
        "rua": tags.get("rua"),
        "ruf": tags.get("ruf"),
        "tags": tags,
    }


def analyze_dmarc(
    domain: str,
    resolver: Optional[dns.resolver.Resolver] = None,
) -> Dict[str, Any]:
    """Query _dmarc.<domain> and assess DMARC authentication, alignment, and enforcement."""
    validated = validate_domain_input(domain)
    res = resolver or dns.resolver.Resolver()
    res.lifetime = settings.dns_timeout

    qname = f"_dmarc.{validated}"
    dmarc_records: List[str] = []
    try:
        ans = res.resolve(qname, "TXT", raise_on_no_answer=False)
        if ans.rrset is not None:
            for rdata in ans.rrset:
                parts = [
                    p.decode("utf-8", errors="replace") if isinstance(p, bytes) else str(p)
                    for p in getattr(rdata, "strings", [])
                ]
                txt = "".join(parts) if parts else rdata.to_text().strip('"')
                if txt.startswith("v=DMARC1"):
                    dmarc_records.append(txt)
    except dns.exception.DNSException:
        pass

    observations: List[Dict[str, Any]] = []

    if not dmarc_records:
        observations.append({
            "code": "dmarc_missing",
            "severity": "medium",
            "confidence": "high",
            "verification_status": "verified_misconfiguration",
            "title": "Missing DMARC record",
            "evidence": f"No v=DMARC1 TXT record found at {qname}.",
        })
        return {
            "domain": validated,
            "present": False,
            "records": [],
            "policy": None,
            "observations": observations,
        }

    if len(dmarc_records) > 1:
        observations.append({
            "code": "dmarc_multiple_records",
            "severity": "high",
            "confidence": "high",
            "verification_status": "verified_misconfiguration",
            "title": "Multiple DMARC records found",
            "evidence": f"Found {len(dmarc_records)} DMARC records at {qname}.",
        })

    parsed = parse_dmarc_record(dmarc_records[0])
    for err in parsed["errors"]:
        observations.append({
            "code": "dmarc_syntax_error",
            "severity": "medium",
            "confidence": "high",
            "verification_status": "verified_misconfiguration",
            "title": "DMARC syntax or policy error",
            "evidence": err,
        })

    if parsed["policy"] == "none":
        observations.append({
            "code": "dmarc_monitoring_only",
            "severity": "low",
            "confidence": "high",
            "verification_status": "informational_observation",
            "title": "DMARC policy is in monitoring mode (p=none)",
            "evidence": "p=none collects reports without enforcing quarantine or reject.",
        })

    if not parsed["rua"]:
        observations.append({
            "code": "dmarc_no_rua",
            "severity": "informational",
            "confidence": "high",
            "verification_status": "informational_observation",
            "title": "No DMARC aggregate reporting (rua) configured",
            "evidence": f"DMARC record '{dmarc_records[0]}' lacks rua=.",
        })

    return {
        "domain": validated,
        "present": True,
        "records": dmarc_records,
        **parsed,
        "observations": observations,
    }

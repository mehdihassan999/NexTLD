"""Unified Email Authentication & Transport Security analyzer."""

from typing import Any, Dict, Iterable, List, Optional
import dns.exception
import dns.resolver

from config.settings import settings
from scanner.email_auth.dkim import analyze_dkim
from scanner.email_auth.dmarc import analyze_dmarc
from scanner.email_auth.spf import analyze_spf
from scanner.security.guards import validate_domain_input


def _check_txt_presence(
    qname: str,
    prefix: str,
    resolver: dns.resolver.Resolver,
) -> Optional[str]:
    try:
        ans = resolver.resolve(qname, "TXT", raise_on_no_answer=False)
        if ans.rrset is None:
            return None
        for rdata in ans.rrset:
            parts = [
                p.decode("utf-8", errors="replace") if isinstance(p, bytes) else str(p)
                for p in getattr(rdata, "strings", [])
            ]
            txt = "".join(parts) if parts else rdata.to_text().strip('"')
            if txt.startswith(prefix):
                return txt
    except dns.exception.DNSException:
        return None
    return None


def analyze_email_security(
    domain: str,
    dkim_selectors: Optional[Iterable[str]] = None,
    resolver: Optional[dns.resolver.Resolver] = None,
) -> Dict[str, Any]:
    """
    Run SPF, DKIM, DMARC, MTA-STS, and TLS-RPT assessments for `domain`.
    """
    validated = validate_domain_input(domain)
    res = resolver or dns.resolver.Resolver()
    res.lifetime = settings.dns_timeout

    spf = analyze_spf(validated, resolver=res)
    dkim = analyze_dkim(validated, selectors=dkim_selectors, resolver=res)
    dmarc = analyze_dmarc(validated, resolver=res)

    mta_sts_txt = _check_txt_presence(f"_mta-sts.{validated}", "v=STSv1", res)
    tls_rpt_txt = _check_txt_presence(f"_smtp._tls.{validated}", "v=TLSRPTv1", res)

    observations: List[Dict[str, Any]] = []
    observations.extend(spf["observations"])
    observations.extend(dkim["observations"])
    observations.extend(dmarc["observations"])

    if not mta_sts_txt:
        observations.append({
            "code": "mta_sts_missing",
            "severity": "informational",
            "confidence": "high",
            "verification_status": "informational_observation",
            "title": "MTA-STS not configured",
            "evidence": f"No v=STSv1 TXT record at _mta-sts.{validated}.",
        })

    if not tls_rpt_txt:
        observations.append({
            "code": "tls_rpt_missing",
            "severity": "informational",
            "confidence": "high",
            "verification_status": "informational_observation",
            "title": "SMTP TLS-RPT not configured",
            "evidence": f"No v=TLSRPTv1 TXT record at _smtp._tls.{validated}.",
        })

    # Compute posture grade
    if dmarc.get("policy") in ("reject", "quarantine") and spf["present"] and dkim["found_selectors"]:
        grade = "strong"
    elif spf["present"] or dmarc["present"]:
        grade = "moderate"
    else:
        grade = "weak"

    return {
        "domain": validated,
        "spf": spf,
        "dkim": dkim,
        "dmarc": dmarc,
        "mta_sts": {"present": mta_sts_txt is not None, "record": mta_sts_txt},
        "tls_rpt": {"present": tls_rpt_txt is not None, "record": tls_rpt_txt},
        "posture_grade": grade,
        "observations": observations,
    }

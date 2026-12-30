"""DNSSEC chain, algorithm, and signature validity assessment."""

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import dns.dnssec
import dns.exception
import dns.name
import dns.resolver

from config.settings import settings
from scanner.security.guards import validate_domain_input

DEPRECATED_ALGORITHMS = {
    1: "RSA/MD5 (Deprecated)",
    3: "DSA/SHA-1 (Deprecated)",
    5: "RSA/SHA-1 (Weak/Deprecated)",
    6: "DSA-NSEC3-SHA1 (Deprecated)",
    7: "RSASHA1-NSEC3-SHA1 (Weak/Deprecated)",
}

RECOMMENDED_ALGORITHMS = {
    8: "RSA/SHA-256",
    10: "RSA/SHA-512",
    13: "ECDSA P-256/SHA-256",
    14: "ECDSA P-384/SHA-384",
    15: "Ed25519",
    16: "Ed448",
}


def assess_dnssec(
    domain: str,
    resolver: Optional[dns.resolver.Resolver] = None,
    reference_time: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Evaluate DNSSEC deployment, DS/DNSKEY/RRSIG presence, algorithm strength,
    signature expiration, and cryptographic validation where available.
    """
    validated = validate_domain_input(domain)
    res = resolver or dns.resolver.Resolver()
    res.lifetime = settings.dns_timeout
    res.use_edns(0, dns.flags.DO, 1232)

    now_ts = int((reference_time or datetime.now(timezone.utc)).timestamp())

    dnskey_rrset = None
    ds_rrset = None
    rrsig_rrset = None
    errors: List[str] = []

    for rtype in ("DNSKEY", "DS", "RRSIG"):
        try:
            ans = res.resolve(validated, rtype, raise_on_no_answer=False)
            if rtype == "DNSKEY":
                dnskey_rrset = ans.rrset
            elif rtype == "DS":
                ds_rrset = ans.rrset
            elif rtype == "RRSIG":
                rrsig_rrset = ans.rrset
        except dns.exception.DNSException as exc:
            errors.append(f"{rtype}: {exc}")

    has_dnskey = dnskey_rrset is not None and len(dnskey_rrset) > 0
    has_ds = ds_rrset is not None and len(ds_rrset) > 0
    has_rrsig = rrsig_rrset is not None and len(rrsig_rrset) > 0
    dnssec_enabled = has_dnskey or has_ds or has_rrsig

    algorithms: List[int] = []
    weak_algorithms: List[str] = []
    if has_dnskey:
        for key in dnskey_rrset:
            alg = int(getattr(key, "algorithm", 0))
            if alg not in algorithms:
                algorithms.append(alg)
            if alg in DEPRECATED_ALGORITHMS:
                weak_algorithms.append(DEPRECATED_ALGORITHMS[alg])

    expired_signatures = 0
    not_yet_valid_signatures = 0
    if has_rrsig:
        for sig in rrsig_rrset:
            exp_ts = int(getattr(sig, "expiration", 0))
            inc_ts = int(getattr(sig, "inception", 0))
            if exp_ts and exp_ts < now_ts:
                expired_signatures += 1
            if inc_ts and inc_ts > now_ts:
                not_yet_valid_signatures += 1

    validation_status = "not_deployed"
    if dnssec_enabled:
        if not has_dnskey or not has_ds:
            validation_status = "incomplete_chain"
        elif expired_signatures > 0 or not_yet_valid_signatures > 0:
            validation_status = "expired_or_invalid_signature"
        elif has_dnskey and has_rrsig:
            try:
                qname = dns.name.from_text(validated)
                dns.dnssec.validate(dnskey_rrset, rrsig_rrset, {qname: dnskey_rrset}, now=now_ts)
                validation_status = "validated"
            except dns.dnssec.ValidationFailure as exc:
                validation_status = "validation_failed"
                errors.append(f"DNSSEC validation failed: {exc}")
            except Exception as exc:
                validation_status = "inconclusive"
                errors.append(f"DNSSEC check inconclusive: {exc}")
        else:
            validation_status = "inconclusive"

    return {
        "domain": validated,
        "dnssec_enabled": dnssec_enabled,
        "has_dnskey": has_dnskey,
        "has_ds": has_ds,
        "has_rrsig": has_rrsig,
        "algorithms": algorithms,
        "weak_algorithms": weak_algorithms,
        "expired_signatures": expired_signatures,
        "not_yet_valid_signatures": not_yet_valid_signatures,
        "validation_status": validation_status,
        "errors": errors,
    }

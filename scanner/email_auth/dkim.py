"""DKIM selector discovery and public-key strength analyzer."""

import base64
import hashlib
from typing import Any, Dict, Iterable, List, Optional
import dns.exception
import dns.resolver
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from config.settings import settings
from scanner.security.guards import validate_domain_input

COMMON_DKIM_SELECTORS = (
    "default",
    "google",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "s2",
    "dkim",
    "mail",
    "smtp",
)


def parse_dkim_record(raw_record: str) -> Dict[str, Any]:
    """Parse a DKIM TXT record's tag=value pairs and inspect its public key."""
    tags: Dict[str, str] = {}
    for part in raw_record.split(";"):
        piece = part.strip()
        if "=" in piece:
            k, v = piece.split("=", 1)
            tags[k.strip().lower()] = v.strip()

    key_type = tags.get("k", "rsa").lower()
    p_val = tags.get("p", "")

    if "p" in tags and p_val == "":
        return {
            "valid": True,
            "revoked": True,
            "key_type": key_type,
            "key_bits": 0,
            "public_key_hash": None,
            "tags": tags,
            "error": None,
        }

    if not p_val:
        return {
            "valid": False,
            "revoked": False,
            "key_type": key_type,
            "key_bits": None,
            "public_key_hash": None,
            "tags": tags,
            "error": "Missing p= public key tag",
        }

    try:
        der_bytes = base64.b64decode(p_val, validate=True)
        pub_key = serialization.load_der_public_key(der_bytes)
        key_hash = hashlib.sha256(der_bytes).hexdigest()
        key_bits: Optional[int] = None
        if isinstance(pub_key, rsa.RSAPublicKey):
            key_bits = pub_key.key_size
            key_type = "rsa"
        elif isinstance(pub_key, ed25519.Ed25519PublicKey):
            key_bits = 256
            key_type = "ed25519"
        return {
            "valid": True,
            "revoked": False,
            "key_type": key_type,
            "key_bits": key_bits,
            "public_key_hash": key_hash,
            "tags": tags,
            "error": None,
        }
    except Exception as exc:
        return {
            "valid": False,
            "revoked": False,
            "key_type": key_type,
            "key_bits": None,
            "public_key_hash": None,
            "tags": tags,
            "error": f"Invalid public key: {exc}",
        }


def analyze_dkim(
    domain: str,
    selectors: Optional[Iterable[str]] = None,
    resolver: Optional[dns.resolver.Resolver] = None,
) -> Dict[str, Any]:
    """
    Query candidate/supplied DKIM selectors for `domain` and assess key strength.
    """
    validated = validate_domain_input(domain)
    res = resolver or dns.resolver.Resolver()
    res.lifetime = settings.dns_timeout

    candidates = list(dict.fromkeys(
        s.strip().lower() for s in (selectors or COMMON_DKIM_SELECTORS) if s and s.strip()
    ))

    found_selectors: List[Dict[str, Any]] = []
    observations: List[Dict[str, Any]] = []

    for selector in candidates:
        qname = f"{selector}._domainkey.{validated}"
        try:
            ans = res.resolve(qname, "TXT", raise_on_no_answer=False)
        except dns.exception.DNSException:
            continue

        if ans.rrset is None:
            continue

        for rdata in ans.rrset:
            parts = [
                p.decode("utf-8", errors="replace") if isinstance(p, bytes) else str(p)
                for p in getattr(rdata, "strings", [])
            ]
            txt = "".join(parts) if parts else rdata.to_text().strip('"')
            parsed = parse_dkim_record(txt)
            entry = {
                "selector": selector,
                "raw_record": txt,
                **parsed,
            }
            found_selectors.append(entry)

            if not parsed["valid"]:
                observations.append({
                    "code": "dkim_invalid_record",
                    "severity": "medium",
                    "confidence": "high",
                    "verification_status": "verified_misconfiguration",
                    "title": f"Invalid DKIM record for selector '{selector}'",
                    "evidence": parsed["error"] or txt,
                })
            elif parsed["revoked"]:
                observations.append({
                    "code": "dkim_revoked_key",
                    "severity": "informational",
                    "confidence": "high",
                    "verification_status": "informational_observation",
                    "title": f"Revoked DKIM key on selector '{selector}' (p=)",
                    "evidence": f"{qname} has empty p= tag.",
                })
            elif parsed["key_type"] == "rsa" and parsed["key_bits"] is not None:
                if parsed["key_bits"] < 1024:
                    observations.append({
                        "code": "dkim_weak_rsa_key",
                        "severity": "high",
                        "confidence": "high",
                        "verification_status": "confirmed_vulnerability",
                        "title": f"Critically weak DKIM RSA key ({parsed['key_bits']} bits) on '{selector}'",
                        "evidence": f"Selector '{selector}' uses {parsed['key_bits']}-bit RSA (<1024 bits).",
                    })
                elif parsed["key_bits"] < 2048:
                    observations.append({
                        "code": "dkim_short_rsa_key",
                        "severity": "low",
                        "confidence": "high",
                        "verification_status": "verified_misconfiguration",
                        "title": f"1024-bit DKIM RSA key on '{selector}' (2048-bit recommended)",
                        "evidence": f"Selector '{selector}' uses {parsed['key_bits']}-bit RSA.",
                    })

    if not found_selectors:
        observations.append({
            "code": "dkim_no_common_selector_found",
            "severity": "informational",
            "confidence": "low",
            "verification_status": "inconclusive_result",
            "title": "No DKIM records found among tested selectors",
            "evidence": f"Tested {len(candidates)} selector(s); custom selectors may still exist.",
        })

    return {
        "domain": validated,
        "tested_selectors": candidates,
        "found_selectors": found_selectors,
        "observations": observations,
    }

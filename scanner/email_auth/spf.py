"""RFC 7208 SPF parser and recursive DNS lookup evaluator."""

import ipaddress
from typing import Any, Dict, List, Optional, Set, Tuple
import dns.exception
import dns.resolver

from config.settings import settings
from scanner.security.guards import validate_domain_input

VALID_MECHANISMS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
LOOKUP_MECHANISMS = {"include", "a", "mx", "ptr", "exists"}
VALID_MODIFIERS = {"redirect", "exp"}
VALID_QUALIFIERS = {"+", "-", "~", "?"}


def _fetch_spf_txt_records(
    domain: str,
    resolver: Optional[dns.resolver.Resolver] = None,
) -> List[str]:
    res = resolver or dns.resolver.Resolver()
    res.lifetime = settings.dns_timeout
    try:
        answer = res.resolve(domain, "TXT", raise_on_no_answer=False)
    except dns.exception.DNSException:
        return []

    if answer.rrset is None:
        return []

    spf_records: List[str] = []
    for rdata in answer.rrset:
        parts = [
            p.decode("utf-8", errors="replace") if isinstance(p, bytes) else str(p)
            for p in getattr(rdata, "strings", [])
        ]
        txt = "".join(parts) if parts else rdata.to_text().strip('"')
        if txt.lower().startswith("v=spf1") and (len(txt) == 6 or txt[6].isspace()):
            spf_records.append(txt)
    return spf_records


def parse_spf_tokens(record: str) -> Dict[str, Any]:
    """
    Tokenize and validate an SPF record into mechanisms, modifiers, and syntax errors.
    """
    tokens = record.strip().split()
    if not tokens or tokens[0].lower() != "v=spf1":
        return {"valid_version": False, "mechanisms": [], "modifiers": {}, "errors": ["Missing v=spf1 prefix"]}

    mechanisms: List[Dict[str, Any]] = []
    modifiers: Dict[str, str] = {}
    errors: List[str] = []

    for token in tokens[1:]:
        if "=" in token and not token.startswith(tuple(VALID_QUALIFIERS)):
            mod_name, mod_val = token.split("=", 1)
            mod_lower = mod_name.lower()
            if mod_lower not in VALID_MODIFIERS or not mod_val:
                errors.append(f"Invalid modifier: {token}")
            elif mod_lower in modifiers:
                errors.append(f"Duplicate modifier: {mod_lower}")
            else:
                modifiers[mod_lower] = mod_val
            continue

        qualifier = "+"
        body = token
        if token[0] in VALID_QUALIFIERS:
            qualifier = token[0]
            body = token[1:]

        mech_name = body.split(":", 1)[0].split("/", 1)[0].lower()
        if mech_name not in VALID_MECHANISMS:
            errors.append(f"Invalid mechanism: {token}")
            continue

        # Validate ip4 / ip6 CIDR syntax
        if mech_name in ("ip4", "ip6"):
            if ":" not in body:
                errors.append(f"Missing address in {token}")
            else:
                addr_part = body.split(":", 1)[1]
                try:
                    ipaddress.ip_network(addr_part, strict=False)
                except ValueError:
                    errors.append(f"Invalid IP network in {token}")

        mechanisms.append({
            "qualifier": qualifier,
            "mechanism": mech_name,
            "raw": token,
            "target": body.split(":", 1)[1].split("/", 1)[0] if ":" in body else None,
        })

    return {
        "valid_version": True,
        "mechanisms": mechanisms,
        "modifiers": modifiers,
        "errors": errors,
    }


def _count_lookups_recursive(
    domain: str,
    resolver: dns.resolver.Resolver,
    visited: Set[str],
    depth: int = 0,
    max_depth: int = 10,
) -> Tuple[int, List[str]]:
    if depth > max_depth or domain in visited:
        return 0, [f"Recursion or loop detected at {domain}"]
    visited.add(domain)

    records = _fetch_spf_txt_records(domain, resolver=resolver)
    if not records:
        return 0, []

    parsed = parse_spf_tokens(records[0])
    total = 0
    notes: List[str] = []

    for mech in parsed["mechanisms"]:
        mname = mech["mechanism"]
        if mname in LOOKUP_MECHANISMS:
            total += 1
            if mname == "include" and mech["target"]:
                sub_count, sub_notes = _count_lookups_recursive(
                    mech["target"].lower(), resolver, visited, depth + 1, max_depth
                )
                total += sub_count
                notes.extend(sub_notes)

    redirect_target = parsed["modifiers"].get("redirect")
    if redirect_target:
        total += 1
        sub_count, sub_notes = _count_lookups_recursive(
            redirect_target.lower(), resolver, visited, depth + 1, max_depth
        )
        total += sub_count
        notes.extend(sub_notes)

    return total, notes


def analyze_spf(
    domain: str,
    resolver: Optional[dns.resolver.Resolver] = None,
) -> Dict[str, Any]:
    """
    Perform a comprehensive SPF analysis for `domain`.
    """
    validated = validate_domain_input(domain)
    res = resolver or dns.resolver.Resolver()
    res.lifetime = settings.dns_timeout

    spf_records = _fetch_spf_txt_records(validated, resolver=res)
    observations: List[Dict[str, Any]] = []

    if not spf_records:
        observations.append({
            "code": "spf_missing",
            "severity": "medium",
            "confidence": "high",
            "verification_status": "verified_misconfiguration",
            "title": "Missing SPF record",
            "evidence": f"No v=spf1 TXT record found for {validated}.",
        })
        return {
            "domain": validated,
            "present": False,
            "records": [],
            "all_mechanism": None,
            "lookup_count": 0,
            "observations": observations,
        }

    if len(spf_records) > 1:
        observations.append({
            "code": "spf_multiple_records",
            "severity": "high",
            "confidence": "high",
            "verification_status": "verified_misconfiguration",
            "title": "Multiple SPF records found (RFC 7208 PermError)",
            "evidence": f"Found {len(spf_records)} SPF records: {spf_records}",
        })

    primary = spf_records[0]
    parsed = parse_spf_tokens(primary)
    for err in parsed["errors"]:
        observations.append({
            "code": "spf_syntax_error",
            "severity": "medium",
            "confidence": "high",
            "verification_status": "verified_misconfiguration",
            "title": "SPF syntax or mechanism error",
            "evidence": err,
        })

    if not parsed["mechanisms"] and not parsed["modifiers"]:
        observations.append({
            "code": "spf_null_record",
            "severity": "low",
            "confidence": "high",
            "verification_status": "verified_misconfiguration",
            "title": "Null/empty SPF record",
            "evidence": f"Record '{primary}' defines no mechanisms.",
        })

    all_mechs = [m for m in parsed["mechanisms"] if m["mechanism"] == "all"]
    all_raw = all_mechs[-1]["raw"] if all_mechs else None

    if all_raw == "+all":
        observations.append({
            "code": "spf_plus_all",
            "severity": "high",
            "confidence": "high",
            "verification_status": "confirmed_vulnerability",
            "title": "Overly permissive SPF (+all) allows any sender",
            "evidence": f"SPF record '{primary}' ends with +all.",
        })
    elif all_raw == "?all":
        observations.append({
            "code": "spf_neutral_all",
            "severity": "low",
            "confidence": "high",
            "verification_status": "verified_misconfiguration",
            "title": "Neutral SPF policy (?all)",
            "evidence": f"SPF record '{primary}' uses ?all instead of ~all or -all.",
        })
    elif all_raw is None and "redirect" not in parsed["modifiers"]:
        observations.append({
            "code": "spf_missing_all",
            "severity": "low",
            "confidence": "high",
            "verification_status": "verified_misconfiguration",
            "title": "SPF record has no 'all' mechanism or 'redirect' modifier",
            "evidence": f"SPF record '{primary}' defaults to neutral.",
        })

    if any(m["mechanism"] == "ptr" for m in parsed["mechanisms"]):
        observations.append({
            "code": "spf_deprecated_ptr",
            "severity": "low",
            "confidence": "high",
            "verification_status": "informational_observation",
            "title": "SPF uses deprecated 'ptr' mechanism",
            "evidence": f"SPF record '{primary}' includes 'ptr'.",
        })

    lookup_count, lookup_notes = _count_lookups_recursive(validated, res, set())
    if lookup_count > 10:
        observations.append({
            "code": "spf_lookup_limit_exceeded",
            "severity": "high",
            "confidence": "high",
            "verification_status": "verified_misconfiguration",
            "title": "SPF exceeds RFC 7208 10-DNS-lookup limit",
            "evidence": f"Evaluated {lookup_count} DNS lookups (limit is 10). Notes: {lookup_notes}",
        })

    return {
        "domain": validated,
        "present": True,
        "records": spf_records,
        "parsed": parsed,
        "all_mechanism": all_raw,
        "lookup_count": lookup_count,
        "observations": observations,
    }

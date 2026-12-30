"""TLS connection and X.509 certificate security monitoring."""

import hashlib
import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import certifi
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from config.settings import settings
from scanner.security.guards import SecurityValidationError, resolve_public_ips, validate_domain_input


def classify_certificate_expiry(
    not_after: Optional[datetime],
    reference_time: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Classify TLS certificate validity into expiry buckets:
    expired, critical (0-7d), high (8-15d), upcoming (16-30d), healthy (>30d), unknown.
    """
    if not_after is None:
        return {"days_remaining": None, "expiry_status": "unknown"}

    exp_utc = not_after if not_after.tzinfo else not_after.replace(tzinfo=timezone.utc)
    ref_utc = reference_time or datetime.now(timezone.utc)
    if ref_utc.tzinfo is None:
        ref_utc = ref_utc.replace(tzinfo=timezone.utc)

    delta = exp_utc - ref_utc
    days_remaining = delta.days

    if delta.total_seconds() < 0:
        status = "expired"
    elif days_remaining <= 7:
        status = "critical"
    elif days_remaining <= 15:
        status = "high"
    elif days_remaining <= 30:
        status = "upcoming"
    else:
        status = "healthy"

    return {"days_remaining": days_remaining, "expiry_status": status}


def _match_hostname(pattern: str, hostname: str) -> bool:
    pat = pattern.lower().strip()
    host = hostname.lower().strip()
    if pat == host:
        return True
    if pat.startswith("*.") and "." in host:
        suffix = pat[1:]  # '.example.com'
        if host.endswith(suffix) and host.count(".") == pat.count("."):
            return True
    return False


def parse_x509_certificate(
    der_bytes: bytes,
    hostname: Optional[str] = None,
    reference_time: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Parse a DER-encoded X.509 certificate and evaluate cryptographic & expiry health."""
    cert = x509.load_der_x509_certificate(der_bytes)
    fingerprint = hashlib.sha256(der_bytes).hexdigest()

    subject = cert.subject.rfc4514_string()
    issuer = cert.issuer.rfc4514_string()

    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    common_name = cn_attrs[0].value if cn_attrs else None

    san_list: List[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san_list = [str(name).lower() for name in san_ext.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        pass

    pub_key = cert.public_key()
    key_algorithm = "unknown"
    key_size: Optional[int] = None
    if isinstance(pub_key, rsa.RSAPublicKey):
        key_algorithm = "RSA"
        key_size = pub_key.key_size
    elif isinstance(pub_key, ec.EllipticCurvePublicKey):
        key_algorithm = "ECDSA"
        key_size = pub_key.curve.key_size
    elif isinstance(pub_key, dsa.DSAPublicKey):
        key_algorithm = "DSA"
        key_size = pub_key.key_size
    elif isinstance(pub_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        key_algorithm = "EdDSA"
        key_size = 256 if isinstance(pub_key, ed25519.Ed25519PublicKey) else 448

    sig_alg = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown"
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc

    expiry_info = classify_certificate_expiry(not_after, reference_time=reference_time)

    hostname_match: Optional[bool] = None
    if hostname:
        candidates = san_list if san_list else ([common_name] if common_name else [])
        hostname_match = any(_match_hostname(c, hostname) for c in candidates if c)

    return {
        "subject": subject,
        "issuer": issuer,
        "common_name": common_name,
        "san_list": san_list,
        "serial_number": format(cert.serial_number, "x"),
        "key_algorithm": key_algorithm,
        "key_size": key_size,
        "signature_algorithm": sig_alg,
        "not_before": not_before,
        "not_after": not_after,
        "days_remaining": expiry_info["days_remaining"],
        "expiry_status": expiry_info["expiry_status"],
        "fingerprint_sha256": fingerprint,
        "hostname_match": hostname_match,
    }


def inspect_tls_certificate(
    domain: str,
    port: int = 443,
    timeout: Optional[float] = None,
) -> Dict[str, Any]:
    """
    Safely connect to `domain` over TLS (via SSRF-validated public IP) and inspect its certificate.
    """
    validated = validate_domain_input(domain)
    req_timeout = timeout if timeout is not None else settings.tls_timeout

    try:
        public_ips = resolve_public_ips(validated, port=port)
    except SecurityValidationError as exc:
        return {"success": False, "domain": validated, "error": str(exc), "observations": []}

    target_ip = public_ips[0]
    chain_valid = True
    der_bytes: Optional[bytes] = None
    tls_error: Optional[str] = None

    ctx_verified = ssl.create_default_context(cafile=certifi.where())
    try:
        with socket.create_connection((target_ip, port), timeout=req_timeout) as sock:
            with ctx_verified.wrap_socket(sock, server_hostname=validated) as ssock:
                der_bytes = ssock.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError as exc:
        chain_valid = False
        tls_error = str(exc)
        # Fetch certificate without verification solely to inspect metadata
        ctx_unverified = ssl.create_default_context()
        ctx_unverified.check_hostname = False
        ctx_unverified.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((target_ip, port), timeout=req_timeout) as sock:
                with ctx_unverified.wrap_socket(sock, server_hostname=validated) as ssock:
                    der_bytes = ssock.getpeercert(binary_form=True)
        except Exception as inner_exc:
            return {
                "success": False,
                "domain": validated,
                "error": f"TLS handshake failed: {inner_exc}",
                "observations": [],
            }
    except Exception as exc:
        return {
            "success": False,
            "domain": validated,
            "error": f"TLS connection failed: {exc}",
            "observations": [],
        }

    if not der_bytes:
        return {"success": False, "domain": validated, "error": "No peer certificate returned.", "observations": []}

    parsed = parse_x509_certificate(der_bytes, hostname=validated)
    parsed["chain_valid"] = chain_valid

    observations: List[Dict[str, Any]] = []
    if not chain_valid:
        observations.append({
            "code": "tls_invalid_chain",
            "severity": "high",
            "confidence": "high",
            "verification_status": "confirmed_vulnerability",
            "title": "TLS certificate chain or trust validation failed",
            "evidence": tls_error or "Certificate failed system trust store verification.",
        })

    if parsed["hostname_match"] is False:
        observations.append({
            "code": "tls_hostname_mismatch",
            "severity": "high",
            "confidence": "high",
            "verification_status": "confirmed_vulnerability",
            "title": "TLS certificate hostname mismatch",
            "evidence": f"Domain '{validated}' does not match SANs {parsed['san_list']}.",
        })

    if parsed["expiry_status"] == "expired":
        observations.append({
            "code": "tls_cert_expired",
            "severity": "critical",
            "confidence": "high",
            "verification_status": "confirmed_vulnerability",
            "title": "TLS certificate is expired",
            "evidence": f"Certificate expired on {parsed['not_after'].isoformat()}.",
        })
    elif parsed["expiry_status"] in ("critical", "high", "upcoming"):
        sev = "high" if parsed["expiry_status"] == "critical" else "medium"
        observations.append({
            "code": f"tls_cert_expiring_{parsed['expiry_status']}",
            "severity": sev,
            "confidence": "high",
            "verification_status": "confirmed_observation",
            "title": f"TLS certificate expiring soon ({parsed['days_remaining']} days)",
            "evidence": f"Certificate expires on {parsed['not_after'].isoformat()}.",
        })

    if parsed["signature_algorithm"].lower() in ("md5", "sha1"):
        observations.append({
            "code": "tls_weak_signature_alg",
            "severity": "high",
            "confidence": "high",
            "verification_status": "verified_misconfiguration",
            "title": f"Weak TLS certificate signature algorithm ({parsed['signature_algorithm']})",
            "evidence": f"Certificate signed with deprecated {parsed['signature_algorithm']}.",
        })

    if parsed["key_algorithm"] == "RSA" and parsed["key_size"] is not None and parsed["key_size"] < 2048:
        observations.append({
            "code": "tls_weak_key_size",
            "severity": "high",
            "confidence": "high",
            "verification_status": "verified_misconfiguration",
            "title": f"Weak TLS RSA key size ({parsed['key_size']} bits)",
            "evidence": "RSA keys below 2048 bits are considered weak.",
        })

    return {
        "success": True,
        "domain": validated,
        "certificate": parsed,
        "observations": observations,
    }

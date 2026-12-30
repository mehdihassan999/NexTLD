"""FastAPI REST service for NexTLD with API-key auth and rate limiting."""

import time
from collections import defaultdict, deque
from typing import Deque, Dict, Optional
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status

from config.settings import settings
from scanner.dns.analyzer import analyze_dns_security
from scanner.email_auth.analyzer import analyze_email_security
from scanner.orchestrator import assess_domain
from scanner.rdap.client import lookup_domain
from scanner.security.guards import SecurityValidationError, is_domain_in_scope, validate_domain_input
from scanner.tls.monitor import inspect_tls_certificate

app = FastAPI(
    title="NexTLD Domain Intelligence API",
    version="2.0.0",
    description="Authenticated REST API for RDAP, DNS, Email Auth, and TLS security assessments.",
)

_RATE_BUCKETS: Dict[str, Deque[float]] = defaultdict(deque)
RATE_LIMIT_MAX_REQUESTS = 30
RATE_LIMIT_WINDOW_SECONDS = 60.0


def verify_api_access(
    request: Request,
    x_api_key: Optional[str] = Header(default=None),
) -> None:
    """Enforce API key authentication (when API_KEY is set) and per-IP rate limiting."""
    if settings.api_key and x_api_key != settings.api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key header.",
        )

    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    bucket = _RATE_BUCKETS[client_ip]
    while bucket and (now - bucket[0]) > RATE_LIMIT_WINDOW_SECONDS:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT_MAX_REQUESTS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="API rate limit exceeded.",
        )
    bucket.append(now)


def _validate_target(domain: str) -> str:
    try:
        validated = validate_domain_input(domain)
        if not is_domain_in_scope(validated):
            raise SecurityValidationError(f"Domain '{validated}' is not in authorized scope.")
        return validated
    except SecurityValidationError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "service": "NexTLD"}


@app.post("/api/v1/scan/{domain}", dependencies=[Depends(verify_api_access)])
def scan_domain(domain: str) -> Dict[str, object]:
    target = _validate_target(domain)
    return assess_domain(target)


@app.get("/api/v1/rdap/{domain}", dependencies=[Depends(verify_api_access)])
def get_rdap(domain: str) -> Dict[str, object]:
    target = _validate_target(domain)
    return lookup_domain(target)


@app.get("/api/v1/dns/{domain}", dependencies=[Depends(verify_api_access)])
def get_dns(domain: str) -> Dict[str, object]:
    target = _validate_target(domain)
    return analyze_dns_security(target)


@app.get("/api/v1/email/{domain}", dependencies=[Depends(verify_api_access)])
def get_email(domain: str) -> Dict[str, object]:
    target = _validate_target(domain)
    return analyze_email_security(target)


@app.get("/api/v1/tls/{domain}", dependencies=[Depends(verify_api_access)])
def get_tls(domain: str) -> Dict[str, object]:
    target = _validate_target(domain)
    return inspect_tls_certificate(target)

"""Automated alert generation, deduplication, and SMTP notification engine."""

import smtplib
from email.message import EmailMessage
from typing import Any, Dict, Iterable, List, Optional

from config.logging_config import get_logger
from config.settings import settings

logger = get_logger(__name__)


def generate_alerts_for_domain(
    domain: str,
    expiry_info: Optional[Dict[str, Any]] = None,
    findings: Optional[Iterable[Dict[str, Any]]] = None,
    changes: Optional[Iterable[Dict[str, Any]]] = None,
    tls_info: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """
    Produce deduplicated alert payloads for critical/high conditions.
    """
    alerts: List[Dict[str, Any]] = []
    seen_keys = set()

    def _add(alert_type: str, severity: str, title: str, message: str) -> None:
        key = f"{domain.lower()}:{alert_type}"
        if key in seen_keys:
            return
        seen_keys.add(key)
        alerts.append({
            "alert_key": key,
            "domain": domain.lower(),
            "alert_type": alert_type,
            "severity": severity,
            "title": title,
            "message": message,
            "status": "open",
        })

    if expiry_info and expiry_info.get("is_verified"):
        status = expiry_info.get("expiry_status")
        days = expiry_info.get("days_remaining")
        if status in ("expired", "critical", "high", "upcoming"):
            sev = "critical" if status in ("expired", "critical") else ("high" if status == "high" else "medium")
            _add(
                f"domain_expiry_{status}",
                sev,
                f"Domain {domain} registration status: {status}",
                f"{domain} has {days} day(s) remaining until registration expiration.",
            )

    if tls_info and tls_info.get("success"):
        cert = tls_info.get("certificate", {})
        c_status = cert.get("expiry_status")
        c_days = cert.get("days_remaining")
        if c_status in ("expired", "critical", "high", "upcoming"):
            sev = "critical" if c_status == "expired" else ("high" if c_status == "critical" else "medium")
            _add(
                f"tls_expiry_{c_status}",
                sev,
                f"TLS certificate for {domain} is {c_status}",
                f"TLS certificate expires in {c_days} day(s).",
            )

    for finding in findings or []:
        sev = str(finding.get("severity", "informational")).lower()
        if sev in ("critical", "high"):
            _add(
                f"finding_{finding.get('code', 'high_risk')}",
                sev,
                str(finding.get("title", "High-risk security finding")),
                str(finding.get("technical_evidence", "")),
            )

    for change in changes or []:
        if change.get("is_suspicious"):
            cat = change.get("change_category", "config")
            _add(
                f"change_{cat}",
                "high",
                f"Suspicious {cat} change detected on {domain}",
                f"Changed from '{change.get('previous_value')}' to '{change.get('new_value')}'.",
            )

    return alerts


def send_email_alert(subject: str, body: str) -> bool:
    """
    Send an alert email via configured SMTP settings.
    Returns False cleanly if SMTP is not configured.
    """
    if not settings.smtp_host or not settings.alert_email_to:
        logger.debug("SMTP alerting not configured; skipping email delivery.")
        return False

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = settings.smtp_user or "nextld-alerts@localhost"
    msg["To"] = settings.alert_email_to
    msg.set_content(body)

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as server:
            server.starttls()
            if settings.smtp_user and settings.smtp_password:
                server.login(settings.smtp_user, settings.smtp_password)
            server.send_message(msg)
        return True
    except Exception as exc:
        logger.warning("Failed to send SMTP alert: %s", exc)
        return False

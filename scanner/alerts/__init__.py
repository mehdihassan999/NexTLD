"""Automated alerting package."""

from scanner.alerts.engine import generate_alerts_for_domain, send_email_alert

__all__ = ["generate_alerts_for_domain", "send_email_alert"]

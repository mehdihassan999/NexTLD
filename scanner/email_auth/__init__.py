"""Email authentication security engine (SPF, DKIM, DMARC, MTA-STS, TLS-RPT)."""

from scanner.email_auth.analyzer import analyze_email_security
from scanner.email_auth.dkim import analyze_dkim, parse_dkim_record
from scanner.email_auth.dmarc import analyze_dmarc, parse_dmarc_record
from scanner.email_auth.spf import analyze_spf, parse_spf_tokens

__all__ = [
    "analyze_dkim",
    "analyze_dmarc",
    "analyze_email_security",
    "analyze_spf",
    "parse_dkim_record",
    "parse_dmarc_record",
    "parse_spf_tokens",
]

"""DNS security assessment package."""

from scanner.dns.analyzer import analyze_dns_security, check_axfr
from scanner.dns.collector import collect_dns_records
from scanner.dns.dnssec import assess_dnssec

__all__ = [
    "analyze_dns_security",
    "assess_dnssec",
    "check_axfr",
    "collect_dns_records",
]

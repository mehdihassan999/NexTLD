"""CLI runner for NexTLD domain discovery, security assessments, and scheduled scanning."""

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.logging_config import setup_logging
from database.connection import db_session, ensure_database_exists
from database.queries import init_database
from scanner.discovery.domain_discovery import DomainDiscoveryManager
from scanner.dns.analyzer import analyze_dns_security
from scanner.dns.collector import check_dns_propagation
from scanner.email_auth.analyzer import analyze_email_security
from scanner.expiry.expiry_checker import classify_expiration
from scanner.orchestrator import assess_domain
from scanner.rdap.client import lookup_domain
from scanner.rdap.parser import parse_rdap_response
from scanner.reporting.pdf_report import generate_domain_report_pdf
from scanner.scheduler import ScanScheduler
from scanner.tls.monitor import inspect_tls_certificate


def check_single_domain(domain: str) -> int:
    """Perform a live RDAP lookup + parse + expiry classification for one domain."""
    result = lookup_domain(domain)
    if not result["success"]:
        print(json.dumps(result, indent=2, default=str))
        return 1

    parsed = parse_rdap_response(result["raw_data"], domain=result["domain"])
    expiry = classify_expiration(parsed.get("expiration_date"))
    output = {
        "domain": parsed["domain_name"],
        "rdap_server": result["rdap_server"],
        "registrar": parsed["registrar"],
        "registration_date": parsed["registration_date"],
        "expiration_date": parsed["expiration_date"],
        "last_updated_date": parsed["last_updated_date"],
        "days_remaining": expiry["days_remaining"],
        "expiry_status": expiry["expiry_status"],
        "is_verified": expiry["is_verified"],
        "nameservers": parsed["nameservers"],
        "statuses": parsed["statuses"],
    }
    print(json.dumps(output, indent=2, default=str))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nextld",
        description="NexTLD — Global Domain Intelligence & Security Monitoring Platform CLI",
    )
    parser.add_argument("--init-db", action="store_true", help="Create MySQL database and tables.")
    parser.add_argument("--check-domain", metavar="DOMAIN", help="Run RDAP expiry check for one domain.")
    parser.add_argument("--once", action="store_true", help="Run one full discovery + RDAP cycle.")
    parser.add_argument("--daemon", action="store_true", help="Run continuous scheduled scanning.")
    parser.add_argument("--dataset", metavar="PATH", help="Optional local seed domain list.")

    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="Run full security assessment for a domain or --all.")
    p_scan.add_argument("domain", nargs="?", help="Target domain (e.g. example.com)")
    p_scan.add_argument("--all", action="store_true", help="Run full scheduled DB scan cycle.")
    p_scan.add_argument("--save-mongo", action="store_true", help="Persist assessment to MongoDB.")

    p_exp = sub.add_parser("expiry", help="Query domains expiring within N days from MongoDB.")
    p_exp.add_argument("--days", type=int, default=30, help="Expiration window in days (default: 30).")
    p_exp.add_argument("--include-expired", action="store_true", help="Also include already-expired domains.")

    p_dns = sub.add_parser("dns", help="Run DNS & DNSSEC security assessment.")
    p_dns.add_argument("domain", help="Target domain")
    p_dns.add_argument("--no-axfr", action="store_true", help="Skip AXFR test.")

    p_prop = sub.add_parser("dns-propagation", help="Check DNS propagation across public resolvers.")
    p_prop.add_argument("domain", help="Target domain")
    p_prop.add_argument("--type", default="A", help="Record type (A, AAAA, MX, NS, TXT, etc.)")

    p_email = sub.add_parser("email", help="Run SPF, DKIM, DMARC, MTA-STS, TLS-RPT assessment.")
    p_email.add_argument("domain", help="Target domain")

    p_tls = sub.add_parser("tls", help="Inspect TLS certificate and validity.")
    p_tls.add_argument("domain", help="Target domain")

    p_disc = sub.add_parser("discover", help="Discover domains from public sources.")
    p_disc.add_argument("--tld", action="append", help="TLD to query (repeatable).")
    p_disc.add_argument("--limit", type=int, default=20, help="Max results per TLD.")

    p_rep = sub.add_parser("report", help="Generate a downloadable PDF security report.")
    p_rep.add_argument("domain", help="Target domain")
    p_rep.add_argument("--output", default=None, help="Output PDF path.")

    return parser


def _handle_expiry_query(days: int, include_expired: bool = False) -> int:
    from database.mongo import get_mongo_db, query_expiring_domains_mongo

    db = get_mongo_db()
    rows = query_expiring_domains_mongo(db, days=days, include_expired=include_expired)
    print(json.dumps({"days": days, "count": len(rows), "domains": rows}, indent=2, default=str))
    return 0


def main(argv=None) -> int:
    setup_logging()
    parser = build_parser()
    args = parser.parse_args(argv)

    # Legacy / direct flags
    if args.init_db:
        ensure_database_exists()
        with db_session() as conn:
            init_database(conn)
        print("Database initialized successfully.")
        return 0

    if args.check_domain:
        return check_single_domain(args.check_domain)

    dataset_path = Path(args.dataset) if args.dataset else None

    if args.once:
        summary = ScanScheduler().run_once(dataset_path=dataset_path)
        print(json.dumps(summary, indent=2))
        return 0

    if args.daemon:
        ScanScheduler().run_forever()
        return 0

    # Subcommands
    if args.command == "scan":
        if args.all:
            summary = ScanScheduler().run_once(dataset_path=dataset_path)
            print(json.dumps(summary, indent=2))
            return 0
        if not args.domain:
            parser.error("Provide a domain or --all for 'scan'.")
        result = assess_domain(args.domain)
        if getattr(args, "save_mongo", False):
            from database.mongo import ensure_mongo_indexes, get_mongo_db, save_assessment_to_mongo
            db = get_mongo_db()
            ensure_mongo_indexes(db)
            save_assessment_to_mongo(db, result)
        print(json.dumps(result, indent=2, default=str))
        return 0

    if args.command == "expiry":
        return _handle_expiry_query(args.days, include_expired=args.include_expired)

    if args.command == "dns":
        print(json.dumps(analyze_dns_security(args.domain, test_axfr=not args.no_axfr), indent=2, default=str))
        return 0

    if args.command == "dns-propagation":
        print(json.dumps(check_dns_propagation(args.domain, record_type=args.type), indent=2, default=str))
        return 0

    if args.command == "email":
        print(json.dumps(analyze_email_security(args.domain), indent=2, default=str))
        return 0

    if args.command == "tls":
        res = inspect_tls_certificate(args.domain)
        print(json.dumps(res, indent=2, default=str))
        return 0 if res.get("success") else 1

    if args.command == "discover":
        mgr = DomainDiscoveryManager(tlds=args.tld)
        print(json.dumps(mgr.discover(limit_per_tld=args.limit, dataset_path=dataset_path), indent=2, default=str))
        return 0

    if args.command == "report":
        assessment = assess_domain(args.domain)
        out_path = Path(args.output) if args.output else (PROJECT_ROOT / "reports" / f"{assessment['domain']}.pdf")
        generate_domain_report_pdf(assessment, out_path)
        print(f"PDF report generated: {out_path}")
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

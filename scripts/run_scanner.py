"""CLI runner for NexTLD domain discovery, RDAP analysis, and scheduled scanning."""

import argparse
import json
import sys
from pathlib import Path

# Ensure project root is on sys.path when executed directly
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config.logging_config import setup_logging
from database.connection import db_session, ensure_database_exists
from database.queries import init_database
from scanner.expiry.expiry_checker import classify_expiration
from scanner.rdap.client import lookup_domain
from scanner.rdap.parser import parse_rdap_response
from scanner.scheduler import ScanScheduler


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
        description="NexTLD — Global Domain Intelligence Platform CLI",
    )
    parser.add_argument(
        "--init-db",
        action="store_true",
        help="Create the MySQL database and initialize all tables.",
    )
    parser.add_argument(
        "--check-domain",
        metavar="DOMAIN",
        help="Run a standalone RDAP lookup and expiration check for a single domain.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run one full discovery + RDAP check cycle (requires MySQL).",
    )
    parser.add_argument(
        "--daemon",
        action="store_true",
        help="Run continuous scheduled scanning (requires MySQL).",
    )
    parser.add_argument(
        "--dataset",
        metavar="PATH",
        help="Optional local text file of seed domains to include during discovery.",
    )
    return parser


def main(argv=None) -> int:
    setup_logging()
    parser = build_parser()
    args = parser.parse_args(argv)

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
        scheduler = ScanScheduler()
        summary = scheduler.run_once(dataset_path=dataset_path)
        print(json.dumps(summary, indent=2))
        return 0

    if args.daemon:
        scheduler = ScanScheduler()
        scheduler.run_forever()
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

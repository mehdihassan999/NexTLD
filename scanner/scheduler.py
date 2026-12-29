"""Automated scanning scheduler for NexTLD."""

import time
from pathlib import Path
from typing import Dict, Iterable, Optional

from config.logging_config import get_logger
from config.settings import settings
from database.connection import db_session
from database.queries import (
    complete_scan_record,
    create_scan_record,
    get_domains_due_for_check,
    get_system_settings,
    log_error,
    save_rdap_result,
    upsert_discovered_domain,
    upsert_tld,
)
from scanner.discovery.domain_discovery import DomainDiscoveryManager
from scanner.discovery.tld_discovery import get_tld_catalog
from scanner.expiry.expiry_checker import classify_expiration
from scanner.rdap.client import lookup_domain
from scanner.rdap.parser import parse_rdap_response

logger = get_logger(__name__)


class ScanScheduler:
    """Orchestrates TLD syncing, domain discovery, RDAP checks, and expiry tracking."""

    def __init__(
        self,
        tlds: Optional[Iterable[str]] = None,
        rate_limit_delay: Optional[float] = None,
    ):
        self._explicit_tlds = list(tlds) if tlds is not None else None
        self._explicit_rate_limit = rate_limit_delay
        self.tlds = (
            list(self._explicit_tlds)
            if self._explicit_tlds is not None
            else list(settings.default_discovery_tlds)
        )
        self.rate_limit_delay = (
            rate_limit_delay
            if rate_limit_delay is not None
            else settings.rdap_rate_limit_delay
        )
        self.batch_check_limit = settings.batch_check_limit
        self.recheck_interval_hours = settings.recheck_interval_hours
        self.scan_interval_seconds = settings.scan_interval_seconds

    def _load_runtime_config(self) -> None:
        """Load optional runtime overrides from the system_settings table."""
        try:
            with db_session() as conn:
                db_cfg = get_system_settings(conn)
        except Exception as exc:
            logger.debug("Using .env settings (system_settings unavailable): %s", exc)
            return

        if self._explicit_tlds is None and db_cfg.get("discovery_tlds"):
            parsed_tlds = [
                item.strip().lower().lstrip(".")
                for item in db_cfg["discovery_tlds"].split(",")
                if item.strip()
            ]
            if parsed_tlds:
                self.tlds = parsed_tlds

        if self._explicit_rate_limit is None and "rdap_rate_limit_delay" in db_cfg:
            try:
                delay = float(db_cfg["rdap_rate_limit_delay"])
                if delay >= 0:
                    self.rate_limit_delay = delay
            except ValueError:
                pass

        if "batch_check_limit" in db_cfg:
            try:
                limit_val = int(db_cfg["batch_check_limit"])
                if limit_val >= 1:
                    self.batch_check_limit = limit_val
            except ValueError:
                pass

        if "recheck_interval_hours" in db_cfg:
            try:
                hours_val = int(db_cfg["recheck_interval_hours"])
                if hours_val >= 1:
                    self.recheck_interval_hours = hours_val
            except ValueError:
                pass

        if "scan_interval_seconds" in db_cfg:
            try:
                interval_val = int(db_cfg["scan_interval_seconds"])
                if interval_val >= 60:
                    self.scan_interval_seconds = interval_val
            except ValueError:
                pass

    def sync_tlds(self) -> int:
        """Sync IANA RDAP-supported TLDs into the database."""
        catalog = get_tld_catalog(include_non_rdap=False)
        with db_session() as conn:
            for item in catalog:
                upsert_tld(
                    conn,
                    tld_name=str(item["tld_name"]),
                    rdap_server=item["rdap_server"],
                    rdap_supported=bool(item["rdap_supported"]),
                )
        logger.info("Synced %d RDAP-supported TLDs.", len(catalog))
        return len(catalog)

    def run_discovery(
        self,
        limit_per_tld: Optional[int] = None,
        dataset_path: Optional[Path] = None,
    ) -> int:
        """Discover domains from configured sources and store new records in MySQL."""
        manager = DomainDiscoveryManager(tlds=self.tlds)
        discovered = manager.discover(
            limit_per_tld=limit_per_tld,
            dataset_path=dataset_path,
        )

        with db_session() as conn:
            for record in discovered:
                for source_name in record["sources"]:
                    upsert_discovered_domain(
                        conn,
                        domain_name=str(record["domain_name"]),
                        tld_name=str(record["tld"]),
                        source_name=str(source_name),
                    )

        logger.info("Discovery stored/updated %d unique domains.", len(discovered))
        return len(discovered)

    def check_due_domains(self, limit: Optional[int] = None) -> Dict[str, int]:
        """
        Check RDAP and expiration status for domains due for inspection.
        Respects configured rate-limit delay between requests.
        """
        batch_limit = limit if limit is not None else self.batch_check_limit
        with db_session() as conn:
            due_domains = get_domains_due_for_check(conn, limit=batch_limit)

        stats = {"checked": 0, "succeeded": 0, "failed": 0}

        for index, row in enumerate(due_domains):
            domain_id = row["id"]
            domain_name = str(row["domain_name"])

            if index > 0 and self.rate_limit_delay > 0:
                time.sleep(self.rate_limit_delay)

            rdap_result = lookup_domain(domain_name, timeout=settings.rdap_timeout)
            stats["checked"] += 1

            parsed_data = None
            expiry_info = None
            if rdap_result["success"] and rdap_result["raw_data"]:
                parsed_data = parse_rdap_response(
                    rdap_result["raw_data"],
                    domain=domain_name,
                )
                expiry_info = classify_expiration(parsed_data.get("expiration_date"))
                stats["succeeded"] += 1
            else:
                stats["failed"] += 1

            with db_session() as conn:
                save_rdap_result(
                    conn,
                    domain_id=domain_id,
                    rdap_result=rdap_result,
                    parsed_data=parsed_data,
                    expiry_info=expiry_info,
                    recheck_hours=self.recheck_interval_hours,
                )
                if not rdap_result["success"]:
                    log_error(
                        conn,
                        module="rdap_client",
                        domain_name=domain_name,
                        error_type=rdap_result.get("error_type"),
                        message=str(rdap_result.get("error") or "RDAP lookup failed"),
                    )

        logger.info(
            "RDAP batch complete: checked=%d succeeded=%d failed=%d",
            stats["checked"],
            stats["succeeded"],
            stats["failed"],
        )
        return stats

    def run_once(
        self,
        limit_per_tld: Optional[int] = None,
        check_limit: Optional[int] = None,
        dataset_path: Optional[Path] = None,
    ) -> Dict[str, int]:
        """Execute one complete scan cycle (sync TLDs, discover domains, check RDAP)."""
        self._load_runtime_config()
        with db_session() as conn:
            scan_id = create_scan_record(conn, scan_type="full_cycle", source_name="all")

        discovered_count = 0
        check_stats = {"checked": 0, "succeeded": 0, "failed": 0}

        try:
            self.sync_tlds()
            discovered_count = self.run_discovery(
                limit_per_tld=limit_per_tld,
                dataset_path=dataset_path,
            )
            check_stats = self.check_due_domains(limit=check_limit)

            with db_session() as conn:
                complete_scan_record(
                    conn,
                    scan_id=scan_id,
                    domains_discovered=discovered_count,
                    domains_checked=check_stats["checked"],
                    domains_succeeded=check_stats["succeeded"],
                    domains_failed=check_stats["failed"],
                    status="completed",
                )
        except Exception as error:
            logger.exception("Scan cycle %s failed: %s", scan_id, error)
            with db_session() as conn:
                complete_scan_record(
                    conn,
                    scan_id=scan_id,
                    domains_discovered=discovered_count,
                    domains_checked=check_stats["checked"],
                    domains_succeeded=check_stats["succeeded"],
                    domains_failed=check_stats["failed"],
                    status="failed",
                    notes=str(error),
                )
                log_error(
                    conn,
                    module="scheduler",
                    error_type=type(error).__name__,
                    message=str(error),
                )
            raise

        return {
            "discovered": discovered_count,
            **check_stats,
        }

    def run_forever(self, interval_seconds: Optional[int] = None) -> None:
        """Run scan cycles continuously on a fixed interval until interrupted."""
        interval = (
            interval_seconds
            if interval_seconds is not None
            else settings.scan_interval_seconds
        )
        logger.info("Starting NexTLD continuous scheduler (interval=%ds)...", interval)

        try:
            while True:
                try:
                    self.run_once()
                except Exception as error:
                    logger.error("Scheduled scan error (will retry next cycle): %s", error)
                sleep_seconds = (
                    interval_seconds
                    if interval_seconds is not None
                    else self.scan_interval_seconds
                )
                logger.info("Sleeping %ds until next scan cycle...", sleep_seconds)
                time.sleep(sleep_seconds)
        except KeyboardInterrupt:
            logger.info("Scheduler stopped by user.")

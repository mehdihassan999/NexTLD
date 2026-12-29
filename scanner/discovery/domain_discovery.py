"""Domain discovery manager coordinating multiple public sources with deduplication."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from config.logging_config import get_logger
from config.settings import settings
from scanner.discovery.ct_logs import discover_domains_from_ct
from scanner.discovery.public_lists import discover_domains_from_public_list
from scanner.rdap.client import normalize_domain

logger = get_logger(__name__)

SOURCE_CT_LOGS = "crt.sh Certificate Transparency"
SOURCE_OPENDNS_LIST = "OpenDNS Public Domain List"
SOURCE_PUBLIC_DATASET = "Public Domain Dataset"


def extract_tld(domain: str) -> str:
    """Return the TLD portion of a normalized domain name."""
    parts = domain.split(".")
    return parts[-1] if len(parts) >= 2 else ""


def load_domains_from_file(file_path: Path) -> List[str]:
    """
    Load domain names from a local text dataset (one domain per line, # for comments).
    """
    if not file_path.exists():
        return []

    domains: List[str] = []
    for raw_line in file_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            domains.append(normalize_domain(line))
        except ValueError:
            continue
    return domains


class DomainDiscoveryManager:
    """
    Collects, normalizes, and deduplicates domains across configured public sources
    while preserving source attribution.
    """

    def __init__(self, tlds: Optional[Iterable[str]] = None):
        raw_tlds = list(tlds) if tlds is not None else list(settings.default_discovery_tlds)
        self.tlds = [t.strip().lower().lstrip(".") for t in raw_tlds if t and t.strip()]

    def discover(
        self,
        limit_per_tld: Optional[int] = None,
        dataset_path: Optional[Path] = None,
    ) -> List[Dict[str, object]]:
        """
        Run discovery across CT logs and optional local public datasets.
        Returns deduplicated domain records with source attribution.
        """
        now_utc = datetime.now(timezone.utc)
        records: Dict[str, Dict[str, object]] = {}

        def _register(domain: str, source_name: str, tld_hint: Optional[str] = None) -> None:
            try:
                norm = normalize_domain(domain)
            except ValueError:
                return

            if norm not in records:
                records[norm] = {
                    "domain_name": norm,
                    "tld": tld_hint or extract_tld(norm),
                    "sources": [source_name],
                    "discovered_at": now_utc,
                }
            elif source_name not in records[norm]["sources"]:
                records[norm]["sources"].append(source_name)

        # 1. Certificate Transparency logs per TLD
        for tld in self.tlds:
            logger.info("Discovering .%s domains from %s...", tld, SOURCE_CT_LOGS)
            ct_domains = discover_domains_from_ct(tld, limit=limit_per_tld)
            for domain in ct_domains:
                _register(domain, SOURCE_CT_LOGS, tld_hint=tld)

        # 2. Public OpenDNS top-domains list (reliable supplement/fallback when crt.sh 502s)
        if dataset_path is None:
            for domain in discover_domains_from_public_list(
                self.tlds, limit_per_tld=limit_per_tld
            ):
                _register(domain, SOURCE_OPENDNS_LIST)

        # 3. Public dataset file (explicit --dataset or built-in public_seeds.txt)
        effective_dataset = dataset_path
        if effective_dataset is None:
            default_seeds = settings.base_dir / "data" / "public_seeds.txt"
            if default_seeds.exists():
                effective_dataset = default_seeds

        if effective_dataset is not None:
            logger.info("Loading domains from dataset: %s", effective_dataset)
            for domain in load_domains_from_file(effective_dataset):
                _register(domain, SOURCE_PUBLIC_DATASET)

        return [records[key] for key in sorted(records.keys())]

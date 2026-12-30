"""MongoDB persistence layer for NexTLD Python scanner (pymongo)."""

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from pymongo import ASCENDING, DESCENDING, MongoClient

from config.settings import settings


def get_mongo_db(client: Optional[MongoClient] = None):
    """Return the configured MongoDB database handle."""
    mongo_client = client or MongoClient(settings.mongo_uri, serverSelectionTimeoutMS=5000)
    return mongo_client[settings.mongo_db_name]


def ensure_mongo_indexes(db: Any) -> None:
    """Create unique and query-performance indexes across NexTLD collections."""
    db.domains.create_index([("domain_name", ASCENDING)], unique=True)
    db.domains.create_index([("expiry_status", ASCENDING)])
    db.domains.create_index([("expiration_date", ASCENDING)])
    db.domains.create_index([("overall_risk", ASCENDING)])
    db.tlds.create_index([("tld_name", ASCENDING)], unique=True)
    db.security_findings.create_index([("finding_uid", ASCENDING)], unique=True)
    db.security_findings.create_index([("domain_name", ASCENDING), ("severity", ASCENDING)])
    db.alerts.create_index([("alert_key", ASCENDING), ("status", ASCENDING)], unique=True)
    db.domain_changes.create_index([("domain_name", ASCENDING), ("first_observed_at", DESCENDING)])
    db.scan_history.create_index([("started_at", DESCENDING)])
    db.users.create_index([("username", ASCENDING)], unique=True)


def save_assessment_to_mongo(db: Any, assessment: Dict[str, Any]) -> None:
    """
    Persist a full `assess_domain()` result into MongoDB collections:
    domains, security_findings, alerts, and scan_history.
    """
    now_utc = datetime.now(timezone.utc)
    domain_name = str(assessment["domain"]).lower()
    tld_name = domain_name.rsplit(".", 1)[-1] if "." in domain_name else ""

    rdap = assessment.get("rdap", {})
    parsed_rdap = rdap.get("parsed", {}) if rdap.get("success") else {}
    expiry = rdap.get("expiry", {}) if rdap.get("success") else {}
    risk = assessment.get("risk_summary", {})
    tls_cert = assessment.get("tls", {}).get("certificate")

    domain_doc = {
        "domain_name": domain_name,
        "tld": tld_name,
        "registrar": parsed_rdap.get("registrar"),
        "registration_date": parsed_rdap.get("registration_date"),
        "expiration_date": parsed_rdap.get("expiration_date"),
        "last_updated_date": parsed_rdap.get("last_updated_date"),
        "days_remaining": expiry.get("days_remaining"),
        "expiry_status": expiry.get("expiry_status", "unknown"),
        "rdap_status": "success" if rdap.get("success") else (rdap.get("error_type") or "failed"),
        "nameservers": parsed_rdap.get("nameservers", []),
        "statuses": parsed_rdap.get("statuses", []),
        "dnssec": assessment.get("dns", {}).get("dnssec", {}),
        "email_auth": {
            "posture_grade": assessment.get("email_auth", {}).get("posture_grade"),
            "spf_present": assessment.get("email_auth", {}).get("spf", {}).get("present"),
            "spf_lookup_count": assessment.get("email_auth", {}).get("spf", {}).get("lookup_count"),
            "dmarc_policy": assessment.get("email_auth", {}).get("dmarc", {}).get("policy"),
        },
        "tls": tls_cert,
        "overall_risk": risk.get("overall_risk", "informational"),
        "risk_score": risk.get("risk_score", 0.0),
        "last_checked_at": now_utc,
        "updated_at": now_utc,
    }

    db.domains.update_one(
        {"domain_name": domain_name},
        {"$set": domain_doc, "$setOnInsert": {"created_at": now_utc}},
        upsert=True,
    )

    for f in assessment.get("findings", []):
        db.security_findings.update_one(
            {"finding_uid": f["finding_uid"]},
            {
                "$set": {
                    "domain_name": domain_name,
                    "title": f["title"],
                    "category": f["category"],
                    "description": f["description"],
                    "technical_evidence": f["technical_evidence"],
                    "severity": f["severity"],
                    "confidence": f["confidence"],
                    "verification_status": f["verification_status"],
                    "risk_score": f["risk_score"],
                    "potential_impact": f["potential_impact"],
                    "remediation": f["remediation"],
                    "last_detected_at": now_utc,
                },
                "$setOnInsert": {
                    "status": f.get("status", "open"),
                    "first_detected_at": now_utc,
                },
            },
            upsert=True,
        )

    for a in assessment.get("alerts", []):
        db.alerts.update_one(
            {"alert_key": a["alert_key"], "status": "open"},
            {
                "$setOnInsert": {
                    "domain_name": domain_name,
                    "alert_type": a["alert_type"],
                    "severity": a["severity"],
                    "title": a["title"],
                    "message": a["message"],
                    "status": "open",
                    "created_at": now_utc,
                }
            },
            upsert=True,
        )


def query_expiring_domains_mongo(
    db: Any,
    days: int = 30,
    include_expired: bool = False,
    reference_time: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """
    Dynamically return all domains from MongoDB expiring within `days` days
    based on `expiration_date` (with live `days_remaining` calculation).
    """
    now_utc = reference_time or datetime.now(timezone.utc)
    if now_utc.tzinfo is None:
        now_utc = now_utc.replace(tzinfo=timezone.utc)

    cutoff = now_utc + timedelta(days=days)
    if include_expired:
        date_filter: Dict[str, Any] = {"$ne": None, "$lte": cutoff}
    else:
        date_filter = {"$gte": now_utc, "$lte": cutoff}

    cursor = db.domains.find(
        {"expiration_date": date_filter},
        {
            "_id": 0,
            "domain_name": 1,
            "tld": 1,
            "registrar": 1,
            "expiration_date": 1,
            "expiry_status": 1,
        },
    ).sort("expiration_date", ASCENDING)

    results: List[Dict[str, Any]] = []
    for doc in cursor:
        exp_dt = doc.get("expiration_date")
        if exp_dt is not None:
            exp_utc = exp_dt if exp_dt.tzinfo else exp_dt.replace(tzinfo=timezone.utc)
            doc["days_remaining"] = (exp_utc - now_utc).days
        else:
            doc["days_remaining"] = None
        results.append(doc)
    return results

-- NexTLD MySQL Database Schema

CREATE TABLE IF NOT EXISTS schema_migrations (
    id INT AUTO_INCREMENT PRIMARY KEY,
    version VARCHAR(64) NOT NULL,
    description VARCHAR(255) NOT NULL,
    applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_migrations_version (version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS tlds (
    id INT AUTO_INCREMENT PRIMARY KEY,
    tld_name VARCHAR(63) NOT NULL,
    rdap_server VARCHAR(512) NULL,
    rdap_supported TINYINT(1) NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_tlds_name (tld_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS discovery_sources (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(120) NOT NULL,
    source_type VARCHAR(64) NOT NULL,
    description TEXT NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    last_collected_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_discovery_sources_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS domains (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    domain_name VARCHAR(255) NOT NULL,
    tld_id INT NULL,
    registrar VARCHAR(255) NULL,
    registration_date DATETIME NULL,
    expiration_date DATETIME NULL,
    last_updated_date DATETIME NULL,
    days_remaining INT NULL,
    expiry_status VARCHAR(32) NOT NULL DEFAULT 'unknown',
    rdap_status VARCHAR(32) NOT NULL DEFAULT 'pending',
    overall_risk VARCHAR(32) NOT NULL DEFAULT 'informational',
    risk_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    last_checked_at DATETIME NULL,
    next_check_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_domains_name (domain_name),
    KEY idx_domains_expiration_date (expiration_date),
    KEY idx_domains_expiry_status (expiry_status),
    KEY idx_domains_rdap_status (rdap_status),
    KEY idx_domains_risk (overall_risk),
    KEY idx_domains_next_check (next_check_at),
    KEY idx_domains_tld_id (tld_id),
    CONSTRAINT fk_domains_tld FOREIGN KEY (tld_id) REFERENCES tlds(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS domain_sources (
    domain_id BIGINT NOT NULL,
    source_id INT NOT NULL,
    discovered_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (domain_id, source_id),
    CONSTRAINT fk_domain_sources_domain FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE,
    CONSTRAINT fk_domain_sources_source FOREIGN KEY (source_id) REFERENCES discovery_sources(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS domain_nameservers (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    domain_id BIGINT NOT NULL,
    nameserver VARCHAR(255) NOT NULL,
    UNIQUE KEY uq_domain_nameserver (domain_id, nameserver),
    CONSTRAINT fk_nameservers_domain FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS domain_statuses (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    domain_id BIGINT NOT NULL,
    status_value VARCHAR(120) NOT NULL,
    UNIQUE KEY uq_domain_status (domain_id, status_value),
    CONSTRAINT fk_statuses_domain FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS rdap_records (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    domain_id BIGINT NOT NULL,
    rdap_server VARCHAR(512) NULL,
    http_status INT NULL,
    raw_json LONGTEXT NULL,
    lookup_success TINYINT(1) NOT NULL DEFAULT 0,
    error_type VARCHAR(64) NULL,
    error_message TEXT NULL,
    checked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_rdap_records_domain_checked (domain_id, checked_at),
    CONSTRAINT fk_rdap_records_domain FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS dns_records (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    domain_id BIGINT NOT NULL,
    record_type VARCHAR(16) NOT NULL,
    record_value TEXT NOT NULL,
    ttl INT NULL,
    priority INT NULL,
    observed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_dns_records_domain_type (domain_id, record_type, observed_at),
    CONSTRAINT fk_dns_records_domain FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS dnssec_results (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    domain_id BIGINT NOT NULL,
    dnssec_enabled TINYINT(1) NOT NULL DEFAULT 0,
    has_dnskey TINYINT(1) NOT NULL DEFAULT 0,
    has_ds TINYINT(1) NOT NULL DEFAULT 0,
    has_rrsig TINYINT(1) NOT NULL DEFAULT 0,
    validation_status VARCHAR(64) NOT NULL DEFAULT 'unknown',
    algorithms TEXT NULL,
    axfr_status VARCHAR(64) NOT NULL DEFAULT 'not_tested',
    details_json LONGTEXT NULL,
    checked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_dnssec_domain_checked (domain_id, checked_at),
    CONSTRAINT fk_dnssec_domain FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_security (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    domain_id BIGINT NOT NULL,
    spf_present TINYINT(1) NOT NULL DEFAULT 0,
    spf_record TEXT NULL,
    spf_all_mechanism VARCHAR(16) NULL,
    spf_lookup_count INT NOT NULL DEFAULT 0,
    dmarc_present TINYINT(1) NOT NULL DEFAULT 0,
    dmarc_record TEXT NULL,
    dmarc_policy VARCHAR(32) NULL,
    mta_sts_present TINYINT(1) NOT NULL DEFAULT 0,
    tls_rpt_present TINYINT(1) NOT NULL DEFAULT 0,
    posture_grade VARCHAR(32) NOT NULL DEFAULT 'unknown',
    details_json LONGTEXT NULL,
    checked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_email_sec_domain_checked (domain_id, checked_at),
    CONSTRAINT fk_email_sec_domain FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS dkim_selectors (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    domain_id BIGINT NOT NULL,
    selector VARCHAR(120) NOT NULL,
    key_type VARCHAR(32) NULL,
    key_bits INT NULL,
    is_valid TINYINT(1) NOT NULL DEFAULT 0,
    is_revoked TINYINT(1) NOT NULL DEFAULT 0,
    public_key_hash VARCHAR(128) NULL,
    raw_record TEXT NULL,
    checked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_dkim_domain_selector (domain_id, selector),
    CONSTRAINT fk_dkim_domain FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS tls_certificates (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    domain_id BIGINT NOT NULL,
    subject VARCHAR(512) NULL,
    issuer VARCHAR(512) NULL,
    common_name VARCHAR(255) NULL,
    san_json TEXT NULL,
    serial_number VARCHAR(128) NULL,
    key_algorithm VARCHAR(64) NULL,
    key_size INT NULL,
    signature_algorithm VARCHAR(128) NULL,
    not_before DATETIME NULL,
    not_after DATETIME NULL,
    days_remaining INT NULL,
    expiry_status VARCHAR(32) NOT NULL DEFAULT 'unknown',
    fingerprint_sha256 VARCHAR(128) NULL,
    hostname_match TINYINT(1) NULL,
    chain_valid TINYINT(1) NULL,
    checked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_tls_domain_checked (domain_id, checked_at),
    KEY idx_tls_not_after (not_after),
    CONSTRAINT fk_tls_domain FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS security_findings (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    finding_uid VARCHAR(64) NOT NULL,
    domain_id BIGINT NOT NULL,
    title VARCHAR(255) NOT NULL,
    category VARCHAR(64) NOT NULL,
    description TEXT NOT NULL,
    severity VARCHAR(32) NOT NULL,
    confidence VARCHAR(32) NOT NULL,
    verification_status VARCHAR(64) NOT NULL,
    risk_score DECIMAL(5,2) NOT NULL DEFAULT 0.00,
    potential_impact TEXT NULL,
    remediation TEXT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'open',
    first_detected_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_detected_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_finding_uid (finding_uid),
    KEY idx_findings_domain_sev (domain_id, severity),
    KEY idx_findings_status (status),
    CONSTRAINT fk_findings_domain FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS finding_evidence (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    finding_id BIGINT NOT NULL,
    evidence_type VARCHAR(64) NOT NULL,
    evidence_data LONGTEXT NOT NULL,
    collected_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_evidence_finding FOREIGN KEY (finding_id) REFERENCES security_findings(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS domain_history (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    domain_id BIGINT NOT NULL,
    field_name VARCHAR(64) NOT NULL,
    old_value TEXT NULL,
    new_value TEXT NULL,
    changed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_domain_history_domain_changed (domain_id, changed_at),
    CONSTRAINT fk_domain_history_domain FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS domain_changes (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    domain_id BIGINT NOT NULL,
    change_category VARCHAR(64) NOT NULL,
    previous_value LONGTEXT NULL,
    new_value LONGTEXT NULL,
    source VARCHAR(64) NOT NULL,
    is_suspicious TINYINT(1) NOT NULL DEFAULT 0,
    finding_id BIGINT NULL,
    first_observed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_observed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_domain_changes_domain (domain_id, first_observed_at),
    CONSTRAINT fk_domain_changes_domain FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS alerts (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    alert_key VARCHAR(128) NOT NULL,
    domain_id BIGINT NULL,
    alert_type VARCHAR(64) NOT NULL,
    severity VARCHAR(32) NOT NULL,
    title VARCHAR(255) NOT NULL,
    message TEXT NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'open',
    acknowledged_by VARCHAR(120) NULL,
    acknowledged_at DATETIME NULL,
    resolved_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_alert_key_open (alert_key, status),
    KEY idx_alerts_status (status, created_at),
    CONSTRAINT fk_alerts_domain FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS roles (
    id INT AUTO_INCREMENT PRIMARY KEY,
    role_name VARCHAR(64) NOT NULL,
    description VARCHAR(255) NULL,
    UNIQUE KEY uq_roles_name (role_name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(120) NOT NULL,
    email VARCHAR(255) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role_id INT NOT NULL,
    is_active TINYINT(1) NOT NULL DEFAULT 1,
    last_login_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_users_username (username),
    UNIQUE KEY uq_users_email (email),
    CONSTRAINT fk_users_role FOREIGN KEY (role_id) REFERENCES roles(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NULL,
    username VARCHAR(120) NULL,
    action VARCHAR(120) NOT NULL,
    target VARCHAR(255) NULL,
    ip_address VARCHAR(64) NULL,
    details TEXT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_audit_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scan_jobs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    job_name VARCHAR(120) NOT NULL,
    schedule_type VARCHAR(32) NOT NULL,
    target_scope VARCHAR(255) NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'queued',
    attempts INT NOT NULL DEFAULT 0,
    last_error TEXT NULL,
    scheduled_for DATETIME NULL,
    started_at DATETIME NULL,
    completed_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scan_history (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    scan_type VARCHAR(64) NOT NULL,
    source_name VARCHAR(120) NULL,
    domains_discovered INT NOT NULL DEFAULT 0,
    domains_checked INT NOT NULL DEFAULT 0,
    domains_succeeded INT NOT NULL DEFAULT 0,
    domains_failed INT NOT NULL DEFAULT 0,
    status VARCHAR(32) NOT NULL DEFAULT 'running',
    started_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    completed_at DATETIME NULL,
    notes TEXT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS error_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    module VARCHAR(120) NOT NULL,
    domain_name VARCHAR(255) NULL,
    error_type VARCHAR(64) NULL,
    message TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_error_logs_created (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS system_settings (
    id INT AUTO_INCREMENT PRIMARY KEY,
    setting_key VARCHAR(120) NOT NULL,
    setting_value TEXT NOT NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_system_settings_key (setting_key)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

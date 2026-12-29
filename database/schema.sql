-- NexTLD MySQL Database Schema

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
    last_checked_at DATETIME NULL,
    next_check_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_domains_name (domain_name),
    KEY idx_domains_expiration_date (expiration_date),
    KEY idx_domains_expiry_status (expiry_status),
    KEY idx_domains_rdap_status (rdap_status),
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

"""
SafeNet Windows Database Schema
Defines the SQLite tables, initial seeds, and version migrations.
"""

SCHEMA_VERSION = 1

CREATE_TABLES_SQL = """
-- 1. Device Configuration
CREATE TABLE IF NOT EXISTS device_config (
    device_id TEXT PRIMARY KEY,
    device_name TEXT NOT NULL,
    os_version TEXT NOT NULL,
    is_service_active INTEGER NOT NULL DEFAULT 1,
    is_lockdown_enabled INTEGER NOT NULL DEFAULT 1,
    enforce_safe_search INTEGER NOT NULL DEFAULT 1,
    upstream_dns_type TEXT NOT NULL DEFAULT 'CLOUDFLARE_FAMILY',
    custom_upstream_ip TEXT,
    recovery_passcode_hash TEXT,
    updated_at INTEGER NOT NULL
);

-- 2. Fine-grained Protection Policies
CREATE TABLE IF NOT EXISTS protection_policy (
    category TEXT PRIMARY KEY,
    is_enabled INTEGER NOT NULL DEFAULT 1,
    action TEXT NOT NULL DEFAULT 'BLOCK_SINKHOLE',
    description TEXT,
    rule_count INTEGER NOT NULL DEFAULT 0
);

-- 3. Domain Block Rules
CREATE TABLE IF NOT EXISTS domain_rule (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT UNIQUE NOT NULL,
    category TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'BUILTIN',
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_domain_rule_domain ON domain_rule (domain);
CREATE INDEX IF NOT EXISTS idx_domain_rule_category ON domain_rule (category);

-- 4. Allowlist
CREATE TABLE IF NOT EXISTS allowlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT UNIQUE NOT NULL,
    notes TEXT,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_allowlist_domain ON allowlist (domain);

-- 5. Blocklist Versions
CREATE TABLE IF NOT EXISTS blocklist_version (
    version_id TEXT PRIMARY KEY,
    source_url TEXT NOT NULL,
    sha256_hash TEXT NOT NULL,
    signature_valid INTEGER NOT NULL DEFAULT 1,
    domain_count INTEGER NOT NULL,
    installed_at INTEGER NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1
);

-- 6. Block Events
CREATE TABLE IF NOT EXISTS block_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp INTEGER NOT NULL,
    domain TEXT NOT NULL,
    category TEXT NOT NULL,
    action_taken TEXT NOT NULL,
    process_name TEXT,
    process_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_block_event_timestamp ON block_event (timestamp);
CREATE INDEX IF NOT EXISTS idx_block_event_domain ON block_event (domain);

-- 7. Policy Audit Trail
CREATE TABLE IF NOT EXISTS policy_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp INTEGER NOT NULL,
    action TEXT NOT NULL,
    details TEXT,
    user_account TEXT
);

-- 8. Service Health & Runtime Diagnostics
CREATE TABLE IF NOT EXISTS service_health (
    service_name TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'STARTING',
    last_heartbeat INTEGER NOT NULL,
    queries_processed INTEGER NOT NULL DEFAULT 0,
    queries_blocked INTEGER NOT NULL DEFAULT 0,
    active_adapter TEXT,
    wfp_rules_active INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
);

-- 9. Browser Policy Status
CREATE TABLE IF NOT EXISTS browser_policy (
    browser_name TEXT PRIMARY KEY,
    registry_key_path TEXT NOT NULL,
    is_installed INTEGER NOT NULL DEFAULT 0,
    is_incognito_disabled INTEGER NOT NULL DEFAULT 0,
    is_doh_disabled INTEGER NOT NULL DEFAULT 0,
    last_applied INTEGER NOT NULL DEFAULT 0
);

-- 10. Security Events
CREATE TABLE IF NOT EXISTS security_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp INTEGER NOT NULL,
    severity TEXT NOT NULL,
    event_type TEXT NOT NULL,
    description TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_security_event_timestamp ON security_event (timestamp);

-- 11. Download Scans (Defender Integration - Module 6)
CREATE TABLE IF NOT EXISTS download_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp INTEGER NOT NULL,
    file_path TEXT NOT NULL,
    file_name TEXT NOT NULL,
    file_hash_sha256 TEXT NOT NULL,
    scan_status TEXT NOT NULL,
    detection TEXT,
    action_taken TEXT NOT NULL DEFAULT 'ALLOWED'
);
CREATE INDEX IF NOT EXISTS idx_download_scans_hash ON download_scans (file_hash_sha256);

-- 12. Balanced DLP Events (Module 8)
CREATE TABLE IF NOT EXISTS dlp_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp INTEGER NOT NULL,
    app_name TEXT NOT NULL,
    destination_ip TEXT,
    transfer_size_bytes INTEGER NOT NULL,
    severity TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT
);
CREATE INDEX IF NOT EXISTS idx_dlp_events_timestamp ON dlp_events (timestamp);

-- 13. Personal Goals (5 user-defined goals)
CREATE TABLE IF NOT EXISTS personal_goals (
    slot INTEGER PRIMARY KEY,
    goal_text TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL DEFAULT 0
);

-- 14. Persistent Mind Reset Cooldown State
CREATE TABLE IF NOT EXISTS mind_reset_state (
    id INTEGER PRIMARY KEY,
    is_active INTEGER NOT NULL DEFAULT 0,
    wall_start_ms INTEGER NOT NULL DEFAULT 0,
    wall_deadline_ms INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);

-- 15. Application Preferences (Strict Lock Mode, Storm Mode, etc.)
CREATE TABLE IF NOT EXISTS app_preferences (
    pref_key TEXT PRIMARY KEY,
    pref_value TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL DEFAULT 0
);
"""

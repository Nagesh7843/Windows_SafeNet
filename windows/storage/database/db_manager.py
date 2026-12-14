import os
import sqlite3
import tempfile
import threading
import time
from pathlib import Path
from typing import List, Dict, Any, Optional

from .schema import CREATE_TABLES_SQL
from ...security.dns_engine.models import DomainCategory, BlockEvent, SecurityEvent


class DatabaseManager:
    """
    Thread-safe SQLite Database Manager for SafeNet Windows.
    Stores data in ProgramData (system-level) to resist casual user AppData deletion.
    """

    def __init__(self, db_path: Optional[str] = None):
        if db_path is None:
            candidates = []
            prog_data = os.environ.get("PROGRAMDATA")
            if prog_data:
                candidates.append(Path(prog_data) / "SafeNet" / "data")
            local_app = os.environ.get("LOCALAPPDATA")
            if local_app:
                candidates.append(Path(local_app) / "SafeNet" / "data")
            candidates.append(Path(tempfile.gettempdir()) / "SafeNet" / "data")

            data_dir = None
            for cand in candidates:
                try:
                    cand.mkdir(parents=True, exist_ok=True)
                    probe = cand / ".write_probe"
                    with open(probe, "w", encoding="utf-8") as f:
                        f.write("ok")
                    probe.unlink(missing_ok=True)
                    # Also ensure existing safenet.db (if present) is writable
                    db_candidate = cand / "safenet.db"
                    if db_candidate.exists() and not os.access(db_candidate, os.W_OK):
                        continue
                    test_conn = sqlite3.connect(str(db_candidate), timeout=2.0)
                    test_conn.execute("PRAGMA schema_version;")
                    test_conn.close()
                    data_dir = cand
                    break
                except Exception:
                    continue
            if data_dir is None:
                data_dir = Path(tempfile.gettempdir()) / "SafeNet" / "data"
                data_dir.mkdir(parents=True, exist_ok=True)
            self.db_path = str(data_dir / "safenet.db")
        else:
            p = Path(db_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            self.db_path = str(p)

        self._local = threading.local()
        self._init_db()

    def get_connection(self) -> sqlite3.Connection:
        if not hasattr(self._local, "conn") or self._local.conn is None:
            conn = sqlite3.connect(self.db_path, timeout=10.0)
            conn.row_factory = sqlite3.Row
            # Enable WAL mode for high concurrency
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            self._local.conn = conn
        return self._local.conn

    def _init_db(self) -> None:
        conn = self.get_connection()
        with conn:
            conn.executescript(CREATE_TABLES_SQL)

        # Seed singleton records if not present
        with conn:
            # 1. Device config
            cur = conn.execute("SELECT COUNT(*) FROM device_config WHERE device_id = 'default'")
            if cur.fetchone()[0] == 0:
                conn.execute("""
                    INSERT INTO device_config (
                        device_id, device_name, os_version, is_service_active,
                        is_lockdown_enabled, enforce_safe_search, upstream_dns_type,
                        updated_at
                    ) VALUES ('default', 'Windows-Client', 'Windows 11', 1, 1, 1, 'CLOUDFLARE_FAMILY', ?)
                """, (int(time.time() * 1000),))

            # 2. Protection policies
            cur = conn.execute("SELECT COUNT(*) FROM protection_policy")
            if cur.fetchone()[0] == 0:
                for cat in DomainCategory:
                    conn.execute("""
                        INSERT INTO protection_policy (category, is_enabled, action, description, rule_count)
                        VALUES (?, ?, 'BLOCK_SINKHOLE', ?, 0)
                    """, (cat.value, 1 if cat.default_enabled else 0, cat.title))

            # 3. Service health singleton
            cur = conn.execute("SELECT COUNT(*) FROM service_health WHERE service_name = 'SafeNetWindowsService'")
            if cur.fetchone()[0] == 0:
                conn.execute("""
                    INSERT INTO service_health (
                        service_name, status, last_heartbeat, queries_processed, queries_blocked
                    ) VALUES ('SafeNetWindowsService', 'PROTECTED', ?, 0, 0)
                """, (int(time.time() * 1000),))

    def record_block_event(self, event: BlockEvent) -> None:
        conn = self.get_connection()
        with conn:
            conn.execute("""
                INSERT INTO block_event (timestamp, domain, category, action_taken, process_name, process_id)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                event.timestamp,
                event.domain,
                event.category.value if isinstance(event.category, DomainCategory) else str(event.category),
                event.action_taken,
                event.process_name,
                event.process_id
            ))

    def get_recent_block_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        cur = conn.execute("""
            SELECT id, timestamp, domain, category, action_taken, process_name, process_id
            FROM block_event ORDER BY timestamp DESC LIMIT ?
        """, (limit,))
        return [dict(row) for row in cur.fetchall()]

    def record_security_event(self, event: SecurityEvent) -> None:
        conn = self.get_connection()
        with conn:
            conn.execute("""
                INSERT INTO security_event (timestamp, severity, event_type, description)
                VALUES (?, ?, ?, ?)
            """, (event.timestamp, event.severity, event.event_type, event.description))

    def get_recent_security_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        cur = conn.execute("""
            SELECT id, timestamp, severity, event_type, description
            FROM security_event ORDER BY timestamp DESC LIMIT ?
        """, (limit,))
        return [dict(row) for row in cur.fetchall()]

    def get_security_events_since(self, since_timestamp_ms: int) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        cur = conn.execute("""
            SELECT id, timestamp, severity, event_type, description
            FROM security_event WHERE timestamp >= ? ORDER BY timestamp ASC
        """, (since_timestamp_ms,))
        return [dict(row) for row in cur.fetchall()]

    def record_download_scan(
        self,
        file_path: str,
        file_name: str,
        file_hash_sha256: str,
        scan_status: str,
        detection: Optional[str] = None,
        action_taken: str = "ALLOWED"
    ) -> None:
        conn = self.get_connection()
        with conn:
            conn.execute("""
                INSERT INTO download_scans (
                    timestamp, file_path, file_name, file_hash_sha256, scan_status, detection, action_taken
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (int(time.time() * 1000), file_path, file_name, file_hash_sha256, scan_status, detection, action_taken))

    def get_recent_download_scans(self, limit: int = 50) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        cur = conn.execute("""
            SELECT id, timestamp, file_path, file_name, file_hash_sha256, scan_status, detection, action_taken
            FROM download_scans ORDER BY timestamp DESC LIMIT ?
        """, (limit,))
        return [dict(row) for row in cur.fetchall()]

    def record_dlp_event(
        self,
        app_name: str,
        destination_ip: Optional[str],
        transfer_size_bytes: int,
        severity: str,
        action: str,
        details: Optional[str] = None
    ) -> None:
        conn = self.get_connection()
        with conn:
            conn.execute("""
                INSERT INTO dlp_events (
                    timestamp, app_name, destination_ip, transfer_size_bytes, severity, action, details
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (int(time.time() * 1000), app_name, destination_ip, transfer_size_bytes, severity, action, details))

    def get_recent_dlp_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        cur = conn.execute("""
            SELECT id, timestamp, app_name, destination_ip, transfer_size_bytes, severity, action, details
            FROM dlp_events ORDER BY timestamp DESC LIMIT ?
        """, (limit,))
        return [dict(row) for row in cur.fetchall()]

    def update_service_health(
        self,
        status: str,
        queries_processed: int,
        queries_blocked: int,
        active_adapter: Optional[str] = None,
        wfp_rules_active: int = 1,
        last_error: Optional[str] = None
    ) -> None:
        conn = self.get_connection()
        with conn:
            conn.execute("""
                UPDATE service_health SET
                    status = ?,
                    last_heartbeat = ?,
                    queries_processed = ?,
                    queries_blocked = ?,
                    active_adapter = ?,
                    wfp_rules_active = ?,
                    last_error = ?
                WHERE service_name = 'SafeNetWindowsService'
            """, (
                status,
                int(time.time() * 1000),
                queries_processed,
                queries_blocked,
                active_adapter,
                wfp_rules_active,
                last_error
            ))

    def get_service_health(self) -> Dict[str, Any]:
        conn = self.get_connection()
        cur = conn.execute("""
            SELECT service_name, status, last_heartbeat, queries_processed, queries_blocked,
                   active_adapter, wfp_rules_active, last_error
            FROM service_health WHERE service_name = 'SafeNetWindowsService'
        """)
        row = cur.fetchone()
        return dict(row) if row else {}

    def get_policy_toggles(self) -> Dict[str, bool]:
        conn = self.get_connection()
        cur = conn.execute("SELECT category, is_enabled FROM protection_policy")
        return {row["category"]: bool(row["is_enabled"]) for row in cur.fetchall()}

    def set_policy_toggle(self, category: str, is_enabled: bool) -> None:
        conn = self.get_connection()
        with conn:
            conn.execute("""
                UPDATE protection_policy SET is_enabled = ? WHERE category = ?
            """, (1 if is_enabled else 0, category))

    def purge_event_history(self) -> None:
        conn = self.get_connection()
        with conn:
            conn.execute("DELETE FROM block_event")
            conn.execute("DELETE FROM security_event WHERE severity != 'CRITICAL'")
            conn.execute("DELETE FROM dlp_events WHERE severity != 'CRITICAL'")
            conn.execute("DELETE FROM download_scans WHERE scan_status = 'CLEAN'")

    def get_personal_goals(self) -> List[str]:
        conn = self.get_connection()
        slots = [""] * 5
        cur = conn.execute("SELECT slot, goal_text FROM personal_goals ORDER BY slot ASC")
        for row in cur.fetchall():
            idx = int(row["slot"])
            if 0 <= idx < 5:
                slots[idx] = row["goal_text"] or ""
        return slots

    def save_personal_goals(self, goals: List[str]) -> List[str]:
        normalized = [(goals[i].strip() if i < len(goals) and goals[i] else "") for i in range(5)]
        now = int(time.time() * 1000)
        conn = self.get_connection()
        with conn:
            for slot in range(5):
                conn.execute("""
                    INSERT INTO personal_goals (slot, goal_text, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(slot) DO UPDATE SET goal_text = excluded.goal_text, updated_at = excluded.updated_at
                """, (slot, normalized[slot], now))
        return normalized

    def get_passcode_hash(self) -> Optional[str]:
        conn = self.get_connection()
        cur = conn.execute("SELECT recovery_passcode_hash FROM device_config WHERE device_id = 'default'")
        row = cur.fetchone()
        if row and row["recovery_passcode_hash"]:
            return row["recovery_passcode_hash"]
        return None

    def set_passcode_hash(self, hash_with_salt: Optional[str]) -> None:
        now = int(time.time() * 1000)
        conn = self.get_connection()
        with conn:
            conn.execute("""
                UPDATE device_config SET recovery_passcode_hash = ?, updated_at = ? WHERE device_id = 'default'
            """, (hash_with_salt, now))

    def start_mind_reset(self, wall_now_ms: Optional[int] = None, duration_ms: int = 900_000) -> Dict[str, Any]:
        now = int(time.time() * 1000) if wall_now_ms is None else wall_now_ms
        existing = self.get_mind_reset_state()
        if existing.get("is_active") and existing.get("wall_deadline_ms", 0) > now:
            return existing
        deadline = now + duration_ms
        conn = self.get_connection()
        with conn:
            conn.execute("""
                INSERT INTO mind_reset_state (id, is_active, wall_start_ms, wall_deadline_ms, updated_at)
                VALUES (1, 1, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    is_active = 1,
                    wall_start_ms = excluded.wall_start_ms,
                    wall_deadline_ms = excluded.wall_deadline_ms,
                    updated_at = excluded.updated_at
            """, (now, deadline, now))
        return self.get_mind_reset_state()

    def get_mind_reset_state(self) -> Dict[str, Any]:
        conn = self.get_connection()
        cur = conn.execute("SELECT is_active, wall_start_ms, wall_deadline_ms, updated_at FROM mind_reset_state WHERE id = 1")
        row = cur.fetchone()
        if not row:
            return {"is_active": False, "wall_start_ms": 0, "wall_deadline_ms": 0, "updated_at": 0}
        return {
            "is_active": bool(row["is_active"]),
            "wall_start_ms": int(row["wall_start_ms"]),
            "wall_deadline_ms": int(row["wall_deadline_ms"]),
            "updated_at": int(row["updated_at"]),
        }

    def clear_mind_reset_state(self) -> None:
        now = int(time.time() * 1000)
        conn = self.get_connection()
        with conn:
            conn.execute("""
                UPDATE mind_reset_state SET is_active = 0, wall_start_ms = 0, wall_deadline_ms = 0, updated_at = ?
                WHERE id = 1
            """, (now,))

    def get_pref(self, key: str, default: str = "") -> str:
        conn = self.get_connection()
        cur = conn.execute("SELECT pref_value FROM app_preferences WHERE pref_key = ?", (key,))
        row = cur.fetchone()
        return str(row["pref_value"]) if row else default

    def set_pref(self, key: str, value: str) -> None:
        now = int(time.time() * 1000)
        conn = self.get_connection()
        with conn:
            conn.execute("""
                INSERT INTO app_preferences (pref_key, pref_value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(pref_key) DO UPDATE SET pref_value = excluded.pref_value, updated_at = excluded.updated_at
            """, (key, str(value), now))

    def get_allowlist_entries(self) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        cur = conn.execute("SELECT domain, notes, created_at FROM allowlist ORDER BY domain ASC")
        return [dict(row) for row in cur.fetchall()]

    def add_allowlist_domain(self, domain: str, notes: str = "User Exemption") -> None:
        clean = domain.strip().lower().lstrip("*.")
        if not clean:
            return
        now = int(time.time() * 1000)
        conn = self.get_connection()
        with conn:
            conn.execute("""
                INSERT INTO allowlist (domain, notes, created_at)
                VALUES (?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET notes = excluded.notes
            """, (clean, notes, now))

    def remove_allowlist_domain(self, domain: str) -> None:
        clean = domain.strip().lower().lstrip("*.")
        conn = self.get_connection()
        with conn:
            conn.execute("DELETE FROM allowlist WHERE domain = ?", (clean,))

    def get_custom_block_rules(self) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        cur = conn.execute(
            "SELECT domain, category, source, created_at FROM domain_rule WHERE source = 'USER' ORDER BY created_at DESC"
        )
        return [dict(row) for row in cur.fetchall()]

    def add_custom_block_rule(self, domain: str, category: str = "custom_blocked") -> None:
        clean = domain.strip().lower().lstrip("*.")
        if not clean:
            return
        now = int(time.time() * 1000)
        conn = self.get_connection()
        with conn:
            conn.execute("""
                INSERT INTO domain_rule (domain, category, source, created_at)
                VALUES (?, ?, 'USER', ?)
                ON CONFLICT(domain) DO UPDATE SET category = excluded.category, source = 'USER'
            """, (clean, category, now))

    def remove_custom_block_rule(self, domain: str) -> None:
        clean = domain.strip().lower().lstrip("*.")
        conn = self.get_connection()
        with conn:
            conn.execute("DELETE FROM domain_rule WHERE domain = ? AND source = 'USER'", (clean,))

import os
import tempfile
import pytest

from windows.storage.database import DatabaseManager
from windows.storage.encryption import DpapiHelper
from windows.security.dns_engine.models import BlockEvent, SecurityEvent, DomainCategory


@pytest.fixture
def temp_db():
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        temp_path = f.name
    db = DatabaseManager(temp_path)
    yield db
    try:
        os.remove(temp_path)
    except Exception:
        pass


def test_db_initial_seeds(temp_db):
    health = temp_db.get_service_health()
    assert health is not None
    assert health["service_name"] == "SafeNetWindowsService"
    assert health["status"] == "PROTECTED"

    toggles = temp_db.get_policy_toggles()
    assert "adult" in toggles
    assert toggles["adult"] is True
    assert "custom_allowed" in toggles
    assert toggles["custom_allowed"] is False


def test_record_and_retrieve_events(temp_db):
    event = BlockEvent(
        domain="badsite.com",
        category=DomainCategory.ADULT,
        action_taken="SINKHOLE_0.0.0.0",
        process_name="chrome.exe",
        process_id=1234
    )
    temp_db.record_block_event(event)

    events = temp_db.get_recent_block_events(10)
    assert len(events) == 1
    assert events[0]["domain"] == "badsite.com"
    assert events[0]["category"] == "adult"
    assert events[0]["process_name"] == "chrome.exe"

    sec_event = SecurityEvent(
        severity="WARNING",
        event_type="UNAUTHORIZED_DNS",
        description="Blocked raw socket DNS probe"
    )
    temp_db.record_security_event(sec_event)

    sec_events = temp_db.get_recent_security_events(10)
    assert len(sec_events) == 1
    assert sec_events[0]["severity"] == "WARNING"


def test_download_and_dlp_recording(temp_db):
    temp_db.record_download_scan(
        file_path="C:\\Users\\User\\Downloads\\sample.exe",
        file_name="sample.exe",
        file_hash_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        scan_status="CLEAN",
        action_taken="ALLOWED"
    )
    scans = temp_db.get_recent_download_scans(5)
    assert len(scans) == 1
    assert scans[0]["file_name"] == "sample.exe"

    temp_db.record_dlp_event(
        app_name="unknown_uploader.exe",
        destination_ip="198.51.100.22",
        transfer_size_bytes=52428800,
        severity="HIGH",
        action="ALERT",
        details="Large outbound transfer of confidential documents"
    )
    dlp_list = temp_db.get_recent_dlp_events(5)
    assert len(dlp_list) == 1
    assert dlp_list[0]["app_name"] == "unknown_uploader.exe"


def test_dpapi_encryption():
    secret = "SafeNet_Secret_Config_2026!#"
    encrypted = DpapiHelper.encrypt(secret)
    assert encrypted != secret
    assert len(encrypted) > 10

    decrypted = DpapiHelper.decrypt(encrypted)
    assert decrypted == secret


def test_passcode_hash_and_verification():
    passcode = "SafeNetAdminPasscode99@"
    hash_str = DpapiHelper.hash_passcode(passcode)
    assert ":" in hash_str

    assert DpapiHelper.verify_passcode(passcode, hash_str) is True
    assert DpapiHelper.verify_passcode("WrongPasscode!", hash_str) is False


def test_personal_goals_passcode_and_mind_reset_persistence(temp_db):
    assert temp_db.get_personal_goals() == ["", "", "", "", ""]
    saved = temp_db.save_personal_goals(["Study 2 hours", "Workout", "Sleep by 10pm"])
    assert saved == ["Study 2 hours", "Workout", "Sleep by 10pm", "", ""]
    assert temp_db.get_personal_goals() == saved

    assert temp_db.get_passcode_hash() is None
    hashed = DpapiHelper.hash_passcode("123456")
    temp_db.set_passcode_hash(hashed)
    assert temp_db.get_passcode_hash() == hashed

    state = temp_db.start_mind_reset(wall_now_ms=1_700_000_000_000, duration_ms=900_000)
    assert state["is_active"] is True
    assert state["wall_deadline_ms"] == 1_700_000_900_000
    reloaded = temp_db.get_mind_reset_state()
    assert reloaded["is_active"] is True
    assert reloaded["wall_deadline_ms"] == 1_700_000_900_000
    temp_db.clear_mind_reset_state()
    assert temp_db.get_mind_reset_state()["is_active"] is False

    temp_db.set_pref("storm_mode_window", "22–07")
    assert temp_db.get_pref("storm_mode_window") == "22–07"
    temp_db.add_allowlist_domain("coursera.org", "Education")
    assert any(e["domain"] == "coursera.org" for e in temp_db.get_allowlist_entries())
    temp_db.remove_allowlist_domain("coursera.org")
    assert not any(e["domain"] == "coursera.org" for e in temp_db.get_allowlist_entries())
    temp_db.add_custom_block_rule("example-bad.test")
    assert any(e["domain"] == "example-bad.test" for e in temp_db.get_custom_block_rules())
    temp_db.remove_custom_block_rule("example-bad.test")
    assert not any(e["domain"] == "example-bad.test" for e in temp_db.get_custom_block_rules())

import os
import tempfile
import threading
import time
import pytest

from windows.services.protection_service import SafeNetProtectionService
from windows.desktop.ipc_client import SafeNetIpcClient


TEST_PIPE_NAME = r"\\.\pipe\SafeNetTestPipe"


@pytest.fixture(scope="module")
def running_service():
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        temp_db_path = f.name

    service = SafeNetProtectionService(db_path=temp_db_path, dns_port=5356, pipe_name=TEST_PIPE_NAME)
    service.start()

    # Wait briefly for pipe to bind
    time.sleep(0.3)

    yield service

    service.stop()
    try:
        os.remove(temp_db_path)
    except Exception:
        pass


def test_ipc_ping_and_status(running_service):
    client = SafeNetIpcClient(pipe_name=TEST_PIPE_NAME)

    # 1. Ping
    assert client.is_service_online() is True

    # 2. Status
    status = client.get_status()
    assert status is not None
    assert status["status"] == "OK"
    assert status["health"]["status"] == "PROTECTED"
    assert "policies" in status
    assert status["policies"]["adult"] is True


def test_ipc_toggle_category(running_service):
    client = SafeNetIpcClient(pipe_name=TEST_PIPE_NAME)

    # Disable gambling
    res = client.toggle_category("gambling", False)
    assert res is not None
    assert res["status"] == "OK"
    assert res["enabled"] is False

    # Check status
    status = client.get_status()
    assert status["policies"]["gambling"] is False

    # Re-enable gambling
    res2 = client.toggle_category("gambling", True)
    assert res2["status"] == "OK"
    assert res2["enabled"] is True


def test_ipc_get_events_and_purge(running_service):
    client = SafeNetIpcClient(pipe_name=TEST_PIPE_NAME)

    # Get block events
    events_res = client.get_block_events(10)
    assert events_res is not None
    assert events_res["status"] == "OK"

    # Purge
    purge_res = client.purge_event_history()
    assert purge_res is not None
    assert purge_res["status"] == "OK"


def test_ipc_custom_rules_and_test_blocker(running_service):
    client = SafeNetIpcClient(pipe_name=TEST_PIPE_NAME)

    add_b = client.add_custom_block("distraction-site.test")
    assert add_b and add_b["status"] == "OK"

    rem_b = client.remove_custom_block("distraction-site.test")
    assert rem_b and rem_b["status"] == "OK"

    ss_res = client.set_safesearch(True)
    assert ss_res and ss_res["safesearch_enforced"] is True

    probe = client.test_blocker()
    assert probe and probe["status"] == "OK"
    assert probe["adult_action"] == "BLOCK_SINKHOLE"

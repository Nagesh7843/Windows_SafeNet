import json
import logging
import time
from typing import Dict, Any, Optional

import win32file
import win32pipe
import pywintypes

PIPE_NAME = r"\\.\pipe\SafeNetSecurityPipe"


class SafeNetIpcClient:
    """
    Client connecting to the SafeNet Background Service Named Pipe.
    Includes automatic retry and WaitNamedPipe support.
    """

    def __init__(self, pipe_name: str = PIPE_NAME):
        self.pipe_name = pipe_name
        self._logger = logging.getLogger("SafeNet.IpcClient")

    def send_request(self, payload: Dict[str, Any], max_retries: int = 5, retry_delay: float = 0.05) -> Optional[Dict[str, Any]]:
        req_data = json.dumps(payload).encode("utf-8")

        for attempt in range(max_retries):
            pipe_handle = None
            try:
                # Wait for pipe instance if available
                try:
                    win32pipe.WaitNamedPipe(self.pipe_name, 500)
                except Exception:
                    pass

                pipe_handle = win32file.CreateFile(
                    self.pipe_name,
                    win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                    0,
                    None,
                    win32file.OPEN_EXISTING,
                    0,
                    None
                )

                # Set read mode to message
                try:
                    win32pipe.SetNamedPipeHandleState(
                        pipe_handle,
                        win32pipe.PIPE_READMODE_MESSAGE,
                        None,
                        None
                    )
                except Exception:
                    pass

                # Write request
                win32file.WriteFile(pipe_handle, req_data)

                # Read response
                hr, resp_data = win32file.ReadFile(pipe_handle, 65536)
                if resp_data:
                    return json.loads(resp_data.decode("utf-8"))

            except pywintypes.error as e:
                # ERROR_PIPE_BUSY (231) or ERROR_FILE_NOT_FOUND (2)
                time.sleep(retry_delay)
            except Exception as e:
                self._logger.debug(f"IPC Send failed: {e}")
                time.sleep(retry_delay)
            finally:
                if pipe_handle is not None:
                    try:
                        win32file.CloseHandle(pipe_handle)
                    except Exception:
                        pass

        return None

    def is_service_online(self) -> bool:
        resp = self.send_request({"action": "PING"})
        return resp is not None and resp.get("status") == "PONG"

    def get_status(self) -> Optional[Dict[str, Any]]:
        return self.send_request({"action": "GET_STATUS"})

    def toggle_category(self, category: str, enabled: bool) -> Optional[Dict[str, Any]]:
        return self.send_request({
            "action": "TOGGLE_CATEGORY",
            "category": category,
            "enabled": enabled
        })

    def get_block_events(self, limit: int = 50) -> Optional[Dict[str, Any]]:
        return self.send_request({"action": "GET_BLOCK_EVENTS", "limit": limit})

    def purge_event_history(self) -> Optional[Dict[str, Any]]:
        return self.send_request({"action": "PURGE_EVENTS"})

    def add_custom_block(self, domain: str) -> Optional[Dict[str, Any]]:
        return self.send_request({"action": "ADD_CUSTOM_BLOCK", "domain": domain})

    def remove_custom_block(self, domain: str) -> Optional[Dict[str, Any]]:
        return self.send_request({"action": "REMOVE_CUSTOM_BLOCK", "domain": domain})

    def add_allowlist(self, domain: str) -> Optional[Dict[str, Any]]:
        return self.send_request({"action": "ADD_ALLOWLIST", "domain": domain})

    def remove_allowlist(self, domain: str) -> Optional[Dict[str, Any]]:
        return self.send_request({"action": "REMOVE_ALLOWLIST", "domain": domain})

    def set_safesearch(self, enabled: bool) -> Optional[Dict[str, Any]]:
        return self.send_request({"action": "SET_SAFESEARCH", "enabled": enabled})

    def set_upstream_dns(self, provider_idx: int) -> Optional[Dict[str, Any]]:
        return self.send_request({"action": "SET_UPSTREAM_DNS", "provider_idx": provider_idx})

    def test_blocker(self) -> Optional[Dict[str, Any]]:
        return self.send_request({"action": "TEST_BLOCKER"})

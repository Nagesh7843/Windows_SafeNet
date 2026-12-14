import json
import logging
import threading
import time
from typing import Callable, Dict, Any, Optional

import win32pipe
import win32file
import win32security
import pywintypes

DEFAULT_PIPE_NAME = r"\\.\pipe\SafeNetSecurityPipe"
BUFFER_SIZE = 65536


def _create_ipc_security_attributes():
    """
    Allows non-elevated Authenticated Users (SafeNet Desktop UI) to communicate
    with an elevated (Administrator/SYSTEM) SafeNet Background Service via Named Pipe.
    """
    try:
        sd = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            "D:(A;;GRGW;;;AU)(A;;GA;;;SY)(A;;GA;;;BA)",
            win32security.SDDL_REVISION_1
        )
        sa = win32security.SECURITY_ATTRIBUTES()
        sa.SECURITY_DESCRIPTOR = sd
        sa.bInheritHandle = False
        return sa
    except Exception:
        return None


class NamedPipeServer:
    """
    Windows Named Pipe IPC server for authenticated communication
    between the SafeNet Background Service and SafeNet Desktop UI.
    """

    def __init__(self, request_handler: Callable[[Dict[str, Any]], Dict[str, Any]], pipe_name: str = DEFAULT_PIPE_NAME):
        self.request_handler = request_handler
        self.pipe_name = pipe_name
        self._running = False
        self._listener_thread: Optional[threading.Thread] = None
        self._logger = logging.getLogger("SafeNet.IpcServer")
        self._security_attrs = _create_ipc_security_attributes()

    def start(self) -> None:
        self._running = True
        self._listener_thread = threading.Thread(target=self._server_loop, daemon=True, name="SafeNet-IpcListener")
        self._listener_thread.start()

    def stop(self) -> None:
        self._running = False

    def _server_loop(self) -> None:
        while self._running:
            pipe_handle = None
            try:
                pipe_handle = win32pipe.CreateNamedPipe(
                    self.pipe_name,
                    win32pipe.PIPE_ACCESS_DUPLEX,
                    win32pipe.PIPE_TYPE_MESSAGE | win32pipe.PIPE_READMODE_MESSAGE | win32pipe.PIPE_WAIT,
                    win32pipe.PIPE_UNLIMITED_INSTANCES,
                    BUFFER_SIZE,
                    BUFFER_SIZE,
                    0,
                    self._security_attrs
                )

                win32pipe.ConnectNamedPipe(pipe_handle, None)

                hr, data = win32file.ReadFile(pipe_handle, BUFFER_SIZE)
                if data:
                    req_text = data.decode("utf-8")
                    try:
                        req_json = json.loads(req_text)
                    except Exception:
                        req_json = {"action": "UNKNOWN", "raw": req_text}

                    try:
                        response_json = self.request_handler(req_json)
                    except Exception as e:
                        response_json = {"status": "ERROR", "message": str(e)}

                    resp_bytes = json.dumps(response_json).encode("utf-8")
                    win32file.WriteFile(pipe_handle, resp_bytes)
                    win32file.FlushFileBuffers(pipe_handle)

            except pywintypes.error:
                pass
            except Exception as e:
                self._logger.debug(f"IPC Error: {e}")
            finally:
                if pipe_handle is not None:
                    try:
                        win32pipe.DisconnectNamedPipe(pipe_handle)
                        win32file.CloseHandle(pipe_handle)
                    except Exception:
                        pass
                time.sleep(0.01)

"""
SafeNet Windows Entrypoint.
- Default (no flags): launches the SafeNet desktop app without admin rights.
- `--service`: runs a single-instance SafeNet Background Protection Service (no GUI window).
- `--install-boot`: registers silent background boot protection and removes GUI login autostart.
"""

import argparse
import sys


def _acquire_single_instance_mutex(name: str):
    """Acquire a named Windows mutex; returns (handle, already_running)."""
    try:
        import win32event
        import win32api
        import winerror
        handle = win32event.CreateMutex(None, False, name)
        already = (win32api.GetLastError() == winerror.ERROR_ALREADY_EXISTS)
        return handle, already
    except Exception:
        return None, False


def main() -> int:
    parser = argparse.ArgumentParser(description="SafeNet Windows Security Application")
    parser.add_argument(
        "--service",
        action="store_true",
        help="Run the background DNS filtering and protection service"
    )
    parser.add_argument(
        "--install-boot",
        action="store_true",
        help="Register silent background protection to start automatically on Windows boot"
    )
    parser.add_argument(
        "--no-network",
        action="store_true",
        help="Service mode without modifying Windows adapter DNS or firewall rules"
    )
    args, unknown = parser.parse_known_args()

    if args.install_boot:
        from windows.services.autostart_manager import AutostartManager
        mgr = AutostartManager()
        mgr.install_service_autostart()
        mgr.remove_desktop_ui_autostart()
        if not args.service:
            return 0

    if args.service:
        _svc_mutex, already = _acquire_single_instance_mutex("Global\\SafeNetProtectionServiceMutex")
        if already:
            return 0
        from windows.services.protection_service import SafeNetProtectionService
        service = SafeNetProtectionService(manage_network_adapters=not args.no_network)
        service.run_forever()
        return 0

    _ui_mutex, _ = _acquire_single_instance_mutex("Local\\SafeNetDesktopUiMutex")
    from windows.desktop.main_window import run_app
    sys.argv = [sys.argv[0]] + unknown
    return run_app()


if __name__ == "__main__":
    sys.exit(main())

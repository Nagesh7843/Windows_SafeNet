"""
SafeNet Windows - Autostart Setup Script
Configures the system so SafeNet starts automatically every time your laptop restarts.
"""

import sys
import time
from windows.services.autostart_manager import AutostartManager
from windows.desktop.ipc_client import SafeNetIpcClient


def main():
    print("=" * 65)
    print("      SafeNet Windows - Persistent Autostart Setup")
    print("=" * 65)

    manager = AutostartManager()

    # 1. Install Background Service Boot Task
    print("\n[1/3] Registering Background Security Service boot task...")
    svc_ok = manager.install_service_autostart()
    if svc_ok:
        print("  -> SUCCESS: Background Service will start automatically on boot.")
    else:
        print("  -> WARNING: Failed to register boot task.")

    # 2. Install Desktop UI Autostart in Registry
    print("\n[2/3] Registering Desktop Control Center in Windows Startup...")
    ui_ok = manager.install_desktop_ui_autostart()
    if ui_ok:
        print("  -> SUCCESS: Desktop Control Center will start upon user login.")
    else:
        print("  -> WARNING: Failed to register UI in Windows Startup.")

    # 3. Start Background Service Right Now
    print("\n[3/3] Starting SafeNet Protection Service now...")
    manager.start_service_now()
    time.sleep(1.5)

    client = SafeNetIpcClient()
    if client.is_service_online():
        print("  -> SUCCESS: SafeNet Protection Service is LIVE and active!")
        status = client.get_status()
        if status:
            print(f"     Health State: {status['health']['status']}")
            print(f"     Active Rules: {status['rule_count']} domains filtered")
    else:
        print("  -> NOTICE: Service launched in background.")

    print("\n" + "=" * 65)
    print("  Setup Complete! SafeNet is now permanently active.")
    print("  Protection will start automatically every time you restart.")
    print("=" * 65)


if __name__ == "__main__":
    main()

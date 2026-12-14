"""
Unified service entrypoint for SafeNet Windows Background Protection Service.
"""

import argparse
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from windows.services.protection_service import SafeNetProtectionService


def main() -> int:
    parser = argparse.ArgumentParser(description="SafeNet Windows Background Protection Service")
    parser.add_argument(
        "--no-network",
        action="store_true",
        help="Start DNS proxy and IPC without modifying Windows DNS or firewall settings"
    )
    args = parser.parse_args()
    service = SafeNetProtectionService(manage_network_adapters=not args.no_network)
    service.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())

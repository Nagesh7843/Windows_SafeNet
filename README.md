# SafeNet Windows — Multi-Platform Security System

SafeNet Windows provides endpoint security, adult-content protection, encrypted DNS filtering, habit recovery tools, and balanced data loss prevention for Windows 10/11.

---

## Architecture Overview

- **Layer 1: Desktop UI (`windows/desktop/`):** PySide6 (Qt6) Apple Liquid Glass interface (`run.py`), launching cleanly without administrator privileges and without modifying DNS/firewall settings on startup.
- **Layer 2: Core Recovery & Habit Engine (`windows/core/`):** 100 daily motivational quotes, single-line horizontally scrollable protection streak heatmap, 5 personal goals, and the 15-minute Mind Reset & Guided Meditation in Permanent Protection Mode.
- **Layer 3: DNS & Network Safety (`windows/security/`):** Concurrent DoH/Family DNS resolver, Reverse Domain Radix Trie, SafeSearch enforcement, physical-adapter-only configurator, pre-flight loopback health probe, automatic DNS backup & rollback, and targeted firewall rules that keep LAN/DHCP and internet connectivity intact.
- **Layer 4: Background Service & Storage (`windows/services/`, `windows/storage/`, `service/`, `installer/`):** Persistent Windows Named Pipe IPC service (`service/run_service.py`), 14-table SQLite database, and Windows DPAPI passcode protection.

---

## Project Structure

```
d:/safe_pc_app/
├── run.py                               # Desktop GUI launcher (no admin required)
├── requirements.txt                     # Python dependencies
├── setup_autostart.py                   # Autostart registration script
├── installer/
│   └── setup_autostart.py               # Installer/autostart entrypoint wrapper
├── service/
│   └── run_service.py                   # Background service entrypoint (--no-network supported)
├── shared/                              # Shared seed rules, schemas, and test vectors
├── windows/
│   ├── core/                            # Daily quotes, streak heatmap, Mind Reset & TTS
│   ├── desktop/                         # Liquid Glass PySide6 GUI & views
│   ├── security/                        # DNS proxy, DoH resolver, adapter & WFP managers
│   ├── services/                        # Protection service, IPC server, health & autostart
│   └── storage/                         # 14-table SQLite database & DPAPI helpers
└── tests/                               # Unit & GUI test suite
```

---

## Quickstart

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run Test Suite
```bash
python -m pytest tests/ -v
```

### 3. Launch Desktop App (Safe Mode, No Admin Required)
```bash
python run.py
```

### 4. Run Background Service (Safe Mode Without Modifying Host DNS)
```bash
python service/run_service.py --no-network
```

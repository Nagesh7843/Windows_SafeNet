import logging
import os
import subprocess
import sys
import winreg
from pathlib import Path
from typing import Dict, Any

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


class AutostartManager:
    """
    Manages persistent autostart configuration for SafeNet Windows:
    1. Background Security Service: System startup (ONSTART) elevated task / Windows Service.
    2. Desktop Control Center: User login (ONLOGON) system tray autostart.
    """

    SERVICE_TASK_NAME = "SafeNetProtectionService"
    REGISTRY_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
    APP_NAME = "SafeNetSecurity"

    def __init__(self, workspace_dir: str = None):
        self.workspace_dir = workspace_dir or str(Path(__file__).resolve().parent.parent.parent)
        self.pythonw_exe = sys.executable.replace("python.exe", "pythonw.exe")
        self._logger = logging.getLogger("SafeNet.Autostart")

    def install_service_autostart(self) -> bool:
        """
        Registers a battery-safe, elevated background startup task in Windows Task Scheduler
        running on BOTH Windows Startup (ONSTART) and User Logon (ONLOGON) with zero window popup.
        """
        if getattr(sys, "frozen", False):
            import shutil
            prog_dir = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "SafeNet"
            try:
                prog_dir.mkdir(parents=True, exist_ok=True)
                svc_exe = prog_dir / "SafeNetService.exe"
                shutil.copy2(sys.executable, svc_exe)
                exe_to_run = str(svc_exe)
            except Exception:
                exe_to_run = str(sys.executable)
            action_ps = f"New-ScheduledTaskAction -Execute '{exe_to_run}' -Argument '--service' -WorkingDirectory '{Path(exe_to_run).parent}'"
            task_tr = f'"{exe_to_run}" --service'
        else:
            runner_vbs = Path(self.workspace_dir) / "windows" / "services" / "run_service.vbs"
            self._create_vbs_runner(runner_vbs)
            action_ps = f"New-ScheduledTaskAction -Execute 'wscript.exe' -Argument '\"{runner_vbs}\"'"
            task_tr = f'wscript.exe "{runner_vbs}"'

        ps_register = (
            f"$action = {action_ps}; "
            "$t1 = New-ScheduledTaskTrigger -AtStartup; "
            "$t2 = New-ScheduledTaskTrigger -AtLogOn; "
            "$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest; "
            "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
            "-ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew "
            "-RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable; "
            f"Register-ScheduledTask -TaskName '{self.SERVICE_TASK_NAME}' -Action $action -Trigger @($t1,$t2) -Principal $principal -Settings $settings -Force | Out-Null"
        )

        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_register],
                capture_output=True, text=True, timeout=15, creationflags=CREATE_NO_WINDOW
            )
            if res.returncode == 0:
                self._logger.info("Successfully registered SafeNet battery-safe boot/logon background task.")
                return True
            self._logger.warning(f"Register-ScheduledTask warning: {res.stderr.strip()}")
        except Exception as e:
            self._logger.error(f"Error registering scheduled task via PowerShell: {e}")

        # Fallback to schtasks
        cmd = [
            "schtasks", "/Create",
            "/TN", self.SERVICE_TASK_NAME,
            "/TR", task_tr,
            "/SC", "ONSTART",
            "/RU", "SYSTEM",
            "/RL", "HIGHEST",
            "/F"
        ]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=10, creationflags=CREATE_NO_WINDOW)
            if res.returncode == 0:
                return True
            return self._install_fallback_task(task_tr)
        except Exception:
            return False

    def _create_vbs_runner(self, vbs_path: Path) -> None:
        """
        Creates a silent VBS launcher that runs pythonw.exe without any flash or console window.
        """
        content = f'''Set WshShell = CreateObject("WScript.Shell")
WshShell.CurrentDirectory = "{self.workspace_dir}"
WshShell.Run """{self.pythonw_exe}"" -m windows.services.protection_service", 0, False
'''
        vbs_path.parent.mkdir(parents=True, exist_ok=True)
        with open(vbs_path, "w", encoding="utf-8") as f:
            f.write(content)

    def _install_fallback_task(self, task_tr: str) -> bool:
        """
        Fallback scheduled task running at user logon with highest privileges.
        """
        cmd = [
            "schtasks", "/Create",
            "/TN", self.SERVICE_TASK_NAME,
            "/TR", task_tr,
            "/SC", "ONLOGON",
            "/RL", "HIGHEST",
            "/F"
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10, creationflags=CREATE_NO_WINDOW)
        return res.returncode == 0

    def install_desktop_ui_autostart(self) -> bool:
        """
        Registers SafeNet Desktop in HKCU Run key to launch on user login (no admin required).
        """
        if getattr(sys, "frozen", False):
            run_cmd = f'"{sys.executable}"'
        else:
            desktop_vbs = Path(self.workspace_dir) / "windows" / "desktop" / "run_desktop.vbs"
            content = f'''Set WshShell = CreateObject("WScript.Shell")
WshShell.CurrentDirectory = "{self.workspace_dir}"
WshShell.Run """{self.pythonw_exe}"" run.py", 0, False
'''
            desktop_vbs.parent.mkdir(parents=True, exist_ok=True)
            with open(desktop_vbs, "w", encoding="utf-8") as f:
                f.write(content)
            run_cmd = f'wscript.exe "{desktop_vbs}"'

        try:
            key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                self.REGISTRY_RUN_KEY,
                0,
                winreg.KEY_SET_VALUE
            )
            winreg.SetValueEx(
                key,
                self.APP_NAME,
                0,
                winreg.REG_SZ,
                run_cmd
            )
            winreg.CloseKey(key)
            self._logger.info("Registered SafeNet Desktop GUI in HKCU Run registry")
            return True
        except Exception as e:
            self._logger.error(f"Failed to register Desktop autostart in registry: {e}")
            return False

    def remove_desktop_ui_autostart(self) -> bool:
        """Removes only the GUI startup registry entry without touching background boot protection."""
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.REGISTRY_RUN_KEY, 0, winreg.KEY_SET_VALUE)
            winreg.DeleteValue(key, self.APP_NAME)
            winreg.CloseKey(key)
        except Exception:
            pass
        return True

    def uninstall_all_autostart(self) -> bool:
        """
        Removes scheduled tasks and registry autostart keys.
        """
        # 1. Delete Task
        subprocess.run(["schtasks", "/Delete", "/TN", self.SERVICE_TASK_NAME, "/F"], capture_output=True, creationflags=CREATE_NO_WINDOW)

        # 2. Delete Registry Key
        self.remove_desktop_ui_autostart()
        return True

    def check_autostart_status(self) -> Dict[str, bool]:
        """
        Checks whether the background service task and UI registry run key are installed.
        """
        service_installed = False
        res = subprocess.run(["schtasks", "/Query", "/TN", self.SERVICE_TASK_NAME], capture_output=True, text=True, creationflags=CREATE_NO_WINDOW)
        if res.returncode == 0:
            service_installed = True

        ui_installed = False
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.REGISTRY_RUN_KEY, 0, winreg.KEY_READ)
            val, _ = winreg.QueryValueEx(key, self.APP_NAME)
            ui_installed = bool(val)
            winreg.CloseKey(key)
        except Exception:
            ui_installed = False

        return {
            "service_boot_task": service_installed,
            "desktop_ui_run_key": ui_installed
        }

    def start_service_now(self) -> bool:
        """
        Starts the background service immediately via Task Scheduler or direct process.
        """
        res = subprocess.run(["schtasks", "/Run", "/TN", self.SERVICE_TASK_NAME], capture_output=True, text=True, creationflags=CREATE_NO_WINDOW)
        if res.returncode == 0:
            return True
        # Fallback direct execution
        runner_vbs = Path(self.workspace_dir) / "windows" / "services" / "run_service.vbs"
        if runner_vbs.exists():
            subprocess.Popen(["wscript.exe", str(runner_vbs)], creationflags=CREATE_NO_WINDOW)
            return True
        return False

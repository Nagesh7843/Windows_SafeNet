import logging
import winreg
from typing import Dict, Any, List


class WindowsBrowserPolicyManager:
    """
    Manages Enterprise Browser Policies via Windows Registry to eliminate
    DNS bypasses (such as browser-internal DoH) and enforce Incognito restrictions.
    """

    POLICY_KEYS = {
        "Google Chrome": r"SOFTWARE\Policies\Google\Chrome",
        "Microsoft Edge": r"SOFTWARE\Policies\Microsoft\Edge",
        "Brave": r"SOFTWARE\Policies\BraveSoftware\Brave"
    }

    def __init__(self):
        self._logger = logging.getLogger("SafeNet.BrowserPolicy")

    def enforce_doh_disabled(self) -> Dict[str, bool]:
        """
        Sets DnsOverHttpsMode = 'off' across all installed Chromium browsers
        to prevent users or browsers from bypassing SafeNet local DNS.
        """
        results = {}
        for browser_name, subkey in self.POLICY_KEYS.items():
            try:
                # Open or create registry key under HKLM
                key = winreg.CreateKeyEx(
                    winreg.HKEY_LOCAL_MACHINE,
                    subkey,
                    0,
                    winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
                )
                # DnsOverHttpsMode: "off" and disable internal async DNS so browsers use SafeNet 127.0.0.1
                winreg.SetValueEx(key, "DnsOverHttpsMode", 0, winreg.REG_SZ, "off")
                winreg.SetValueEx(key, "BuiltInDnsClientEnabled", 0, winreg.REG_DWORD, 0)
                winreg.CloseKey(key)
                self._logger.info(f"Enforced DoH disabled on {browser_name}")
                results[browser_name] = True
            except PermissionError:
                # User is not elevated administrator
                self._logger.debug(f"Elevation required to write HKLM policy for {browser_name}")
                results[browser_name] = False
            except Exception as e:
                self._logger.debug(f"Error setting policy for {browser_name}: {e}")
                results[browser_name] = False

        return results

    def enforce_incognito_restricted(self, disabled: bool = True) -> Dict[str, bool]:
        """
        Configures IncognitoModeAvailability:
        1 = Incognito disabled
        0 = Incognito enabled
        """
        results = {}
        val = 1 if disabled else 0
        for browser_name, subkey in self.POLICY_KEYS.items():
            try:
                key = winreg.CreateKeyEx(
                    winreg.HKEY_LOCAL_MACHINE,
                    subkey,
                    0,
                    winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
                )
                winreg.SetValueEx(key, "IncognitoModeAvailability", 0, winreg.REG_DWORD, val)
                if browser_name == "Microsoft Edge":
                    winreg.SetValueEx(key, "InPrivateModeAvailability", 0, winreg.REG_DWORD, val)
                winreg.CloseKey(key)
                results[browser_name] = True
            except Exception:
                results[browser_name] = False
        return results

    def get_browser_policy_status(self) -> Dict[str, Dict[str, Any]]:
        """
        Queries current registry policy status for each browser.
        """
        status = {}
        for browser_name, subkey in self.POLICY_KEYS.items():
            browser_info = {
                "installed": True,
                "doh_mode": "default",
                "incognito_disabled": False
            }
            try:
                key = winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    subkey,
                    0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                )
                try:
                    doh_val, _ = winreg.QueryValueEx(key, "DnsOverHttpsMode")
                    browser_info["doh_mode"] = str(doh_val)
                except FileNotFoundError:
                    pass

                try:
                    incog_val, _ = winreg.QueryValueEx(key, "IncognitoModeAvailability")
                    browser_info["incognito_disabled"] = (incog_val == 1)
                except FileNotFoundError:
                    pass

                winreg.CloseKey(key)
            except FileNotFoundError:
                browser_info["installed"] = False
            except Exception:
                pass

            status[browser_name] = browser_info

        return status

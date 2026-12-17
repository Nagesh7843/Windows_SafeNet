import logging
import winreg
from typing import Dict, Any


class WindowsBrowserPolicyManager:
    """
    Manages Enterprise Browser Policies via Windows Registry to eliminate
    DNS-over-HTTPS / built-in DNS / built-in VPN bypasses across Chrome, Edge,
    Opera, Opera GX, Brave, Vivaldi, Chromium, Yandex, and Mozilla Firefox.
    """

    POLICY_KEYS = {
        "Google Chrome": r"SOFTWARE\Policies\Google\Chrome",
        "Microsoft Edge": r"SOFTWARE\Policies\Microsoft\Edge",
        "Brave": r"SOFTWARE\Policies\BraveSoftware\Brave",
        "Opera": r"SOFTWARE\Policies\Opera Software\Opera",
        "Opera GX": r"SOFTWARE\Policies\Opera Software\Opera GX",
        "Vivaldi": r"SOFTWARE\Policies\Vivaldi",
        "Chromium": r"SOFTWARE\Policies\Chromium",
        "Cent Browser": r"SOFTWARE\Policies\CentBrowser",
        "UC Browser": r"SOFTWARE\Policies\UCBrowser",
        "Thorium": r"SOFTWARE\Policies\Thorium",
        "Torch": r"SOFTWARE\Policies\Torch",
        "Yandex": r"SOFTWARE\Policies\Yandex\YandexBrowser",
    }

    FIREFOX_DOH_KEYS = {
        "Mozilla Firefox": r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS",
        "LibreWolf": r"SOFTWARE\Policies\LibreWolf\DNSOverHTTPS",
        "Waterfox": r"SOFTWARE\Policies\Waterfox\DNSOverHTTPS",
        "Floorp": r"SOFTWARE\Policies\Ablaze\Floorp\DNSOverHTTPS",
    }
    FIREFOX_DOH_KEY = r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"

    def __init__(self):
        self._logger = logging.getLogger("SafeNet.BrowserPolicy")

    def enforce_doh_disabled(self) -> Dict[str, bool]:
        """
        Disables browser-internal DoH, async DNS client, and Opera built-in VPN
        across all supported Windows browsers (under HKLM, plus HKCU for per-user installs).
        """
        results: Dict[str, bool] = {}
        for browser_name, subkey in self.POLICY_KEYS.items():
            ok_hklm = self._write_chromium_doh_policy(winreg.HKEY_LOCAL_MACHINE, subkey, browser_name)
            ok_hkcu = self._write_chromium_doh_policy(winreg.HKEY_CURRENT_USER, subkey, browser_name)
            results[browser_name] = ok_hklm or ok_hkcu

        for ff_name, ff_key in self.FIREFOX_DOH_KEYS.items():
            results[ff_name] = (
                self._write_firefox_doh_policy(winreg.HKEY_LOCAL_MACHINE, ff_key)
                or self._write_firefox_doh_policy(winreg.HKEY_CURRENT_USER, ff_key)
            )
        return results

    def _write_chromium_doh_policy(self, hive: int, subkey: str, browser_name: str) -> bool:
        try:
            key = winreg.CreateKeyEx(
                hive,
                subkey,
                0,
                winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
            )
            winreg.SetValueEx(key, "DnsOverHttpsMode", 0, winreg.REG_SZ, "off")
            winreg.SetValueEx(key, "BuiltInDnsClientEnabled", 0, winreg.REG_DWORD, 0)
            if "Opera" in browser_name:
                winreg.SetValueEx(key, "OperaVpnEnabled", 0, winreg.REG_DWORD, 0)
            if browser_name == "Microsoft Edge":
                winreg.SetValueEx(key, "EdgeSecureNetworkEnabled", 0, winreg.REG_DWORD, 0)
            winreg.CloseKey(key)
            return True
        except PermissionError:
            return False
        except Exception as e:
            self._logger.debug(f"Policy write note for {browser_name}: {e}")
            return False

    def _write_firefox_doh_policy(self, hive: int, subkey: str = FIREFOX_DOH_KEY) -> bool:
        try:
            key = winreg.CreateKeyEx(
                hive,
                subkey,
                0,
                winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
            )
            winreg.SetValueEx(key, "Enabled", 0, winreg.REG_DWORD, 0)
            winreg.SetValueEx(key, "Locked", 0, winreg.REG_DWORD, 1)
            winreg.CloseKey(key)
            return True
        except Exception:
            return False

    def enforce_incognito_restricted(self, disabled: bool = True) -> Dict[str, bool]:
        """
        Configures Incognito/InPrivate restrictions across supported Chromium browsers.
        """
        results: Dict[str, bool] = {}
        val = 1 if disabled else 0
        for browser_name, subkey in self.POLICY_KEYS.items():
            ok = False
            for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                try:
                    key = winreg.CreateKeyEx(
                        hive,
                        subkey,
                        0,
                        winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
                    )
                    winreg.SetValueEx(key, "IncognitoModeAvailability", 0, winreg.REG_DWORD, val)
                    if browser_name == "Microsoft Edge":
                        winreg.SetValueEx(key, "InPrivateModeAvailability", 0, winreg.REG_DWORD, val)
                    winreg.CloseKey(key)
                    ok = True
                except Exception:
                    pass
            results[browser_name] = ok
        return results

    def get_browser_policy_status(self) -> Dict[str, Dict[str, Any]]:
        """
        Queries current registry policy status for each browser (HKLM or HKCU).
        """
        status: Dict[str, Dict[str, Any]] = {}
        for browser_name, subkey in self.POLICY_KEYS.items():
            browser_info = {
                "installed": False,
                "doh_mode": "default",
                "incognito_disabled": False
            }
            for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                try:
                    key = winreg.OpenKey(
                        hive,
                        subkey,
                        0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                    )
                    browser_info["installed"] = True
                    try:
                        doh_val, _ = winreg.QueryValueEx(key, "DnsOverHttpsMode")
                        if browser_info["doh_mode"] == "default":
                            browser_info["doh_mode"] = str(doh_val)
                    except FileNotFoundError:
                        pass

                    try:
                        incog_val, _ = winreg.QueryValueEx(key, "IncognitoModeAvailability")
                        if incog_val == 1:
                            browser_info["incognito_disabled"] = True
                    except FileNotFoundError:
                        pass
                    winreg.CloseKey(key)
                except Exception:
                    pass
            status[browser_name] = browser_info

        for ff_name, ff_key in self.FIREFOX_DOH_KEYS.items():
            ff_info = {"installed": False, "doh_mode": "default", "incognito_disabled": False}
            for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                try:
                    key = winreg.OpenKey(hive, ff_key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
                    ff_info["installed"] = True
                    en, _ = winreg.QueryValueEx(key, "Enabled")
                    if int(en) == 0:
                        ff_info["doh_mode"] = "off"
                    winreg.CloseKey(key)
                except Exception:
                    pass
            status[ff_name] = ff_info
        return status

$instDir = Join-Path $env:LOCALAPPDATA "Programs\SafeNet"
$desktopDir = Join-Path $env:USERPROFILE "Desktop"
$startMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
$script = Join-Path $PSScriptRoot "reinstall_v2.ps1"

$argList = @(
    "-NoProfile",
    "-ExecutionPolicy", "Bypass",
    "-File", "`"$script`"",
    "-InstDir", "`"$instDir`"",
    "-DesktopDir", "`"$desktopDir`"",
    "-StartMenuDir", "`"$startMenuDir`""
)

Start-Process -FilePath "powershell.exe" -Verb RunAs -Wait -ArgumentList $argList

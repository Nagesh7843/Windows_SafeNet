param(
    [string]$InstDir = (Join-Path $env:LOCALAPPDATA "Programs\SafeNet"),
    [string]$DesktopDir = (Join-Path $env:USERPROFILE "Desktop"),
    [string]$StartMenuDir = (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs")
)

$ErrorActionPreference = "Stop"

# 1. Stop any running SafeNet executables (including elevated ones)
Get-Process -Name "SafeNet", "SafeNet_v2", "SafeNet_v2.1", "SafeNet_v2.2" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 1000

# 2. Remove legacy startup registrations & older executables
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "SilentlyContinue"
schtasks /Delete /TN "SafeNetProtectionService" /F 2>$null | Out-Null
$ErrorActionPreference = $prevEap
Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "SafeNetSecurity" -ErrorAction SilentlyContinue

$instExe = Join-Path $InstDir "SafeNet_v2.2.exe"
$srcExe = "D:\safe_pc_app\releases\SafeNet_v2.2.exe"

if (Test-Path $InstDir) {
    Get-ChildItem -Path $InstDir -Filter "*.exe" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Path $InstDir -Force | Out-Null
if (Test-Path "D:\safe_pc_app\dist") {
    Remove-Item -Path "D:\safe_pc_app\dist" -Recurse -Force -ErrorAction SilentlyContinue
}
foreach ($oldRel in @("SafeNet.exe", "SafeNet_v2.exe", "SafeNet_v2.1.exe")) {
    $p = Join-Path "D:\safe_pc_app\releases" $oldRel
    if (Test-Path $p) { Remove-Item -Path $p -Force -ErrorAction SilentlyContinue }
}

# 3. Install SafeNet_v2.2.exe
Copy-Item -Path $srcExe -Destination $instExe -Force

# 4. Refresh Desktop & Start Menu shortcuts (manual open only; window will NOT auto-open on login)
$wsh = New-Object -ComObject WScript.Shell
$links = @(
    (Join-Path $DesktopDir "SafeNet.lnk"),
    (Join-Path $StartMenuDir "SafeNet.lnk")
)
foreach ($lnk in $links) {
    $sc = $wsh.CreateShortcut($lnk)
    $sc.TargetPath = $instExe
    $sc.WorkingDirectory = $InstDir
    $sc.IconLocation = "$instExe,0"
    $sc.Description = "SafeNet Windows Security"
    $sc.Save()
}

# 5. Register silent background boot protection and start it silently right now
$prevEap2 = $ErrorActionPreference
$ErrorActionPreference = "SilentlyContinue"
schtasks /Create /TN "SafeNetProtectionService" /TR "`"$instExe`" --service" /SC ONSTART /RU SYSTEM /RL HIGHEST /F | Out-Null
$ErrorActionPreference = $prevEap2
Start-Process -FilePath $instExe -ArgumentList "--service" -WorkingDirectory $InstDir

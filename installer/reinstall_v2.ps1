param(
    [string]$InstDir = (Join-Path $env:LOCALAPPDATA "Programs\SafeNet"),
    [string]$DesktopDir = (Join-Path $env:USERPROFILE "Desktop"),
    [string]$StartMenuDir = (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs")
)

$ErrorActionPreference = "Stop"

# 1. Stop any running SafeNet executables (including elevated ones)
Get-Process -Name "SafeNet", "SafeNet_v2", "SafeNet_v2.1", "SafeNet_v2.2", "SafeNet_v2.3", "SafeNet_v2.4", "SafeNetService" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 1000

# 2. Remove legacy startup registrations & older executables
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "SilentlyContinue"
Unregister-ScheduledTask -TaskName "SafeNetProtectionService" -Confirm:$false 2>$null | Out-Null
schtasks /Delete /TN "SafeNetProtectionService" /F 2>$null | Out-Null
$ErrorActionPreference = $prevEap
Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "SafeNetSecurity" -ErrorAction SilentlyContinue

$instExe = Join-Path $InstDir "SafeNet_v2.4.exe"
$svcDir = Join-Path $env:ProgramData "SafeNet"
$svcExe = Join-Path $svcDir "SafeNetService.exe"
$srcExe = "D:\safe_pc_app\releases\SafeNet_v2.4.exe"

if (Test-Path $InstDir) {
    Get-ChildItem -Path $InstDir -Filter "*.exe" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
}
New-Item -ItemType Directory -Path $InstDir -Force | Out-Null
New-Item -ItemType Directory -Path $svcDir -Force | Out-Null
if (Test-Path "D:\safe_pc_app\dist") {
    Remove-Item -Path "D:\safe_pc_app\dist" -Recurse -Force -ErrorAction SilentlyContinue
}
foreach ($oldRel in @("SafeNet.exe", "SafeNet_v2.exe", "SafeNet_v2.1.exe", "SafeNet_v2.2.exe", "SafeNet_v2.3.exe")) {
    $p = Join-Path "D:\safe_pc_app\releases" $oldRel
    if (Test-Path $p) { Remove-Item -Path $p -Force -ErrorAction SilentlyContinue }
}

# 3. Install SafeNet_v2.3.exe for UI and SafeNetService.exe in ProgramData for boot service
Copy-Item -Path $srcExe -Destination $instExe -Force
Copy-Item -Path $srcExe -Destination $svcExe -Force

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

# 5. Register battery-safe dual-trigger silent background boot task (AtStartup + AtLogOn, no window)
$action = New-ScheduledTaskAction -Execute $svcExe -Argument "--service" -WorkingDirectory $svcDir
$t1 = New-ScheduledTaskTrigger -AtStartup
$t2 = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable
Register-ScheduledTask -TaskName "SafeNetProtectionService" -Action $action -Trigger @($t1, $t2) -Principal $principal -Settings $settings -Force | Out-Null

# 6. Start the background protection service immediately
Start-Process -FilePath $svcExe -ArgumentList "--service" -WorkingDirectory $svcDir

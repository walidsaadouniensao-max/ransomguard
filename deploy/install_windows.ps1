<#
.SYNOPSIS
  Installs the RansomGuard agent on Windows as a scheduled task that runs as SYSTEM
  at startup and restarts if it stops. Owner: B (plan B3.3, day 5-6).

.EXAMPLE
  # From an ADMIN PowerShell, in the repo folder (the .venv must exist):
  .\deploy\install_windows.ps1 -Token "<engine token>"
  .\deploy\install_windows.ps1 -Token "<engine token>" -DryRun   # agent never executes actions
  .\deploy\install_windows.ps1 -Uninstall

.NOTES
  Only on the Windows test VM. On your own laptop use:  python -m agent.main --dry-run
#>
param(
    [string]$Token = "",
    [string]$RepoDir = (Resolve-Path "$PSScriptRoot\..").Path,
    [switch]$DryRun,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$TaskName = "RansomGuardAgent"

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an Administrator PowerShell."
}

if ($Uninstall) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    [Environment]::SetEnvironmentVariable("RG_TOKEN", $null, "Machine")
    Write-Host "RansomGuard agent removed."
    return
}

$python = Join-Path $RepoDir ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) { throw "No venv found at $python. Create it and pip install -r requirements.txt first." }
if ($Token -ne "") {
    # Machine-wide so the SYSTEM account sees it; common/config.py reads RG_TOKEN.
    [Environment]::SetEnvironmentVariable("RG_TOKEN", $Token, "Machine")
}

$agentArgs = "-m agent.main"
if ($DryRun) { $agentArgs += " --dry-run" }

$action   = New-ScheduledTaskAction -Execute $python -Argument $agentArgs -WorkingDirectory $RepoDir
$trigger  = New-ScheduledTaskTrigger -AtStartup
$runAs    = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
              -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
              -StartWhenAvailable

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $runAs `
    -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

Write-Host "RansomGuard agent installed as scheduled task '$TaskName' (SYSTEM, at startup)."
Write-Host "Check it:   Get-ScheduledTask -TaskName $TaskName | Get-ScheduledTaskInfo"
Write-Host "Remove it:  .\deploy\install_windows.ps1 -Uninstall"

#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Module 08: Mirror Suite to Admin-Only C:\SecOps\Aegis, Install Autonomous Tamper
               Watchdog Task & Register Post-Reboot Continuation if Required.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [object]$Profile,
    [string]$BackupDir = ""
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $repoRoot "lib\Common.ps1")

Assert-Administrator
Initialize-SecOpsDirectories

Write-SecLog -Level SECTION -Message "MODULE 08: ADMIN MIRROR, TAMPER WATCHDOG & POST-REBOOT CONTINUITY"

# 1. Mirror complete repository into Admin-only ACL'd C:\SecOps\Aegis\
Write-SecLog -Level INFO -Message "Mirroring AEGIS-WIN11 suite into Admin-only $script:ToolsRoot..."
Protect-AdminOnlyDirectory -Path $script:ToolsRoot
Copy-Item -Path (Join-Path $repoRoot "*") -Destination $script:ToolsRoot -Recurse -Force
# Save active profile inside C:\SecOps\Aegis\profiles\active-profile.json for Watchdog & Resume
$securedProfile = Join-Path $script:ToolsRoot "profiles\active-profile.json"
$Profile | ConvertTo-Json -Depth 8 | Set-Content -Path $securedProfile -Encoding UTF8
Protect-AdminOnlyDirectory -Path $script:ToolsRoot
Write-SecLog -Level OK -Message "Secured AEGIS suite & active profile under $script:ToolsRoot."

# 2. Install SYSTEM-Level Autonomous Tamper Watchdog Scheduled Task
$fCfg = $Profile.ForensicsAndWatchdog
if ($fCfg.InstallTamperWatchdogTask) {
    $watchdogScript = Join-Path $script:ToolsRoot "tools\Invoke-IntegrityWatchdog.ps1"
    $intervalMins   = [math]::Max(15, [int]$fCfg.WatchdogIntervalMinutes)
    $autoHealArg    = if ($fCfg.WatchdogAutoHeal) { "-AutoHeal" } else { "" }

    $action   = New-ScheduledTaskAction -Execute "powershell.exe" `
                    -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$watchdogScript`" -ProfilePath `"$securedProfile`" $autoHealArg"
    $trigBoot = New-ScheduledTaskTrigger -AtStartup
    $trigLoop = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) `
                    -RepetitionInterval (New-TimeSpan -Minutes $intervalMins) `
                    -RepetitionDuration (New-TimeSpan -Days 3650)
    $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 10)

    Register-ScheduledTask -TaskName "AEGIS-IntegrityWatchdog" `
                           -Action $action `
                           -Trigger @($trigBoot, $trigLoop) `
                           -Principal $principal `
                           -Settings $settings `
                           -Description "AEGIS-WIN11 Autonomous Tamper Detection & Self-Healing Watchdog (Builder: M M Taufiqur Rahman)" `
                           -Force | Out-Null

    Write-SecLog -Level OK -Message "Registered SYSTEM Task 'AEGIS-IntegrityWatchdog' (Every ${intervalMins}m, AutoHeal=$($fCfg.WatchdogAutoHeal))."
}

# 3. Register One-Shot Post-Reboot Verification & Continuation Task
if ($Profile.Execution.AutoRegisterPostRebootResume) {
    $resumeScript = Join-Path $script:ToolsRoot "Invoke-AegisHardening.ps1"
    $rAction   = New-ScheduledTaskAction -Execute "powershell.exe" `
                     -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$resumeScript`" -ProfilePath `"$securedProfile`" -ResumeAfterReboot -Force"
    $rTrigger  = New-ScheduledTaskTrigger -AtStartup
    $rPrinc    = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $rSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable

    Register-ScheduledTask -TaskName "AEGIS-PostRebootResume" `
                           -Action $rAction `
                           -Trigger $rTrigger `
                           -Principal $rPrinc `
                           -Settings $rSettings `
                           -Description "AEGIS-WIN11 One-Shot Post-Reboot Verification & Resume Task (auto-unregisters upon completion)." `
                           -Force | Out-Null
    Write-SecLog -Level OK -Message "Registered one-shot 'AEGIS-PostRebootResume' task to verify kernel controls after restart."
}

Write-SecLog -Level OK -Message "Module 08 complete."

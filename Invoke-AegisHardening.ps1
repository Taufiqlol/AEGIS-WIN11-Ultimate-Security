#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    AEGIS-WIN11 v1.0.0 — 100% Autonomous Adaptive Hardening & Self-Healing Orchestrator.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Project: Ultimate Security (Agents Only) — AEGIS-WIN11 v1.0.0

    Executes the operator's chosen security profile (Tier 1 Lowest -> Tier 5 Ultra Ultimate
    Extreme, or Custom from Start-SecurityWizard.ps1) autonomously end-to-end:
      00. Pre-hardening backup & System Restore Point
      01. Identity, Locale-Independent Account Separation, UAC & Lockout
      02. Kernel VBS/HVCI/Credential Guard, BitLocker & Hibernate
      03. Hardware, USB (up to Anti-BadUSB Seal), DMA, Wireless & Sensors
      04. Defender, 19 ASR Rules, Controlled Folder Access, Exploit Protection & Legacy Removal
      05. Firewall (InboundBlock / DefaultDenyOutbound / AirGapped), DoH DNS & HOSTS Sinkhole
      06. Privacy Cutoff (Recall/Copilot/OneDrive/Telemetry), RAM Hygiene & Brave/Edge/Firefox
      07. Advanced Auditing, PowerShell Forensics, Event Logs, Hyper-V/Sandbox & Sysmon
      08. Mirror to Admin-only C:\SecOps\Aegis, Install Tamper Watchdog & Post-Reboot Resume
      09. WDAC App Control Base + ApprovedApps + SHA-256 AdminScripts Supplemental Policies (LAST!)
    Every module runs inside the Recursive Self-Healing Engine and finishes with a full
    30-point verification audit + JSON remediation trace export.
#>

[CmdletBinding()]
param(
    [string]$ProfilePath = "",
    [ValidateRange(0, 5)] [int]$Tier = 0,
    [switch]$Force,
    [switch]$NonInteractive,
    [switch]$ResumeAfterReboot
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "lib\Common.ps1")

Assert-Administrator
Initialize-SecOpsDirectories
Reset-AegisRemediationTrace

$profile = Get-AegisProfile -ProfilePath $ProfilePath -Tier $Tier

Write-SecLog -Level SECTION -Message "AEGIS-WIN11 v1.0.0 | Builder: M M Taufiqur Rahman (Bangladesh)"
Write-SecLog -Level INFO    -Message "Profile: Tier $($profile.TierLevel) — $($profile.TierName)"

# Handle one-shot Post-Reboot Verification & Continuation cleanly
if ($ResumeAfterReboot) {
    Write-SecLog -Level SECTION -Message "POST-REBOOT AUTONOMOUS VERIFICATION & CONTINUATION"
    & (Join-Path $PSScriptRoot "Invoke-SecurityAudit.ps1") -ProfilePath $ProfilePath
    if ($profile.ForensicsAndWatchdog.InstallTamperWatchdogTask) {
        & (Join-Path $PSScriptRoot "tools\Invoke-IntegrityWatchdog.ps1") -ProfilePath $ProfilePath -AutoHeal:$profile.ForensicsAndWatchdog.WatchdogAutoHeal
    }
    Unregister-ScheduledTask -TaskName "AEGIS-PostRebootResume" -Confirm:$false -ErrorAction SilentlyContinue
    Write-SecLog -Level OK -Message "Post-reboot verification complete and one-shot resume task cleaned up."
    return
}

# Edition guard for Pro/Enterprise features
$edition = Get-SafeRegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -Name "EditionID"
if ($edition -match "Core|Home" -and $profile.TierLevel -ge 3) {
    Write-SecLog -Level WARN -Message "Windows Home/Core detected ('$edition'). BitLocker/Hyper-V/WDAC require Windows 11 Pro/Enterprise; self-healing engine will apply all supported policies and gracefully bypass SKU-locked features."
}

if (-not $Force) {
    $confirm = Read-Host "Type EXECUTE to autonomously deploy Tier $($profile.TierLevel) ($($profile.TierName))"
    if ($confirm -ne "EXECUTE") {
        Write-SecLog -Level WARN -Message "Deployment cancelled by operator."
        return
    }
}

$modDir     = Join-Path $PSScriptRoot "modules"
$maxAtt     = [int]$profile.Execution.MaxRemediationAttempts
$maxDepth   = [int]$profile.Execution.MaxRemediationDepth

# STEP 00: Backup Baseline
$backupDir = & (Join-Path $modDir "00-Backup-Baseline.ps1")
if ([string]::IsNullOrWhiteSpace($backupDir) -or -not (Test-Path -LiteralPath $backupDir)) {
    $backupDir = Get-LatestBackupDirectory
}
Write-SecLog -Level OK -Message "Rollback baseline captured: $backupDir"

# Ordered autonomous execution pipeline (WDAC 09 MUST remain LAST!)
$pipeline = @(
    @{ Id = "MOD_01"; File = "01-Identity-And-Accounts.ps1";   Interactive = $true }
    @{ Id = "MOD_02"; File = "02-Kernel-VBS-BitLocker.ps1";    Interactive = $true }
    @{ Id = "MOD_03"; File = "03-Hardware-And-Peripherals.ps1"; Interactive = $false }
    @{ Id = "MOD_04"; File = "04-Defender-ASR-Exploit.ps1";    Interactive = $false }
    @{ Id = "MOD_05"; File = "05-Network-And-Firewall.ps1";    Interactive = $false }
    @{ Id = "MOD_06"; File = "06-Privacy-Browsers-RAM.ps1";    Interactive = $false }
    @{ Id = "MOD_07"; File = "07-Auditing-And-Logging.ps1";    Interactive = $false }
    @{ Id = "MOD_08"; File = "08-Watchdog-And-Continuity.ps1"; Interactive = $false }
    @{ Id = "MOD_09"; File = "09-WDAC-AppControl.ps1";         Interactive = $false }
)

$modSummaries = New-Object System.Collections.Generic.List[hashtable]

foreach ($step in $pipeline) {
    $modPath = Join-Path $modDir $step.File
    $res = Invoke-ResilientAction `
        -ActionId $step.Id `
        -Description "Execute hardening module $($step.File)" `
        -MaxAttempts $maxAtt `
        -MaxRecursionDepth $maxDepth `
        -Action {
            param($c)
            if ($step.Interactive) {
                & $modPath -Profile $profile -BackupDir $backupDir -NonInteractive:$NonInteractive
            } else {
                & $modPath -Profile $profile -BackupDir $backupDir
            }
        }

    $modSummaries.Add([ordered]@{ Module = $step.File; Success = $res.Success; Attempts = $res.Attempts; LastError = $res.LastError })
    if (-not $res.Success) {
        Write-SecLog -Level ERROR -Message "Module $($step.File) completed with residual warning after $($res.Attempts) attempt(s): $($res.LastError)"
    }
}

# Export full recursive remediation causal trace
$tracePath = Export-AegisRemediationTrace -OutputPath (Join-Path $script:LogRoot "remediation_trace.json")
Write-SecLog -Level OK -Message "Saved autonomous remediation trace to: $tracePath"

# Run full 30-point post-hardening verification audit from secured C:\SecOps\Aegis\
Write-SecLog -Level SECTION -Message "RUNNING 30-POINT POST-HARDENING VERIFICATION AUDIT"
$auditScript = if (Test-Path (Join-Path $script:ToolsRoot "Invoke-SecurityAudit.ps1")) {
    Join-Path $script:ToolsRoot "Invoke-SecurityAudit.ps1"
} else {
    Join-Path $PSScriptRoot "Invoke-SecurityAudit.ps1"
}
& $auditScript -ProfilePath (Join-Path $script:ToolsRoot "profiles\active-profile.json")

Write-SecLog -Level SECTION -Message "AEGIS-WIN11 DEPLOYMENT SUMMARY (TIER $($profile.TierLevel))"
foreach ($ms in $modSummaries) {
    $tag = if ($ms.Success) { "OK  " } else { "WARN" }
    $col = if ($ms.Success) { "Green" } else { "Yellow" }
    Write-Host ("  [{0}] {1,-36} (Attempts: {2})" -f $tag, $ms.Module, $ms.Attempts) -ForegroundColor $col
}

Write-Host ""
Write-Host "  CRITICAL NEXT STEPS:" -ForegroundColor Yellow
Write-Host "    1. If BitLocker generated a recovery file, write the 48-digit key OFFLINE and DELETE:" -ForegroundColor Red
Write-Host "         $backupDir\BITLOCKER_RECOVERY_KEY_MOVE_OFFLINE.txt" -ForegroundColor Red
Write-Host "    2. REBOOT NOW to lock in Credential Guard, Hyper-V/Sandbox, WDAC kernel enforcement, and Standard User separation." -ForegroundColor Yellow
Write-Host "    3. Complete UEFI Supervisor Password, Boot Order Lock, FIDO2 Key, VPN Kill-Switch & Sysmon steps in:" -ForegroundColor Cyan
Write-Host "         C:\SecOps\Aegis\docs\HIGH_ASSURANCE_MANUAL_GUIDE.md" -ForegroundColor Cyan
Write-Host "    4. Emergency Rollback: C:\SecOps\Aegis\Restore-Rollback.ps1" -ForegroundColor Green

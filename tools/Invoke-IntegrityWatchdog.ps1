#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    AEGIS-WIN11 Autonomous Tamper-Detection & Self-Healing Watchdog.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Executed automatically by SYSTEM Scheduled Task 'AEGIS-IntegrityWatchdog' at boot
    and on a recurring schedule (every 30-60 minutes). Verifies critical invariants from
    the active profile and logs any tamper/drift to C:\SecOps\Logs\watchdog.log.
    When -AutoHeal is passed, automatically re-enforces drifted Firewall, Defender, USB,
    LSA, UAC, Bluetooth, and Privacy controls.
#>

[CmdletBinding()]
param(
    [string]$ProfilePath = "",
    [switch]$AutoHeal
)

$ErrorActionPreference = "Continue"
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $repoRoot "lib\Common.ps1")

Assert-Administrator
$watchdogLog = Join-Path $script:LogRoot "watchdog.log"
$profile     = Get-AegisProfile -ProfilePath $ProfilePath
$drifts      = New-Object System.Collections.Generic.List[string]
$healed      = New-Object System.Collections.Generic.List[string]

function Get-Reg {
    param([string]$P, [string]$N)
    try { return (Get-ItemProperty -LiteralPath $P -Name $N -ErrorAction Stop).$N } catch { return $null }
}

# 1. Firewall Integrity Check
$expectedOut = if ($profile.NetworkAndFirewall.FirewallMode -eq "InboundBlockOnly") { "Allow" } else { "Block" }
foreach ($fp in @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)) {
    if (-not $fp.Enabled -or $fp.DefaultInboundAction -ne "Block" -or $fp.DefaultOutboundAction -ne $expectedOut) {
        $drifts.Add("Firewall profile $($fp.Name) drifted: En=$($fp.Enabled), In=$($fp.DefaultInboundAction), Out=$($fp.DefaultOutboundAction)")
        if ($AutoHeal) {
            Set-NetFirewallProfile -Name $fp.Name -Enabled True -DefaultInboundAction Block -DefaultOutboundAction $expectedOut -ErrorAction SilentlyContinue
            $healed.Add("Re-enforced Firewall profile $($fp.Name) -> In=Block, Out=$expectedOut")
        }
    }
}

# 2. Defender Zero-Sample-Leak & Real-Time Check
$mp = Get-MpPreference -ErrorAction SilentlyContinue
if ($mp) {
    if ($mp.DisableRealtimeMonitoring -eq $true) {
        $drifts.Add("Defender RealTimeMonitoring was DISABLED!")
        if ($AutoHeal) {
            Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue
            $healed.Add("Re-enabled Defender RealTimeMonitoring")
        }
    }
    if ($profile.DefenderAndExploit.CloudMode -in @("ZeroSampleLeak","StrictlyOffline") -and $mp.SubmitSamplesConsent -ne 2) {
        $drifts.Add("Defender SubmitSamplesConsent drifted from NeverSend (2) -> $($mp.SubmitSamplesConsent)")
        if ($AutoHeal) {
            Set-MpPreference -SubmitSamplesConsent NeverSend -ErrorAction SilentlyContinue
            $healed.Add("Re-locked Defender SubmitSamplesConsent = NeverSend")
        }
    }
}

# 3. USB Mass Storage Lockdown Check
if ($profile.Hardware.UsbPolicy -in @("BlockMassStorageAndMtp", "AntiBadUsbSeal")) {
    $usbStart = Get-Reg "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR" "Start"
    if ($usbStart -ne 4) {
        $drifts.Add("USBSTOR.Start drifted from 4 (Disabled) -> $usbStart")
        if ($AutoHeal) {
            Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR" -Name "Start" -Value 4 -Type DWord
            $healed.Add("Re-disabled USBSTOR (Start=4)")
        }
    }
}

# 4. LSA RunAsPPL & RDP Check
if ($profile.KernelAndBitLocker.EnforceLsaRunAsPpl) {
    $ppl = Get-Reg "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "RunAsPPL"
    if ($ppl -notin @(1, 2)) {
        $drifts.Add("LSA RunAsPPL drifted -> $ppl")
        if ($AutoHeal) {
            Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL" -Value 1 -Type DWord
            $healed.Add("Re-enforced LSA RunAsPPL=1")
        }
    }
}

if ($profile.NetworkAndFirewall.DisableRdpAndWinRM) {
    $rdp = Get-Reg "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections"
    if ($rdp -ne 1) {
        $drifts.Add("RDP fDenyTSConnections drifted from 1 -> $rdp")
        if ($AutoHeal) {
            Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -Value 1 -Type DWord
            $healed.Add("Re-disabled RDP (fDenyTSConnections=1)")
        }
    }
}

# 5. Windows Recall & Telemetry Check
if ($profile.PrivacyAndBrowsers.DisableRecallAndCopilot) {
    $rec = Get-Reg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI" "DisableAIDataAnalysis"
    if ($rec -ne 1) {
        $drifts.Add("Windows Recall DisableAIDataAnalysis drifted -> $rec")
        if ($AutoHeal) {
            Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI" -Name "DisableAIDataAnalysis" -Value 1 -Type DWord
            $healed.Add("Re-disabled Windows Recall")
        }
    }
}

# Write Watchdog Audit Record
if ($drifts.Count -eq 0) {
    Write-SecLog -Level OK -Message "[WATCHDOG] Tier $($profile.TierLevel) integrity verified: ZERO drift." -LogFile $watchdogLog
} else {
    Write-SecLog -Level ERROR -Message "[WATCHDOG] TAMPER/DRIFT DETECTED ($($drifts.Count) findings): $($drifts -join ' | ')" -LogFile $watchdogLog
    if ($healed.Count -gt 0) {
        Write-SecLog -Level OK -Message "[WATCHDOG AUTO-HEAL] Restored $($healed.Count) control(s): $($healed -join ' | ')" -LogFile $watchdogLog
    }
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists("AEGIS-Watchdog")) {
            New-EventLog -LogName Application -Source "AEGIS-Watchdog" -ErrorAction SilentlyContinue
        }
        Write-EventLog -LogName Application -Source "AEGIS-Watchdog" -EventId 9001 -EntryType Warning `
                       -Message ("AEGIS Watchdog detected drift: " + ($drifts -join "; ") + " | AutoHealed: " + ($healed -join "; ")) -ErrorAction SilentlyContinue
    } catch { }
}

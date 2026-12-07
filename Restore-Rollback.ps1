#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    AEGIS-WIN11 Full Emergency & Clean Rollback Script.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Restores the machine cleanly from the latest (or specified) C:\SecOps\Backups\<timestamp>\:
      - Unregisters Watchdog & Post-Reboot Resume scheduled tasks
      - Removes AEGIS-deployed WDAC policies & refreshes via CiTool
      - Restores Windows Firewall from firewall_original.wfw (or Inbound Block / Outbound Allow)
      - Replays registry_ledger.jsonl in exact reverse chronological order
      - Restores HOSTS file, Firefox policies.json, Audit Policy, Local Security Policy
      - Restores Defender ASR / CFA and Network DNS / IPv6 bindings
      - Restores default Windows power schemes
#>

[CmdletBinding()]
param(
    [string]$BackupDir = "",
    [switch]$Force
)

$ErrorActionPreference = "Continue"
. (Join-Path $PSScriptRoot "lib\Common.ps1")

Assert-Administrator

if ([string]::IsNullOrWhiteSpace($BackupDir)) {
    $BackupDir = Get-LatestBackupDirectory
}
if ([string]::IsNullOrWhiteSpace($BackupDir) -or -not (Test-Path -LiteralPath $BackupDir)) {
    throw "No valid backup directory found under C:\SecOps\Backups. Pass -BackupDir explicitly."
}

Write-SecLog -Level SECTION -Message "AEGIS-WIN11 FULL SYSTEM ROLLBACK"
Write-SecLog -Level WARN -Message "Restoring from snapshot: $BackupDir"

if (-not $Force) {
    $confirm = Read-Host "Type ROLLBACK to revert AEGIS hardening from '$BackupDir'"
    if ($confirm -ne "ROLLBACK") {
        Write-SecLog -Level INFO -Message "Rollback aborted by operator."
        return
    }
}

# 1. Remove AEGIS Watchdog & Post-Reboot Resume Scheduled Tasks FIRST (so Watchdog cannot re-apply settings!)
Write-SecLog -Level INFO -Message "Step 1: Removing AEGIS Scheduled Tasks..."
foreach ($tName in @("AEGIS-IntegrityWatchdog", "AEGIS-PostRebootResume")) {
    Unregister-ScheduledTask -TaskName $tName -Confirm:$false -ErrorAction SilentlyContinue
}
Write-SecLog -Level OK -Message "Removed AEGIS Watchdog and Post-Reboot scheduled tasks."

# 2. Remove AEGIS-deployed WDAC policies
Write-SecLog -Level INFO -Message "Step 2: Removing AEGIS-deployed WDAC policies..."
$wdacActiveDir = "C:\Windows\System32\CodeIntegrity\CiPolicies\Active"
$wdacManifest  = Join-Path $script:WdacRoot "deployed_policy_ids.json"
if (Test-Path -LiteralPath $wdacManifest) {
    try {
        $ids = Get-Content -LiteralPath $wdacManifest -Raw | ConvertFrom-Json
        foreach ($policyId in @($ids)) {
            $cleanId = $policyId.ToString().Trim()
            if (-not [string]::IsNullOrWhiteSpace($cleanId)) {
                & CiTool.exe --remove-policy $cleanId -json 2>$null | Out-Null
                $cipPath = Join-Path $wdacActiveDir "$cleanId.cip"
                if (Test-Path -LiteralPath $cipPath) { Remove-Item -LiteralPath $cipPath -Force -ErrorAction SilentlyContinue }
                Write-SecLog -Level OK -Message "Removed WDAC policy $cleanId"
            }
        }
    } catch { }
}
$wdacOrig = Join-Path $BackupDir "WDAC_Active_Original"
if (Test-Path -LiteralPath $wdacOrig) {
    Copy-Item -Path (Join-Path $wdacOrig "*") -Destination $wdacActiveDir -Recurse -Force -ErrorAction SilentlyContinue
}
& CiTool.exe --refresh -json 2>$null | Out-Null

# 3. Restore Windows Firewall
Write-SecLog -Level INFO -Message "Step 3: Restoring Windows Firewall..."
$wfwPath = Join-Path $BackupDir "firewall_original.wfw"
if (Test-Path -LiteralPath $wfwPath) {
    & netsh.exe advfirewall import $wfwPath | Out-Null
    Write-SecLog -Level OK -Message "Restored Firewall from $wfwPath"
} else {
    Set-NetFirewallProfile -Name Domain,Private,Public -DefaultInboundAction Block -DefaultOutboundAction Allow
    Write-SecLog -Level WARN -Message "firewall_original.wfw missing; reset Firewall to Inbound Block / Outbound Allow."
}

# 4. Replay Registry & Service Ledger in exact reverse chronological order
Write-SecLog -Level INFO -Message "Step 4: Replaying Registry & Service rollback ledger..."
$ledgerPath = Join-Path $BackupDir "registry_ledger.jsonl"
if (Test-Path -LiteralPath $ledgerPath) {
    $lines = @(Get-Content -LiteralPath $ledgerPath -Encoding UTF8)
    [array]::Reverse($lines)
    $restored = 0
    foreach ($line in $lines) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try {
            $entry = $line | ConvertFrom-Json
            if ($entry.Existed -eq $true) {
                if (-not (Test-Path -LiteralPath $entry.Path)) { New-Item -Path $entry.Path -Force | Out-Null }
                New-ItemProperty -Path $entry.Path -Name $entry.Name -Value $entry.Value -PropertyType $entry.Type -Force -ErrorAction SilentlyContinue | Out-Null
            } else {
                if (Test-Path -LiteralPath $entry.Path) {
                    Remove-ItemProperty -Path $entry.Path -Name $entry.Name -ErrorAction SilentlyContinue
                }
            }
            $restored++
        } catch { }
    }
    Write-SecLog -Level OK -Message "Replayed $restored registry/service rollback entries."
}

# 5. Restore HOSTS file & Firefox policies.json
$hostsOrig = Join-Path $BackupDir "hosts_original"
if (Test-Path -LiteralPath $hostsOrig) {
    Copy-Item -LiteralPath $hostsOrig -Destination "C:\Windows\System32\drivers\etc\hosts" -Force -ErrorAction SilentlyContinue
    Write-SecLog -Level OK -Message "Restored original HOSTS file."
}
$ffPol = "C:\Program Files\Mozilla Firefox\distribution\policies.json"
if (Test-Path -LiteralPath $ffPol) {
    Remove-Item -LiteralPath $ffPol -Force -ErrorAction SilentlyContinue
    Write-SecLog -Level OK -Message "Removed AEGIS Firefox policies.json."
}

# 6. Restore Audit Policy & Local Security Policy
$auditCsv = Join-Path $BackupDir "auditpol_original.csv"
if (Test-Path -LiteralPath $auditCsv) { & auditpol.exe /restore /file:$auditCsv | Out-Null }

$secInf = Join-Path $BackupDir "secedit_original.inf"
if (Test-Path -LiteralPath $secInf) {
    $tempDb = Join-Path $BackupDir "rollback_secedit.sdb"
    & secedit.exe /configure /db $tempDb /cfg $secInf /quiet | Out-Null
    Remove-Item -LiteralPath $tempDb -Force -ErrorAction SilentlyContinue
}

# 7. Restore Defender Preferences
$mpOrigPath = Join-Path $BackupDir "defender_prefs_original.json"
if (Test-Path -LiteralPath $mpOrigPath) {
    try {
        $mpOrig = Get-Content -LiteralPath $mpOrigPath -Raw | ConvertFrom-Json
        Set-MpPreference -EnableControlledFolderAccess Disabled -ErrorAction SilentlyContinue
        $curAsr = (Get-MpPreference -ErrorAction SilentlyContinue).AttackSurfaceReductionRules_Ids
        if ($curAsr) { Remove-MpPreference -AttackSurfaceReductionRules_Ids $curAsr -ErrorAction SilentlyContinue }
        if ($mpOrig.AttackSurfaceReductionRules_Ids -and $mpOrig.AttackSurfaceReductionRules_Actions) {
            Set-MpPreference -AttackSurfaceReductionRules_Ids $mpOrig.AttackSurfaceReductionRules_Ids `
                             -AttackSurfaceReductionRules_Actions $mpOrig.AttackSurfaceReductionRules_Actions -ErrorAction SilentlyContinue
        }
    } catch { }
}

# 8. Restore Network DNS & IPv6 settings
$netOrigPath = Join-Path $BackupDir "network_original.json"
if (Test-Path -LiteralPath $netOrigPath) {
    try {
        $adapters = Get-Content -LiteralPath $netOrigPath -Raw | ConvertFrom-Json
        foreach ($nic in @($adapters)) {
            if ($nic.IPv6Enabled -eq $true) { Enable-NetAdapterBinding -Name $nic.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue }
            if ($nic.IPv4DNS -and @($nic.IPv4DNS).Count -gt 0) {
                Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $nic.IPv4DNS -ErrorAction SilentlyContinue
            } else {
                Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
            }
        }
    } catch { }
}

# 9. Restore Power Schemes
& powercfg.exe /restoredefaultschemes 2>$null | Out-Null

Write-SecLog -Level SECTION -Message "ROLLBACK COMPLETE — REBOOT REQUIRED"
Write-SecLog -Level WARN -Message "BitLocker encryption and any created Admin account were safely preserved."
Write-SecLog -Level INFO -Message "Reboot now to complete deactivation of WDAC and service changes."

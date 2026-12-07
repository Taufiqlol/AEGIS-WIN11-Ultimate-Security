#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    AEGIS-WIN11 Profile-Aware 30-Point Security Posture Auditor & Tamper/Drift Detector.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Evaluates every control against the active Tier 1-5 profile, records a timestamped JSON
    report under C:\SecOps\Logs\Audits\, compares against the previous audit to flag
    unauthorized drift/tampering, and summarizes 24h WDAC/Defender/Failed-Logon alerts.
#>

[CmdletBinding()]
param(
    [string]$ProfilePath = "",
    [switch]$Quiet
)

$ErrorActionPreference = "Continue"
. (Join-Path $PSScriptRoot "lib\Common.ps1")

Assert-Administrator
Initialize-SecOpsDirectories

$profile  = Get-AegisProfile -ProfilePath $ProfilePath
$auditDir = Join-Path $script:LogRoot "Audits"
Protect-AdminOnlyDirectory -Path $auditDir

$results = New-Object System.Collections.Generic.List[hashtable]
function Add-Check {
    param([string]$Id, [string]$Domain, [string]$Title, [ValidateSet("PASS","WARN","FAIL","SKIP")] [string]$Status, [string]$Details)
    $results.Add([ordered]@{ Id = $Id; Domain = $Domain; Title = $Title; Status = $Status; Details = $Details })
}
function Get-RegVal {
    param([string]$P, [string]$N)
    try { return (Get-ItemProperty -LiteralPath $P -Name $N -ErrorAction Stop).$N } catch { return $null }
}

# --- KERNEL, VBS & BITLOCKER ---
try {
    $sb = Confirm-SecureBootUEFI -ErrorAction Stop
    Add-Check "K01" "Kernel" "UEFI Secure Boot" $(if ($sb) { "PASS" } else { "FAIL" }) "Enabled=$sb"
} catch { Add-Check "K01" "Kernel" "UEFI Secure Boot" "WARN" "Unable to query UEFI Secure Boot" }

$dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue
if ($dg) {
    Add-Check "K02" "Kernel" "VBS Active" $(if ($dg.VirtualizationBasedSecurityStatus -eq 2) { "PASS" } else { "FAIL" }) "Status=$($dg.VirtualizationBasedSecurityStatus)"
    Add-Check "K03" "Kernel" "HVCI Memory Integrity" $(if ($dg.SecurityServicesRunning -contains 2) { "PASS" } else { "FAIL" }) "Running=$($dg.SecurityServicesRunning -contains 2)"
    if ($profile.KernelAndBitLocker.EnforceCredentialGuardUefi) {
        Add-Check "K04" "Kernel" "Credential Guard Active" $(if ($dg.SecurityServicesRunning -contains 1) { "PASS" } else { "WARN" }) "Running=$($dg.SecurityServicesRunning -contains 1) (reboot activates)"
    } else { Add-Check "K04" "Kernel" "Credential Guard" "SKIP" "Not required by Tier $($profile.TierLevel)" }
} else { Add-Check "K02" "Kernel" "DeviceGuard WMI" "WARN" "Unavailable" }

$ppl = Get-RegVal "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "RunAsPPL"
Add-Check "K05" "Kernel" "LSA RunAsPPL" $(if ($ppl -in @(1,2)) { "PASS" } else { "FAIL" }) "RunAsPPL=$ppl"

$vdb = Get-RegVal "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config" "VulnerableDriverBlocklistEnable"
Add-Check "K06" "Kernel" "Vulnerable Driver Blocklist" $(if ($vdb -eq 1) { "PASS" } else { "FAIL" }) "Value=$vdb"

$bl = Get-BitLockerVolume -MountPoint "C:" -ErrorAction SilentlyContinue
if ($bl) {
    $hasTpmPin = @($bl.KeyProtector | Where-Object { $_.KeyProtectorType -in @("TpmPin","TpmPinAndStartupKey") }).Count -gt 0
    $needPin   = $profile.KernelAndBitLocker.BitLockerMode -in @("TpmAndPin","TpmPinAndStartupKey")
    $blPass    = if ($profile.KernelAndBitLocker.BitLockerMode -eq "PolicyOnly") { $true } elseif ($needPin) { $bl.ProtectionStatus -eq "On" -and $hasTpmPin } else { $bl.ProtectionStatus -eq "On" }
    Add-Check "K07" "BitLocker" "BitLocker Protection ($($profile.KernelAndBitLocker.BitLockerMode))" $(if ($blPass) { "PASS" } else { "FAIL" }) "Protection=$($bl.ProtectionStatus), Method=$($bl.EncryptionMethod), TpmPin=$hasTpmPin"
} else { Add-Check "K07" "BitLocker" "BitLocker Status" "WARN" "BitLocker status unavailable" }

if ($profile.KernelAndBitLocker.ForceHibernateOverSleep) {
    $hib = Get-RegVal "HKLM:\SYSTEM\CurrentControlSet\Control\Power" "HibernateEnabled"
    $ao  = Get-RegVal "HKLM:\SYSTEM\CurrentControlSet\Control\Power" "PlatformAoAcOverride"
    Add-Check "K08" "Power" "Hibernate Forced / Modern Standby Disabled" $(if ($hib -eq 1 -and $ao -eq 0) { "PASS" } else { "WARN" }) "Hibernate=$hib, AoAcOverride=$ao"
}

# --- IDENTITY ---
$adminsGrp    = Get-LocalGroupNameBySid -SidString "S-1-5-32-544"
$admins       = @(Get-LocalGroupMember -Group $adminsGrp -ErrorAction SilentlyContinue)
$adminNames   = @($admins | ForEach-Object { $_.Name }) -join ', '
$guest        = Get-LocalUser | Where-Object { $_.SID.Value -like "*-501" } | Select-Object -First 1
$bAdmin       = Get-LocalUser | Where-Object { $_.SID.Value -like "*-500" } | Select-Object -First 1
$guestEnabled = if ($guest) { $guest.Enabled } else { $false }
$bAdminEn     = if ($bAdmin) { $bAdmin.Enabled } else { $false }
$idPass       = (-not $guestEnabled) -and (-not $bAdminEn) -and ((-not $profile.Identity.SeparateAdminAccount) -or ($admins.Count -eq 1))
Add-Check "I01" "Identity" "Account Separation & Built-in Accounts Disabled" $(if ($idPass) { "PASS" } else { "WARN" }) "Admins=$($admins.Count) [$adminNames], BuiltInAdmin=$bAdminEn, Guest=$guestEnabled"

$uacA = Get-RegVal "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "ConsentPromptBehaviorAdmin"
$uacD = Get-RegVal "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "PromptOnSecureDesktop"
$uacS = Get-RegVal "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "ValidateAdminCodeSignatures"
$uacOk = if ($profile.Identity.UacLevel -eq "MaximumSignedSecureDesktop") { $uacA -eq 1 -and $uacD -eq 1 -and $uacS -eq 1 } else { $uacA -in @(1,2) -and $uacD -eq 1 }
Add-Check "I02" "Identity" "UAC Level ($($profile.Identity.UacLevel))" $(if ($uacOk) { "PASS" } else { "FAIL" }) "Admin=$uacA, SecureDesktop=$uacD, SignedOnly=$uacS"

$lm = Get-RegVal "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "LmCompatibilityLevel"
$wd = Get-RegVal "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" "UseLogonCredential"
Add-Check "I03" "Identity" "NTLMv2-Only & WDigest Cleartext Disabled" $(if ($lm -eq 5 -and $wd -eq 0) { "PASS" } else { "FAIL" }) "LmLevel=$lm, WDigest=$wd"

# --- HARDWARE ---
$usbStart = Get-RegVal "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR" "Start"
$denyUnsp = Get-RegVal "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions" "DenyUnspecified"
$usbOk = switch ($profile.Hardware.UsbPolicy) {
    "AntiBadUsbSeal"        { $usbStart -eq 4 -and $denyUnsp -eq 1 }
    "BlockMassStorageAndMtp" { $usbStart -eq 4 }
    default                 { $true }
}
Add-Check "H01" "Hardware" "USB Policy ($($profile.Hardware.UsbPolicy))" $(if ($usbOk) { "PASS" } else { "FAIL" }) "USBSTOR.Start=$usbStart, AntiBadUSB.DenyUnspecified=$denyUnsp"

$dma = Get-RegVal "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection" "DeviceEnumerationPolicy"
Add-Check "H02" "Hardware" "Kernel DMA Protection" $(if ($dma -eq 0) { "PASS" } else { "FAIL" }) "DeviceEnumerationPolicy=$dma"

if ($profile.Hardware.DisableBluetooth) {
    $bt = Get-RegVal "HKLM:\SYSTEM\CurrentControlSet\Services\bthserv" "Start"
    Add-Check "H03" "Hardware" "Bluetooth Disabled" $(if ($bt -eq 4) { "PASS" } else { "FAIL" }) "bthserv.Start=$bt"
}
if ($profile.Hardware.LockCameraAndMicByDefault) {
    $cam = Get-RegVal "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy" "LetAppsAccessCamera"
    $mic = Get-RegVal "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy" "LetAppsAccessMicrophone"
    Add-Check "H04" "Hardware" "Camera & Microphone Locked" $(if ($cam -eq 2 -and $mic -eq 2) { "PASS" } else { "WARN" }) "Camera=$cam, Mic=$mic"
}

# --- DEFENDER & ASR ---
$mpStat = Get-MpComputerStatus -ErrorAction SilentlyContinue
$mpPref = Get-MpPreference -ErrorAction SilentlyContinue
if ($mpStat -and $mpPref) {
    $coreOk = $mpStat.RealTimeProtectionEnabled -and $mpStat.BehaviorMonitorEnabled -and ($mpPref.PUAProtection -eq 1)
    Add-Check "D01" "Defender" "Defender Core + Behavior + PUA" $(if ($coreOk) { "PASS" } else { "FAIL" }) "RT=$($mpStat.RealTimeProtectionEnabled), BM=$($mpStat.BehaviorMonitorEnabled), Tamper=$($mpStat.IsTamperProtected)"

    $needNoLeak = $profile.DefenderAndExploit.CloudMode -in @("ZeroSampleLeak","StrictlyOffline")
    $leakOk     = (-not $needNoLeak) -or ($mpPref.SubmitSamplesConsent -eq 2)
    Add-Check "D02" "Defender" "Cloud Mode ($($profile.DefenderAndExploit.CloudMode))" $(if ($leakOk) { "PASS" } else { "FAIL" }) "SubmitSamplesConsent=$($mpPref.SubmitSamplesConsent) (2=NeverSend), MAPS=$($mpPref.MAPSReporting)"

    $blkAsr = if ($mpPref.AttackSurfaceReductionRules_Actions) { @($mpPref.AttackSurfaceReductionRules_Actions | Where-Object { $_ -eq 1 }).Count } else { 0 }
    $audAsr = if ($mpPref.AttackSurfaceReductionRules_Actions) { @($mpPref.AttackSurfaceReductionRules_Actions | Where-Object { $_ -eq 2 }).Count } else { 0 }
    $asrOk = switch ($profile.DefenderAndExploit.AsrMode) {
        "BlockAll19" { $blkAsr -ge 18 }
        "BlockSafe"  { $blkAsr -ge 14 }
        "Audit"      { ($blkAsr + $audAsr) -ge 15 }
        default      { $true }
    }
    Add-Check "D03" "Defender" "ASR Rules ($($profile.DefenderAndExploit.AsrMode))" $(if ($asrOk) { "PASS" } else { "WARN" }) "Block=$blkAsr, Audit=$audAsr / 19"

    if ($profile.DefenderAndExploit.EnableControlledFolderAccess) {
        Add-Check "D04" "Defender" "Controlled Folder Access" $(if ($mpPref.EnableControlledFolderAccess -eq 1) { "PASS" } else { "FAIL" }) "CFA=$($mpPref.EnableControlledFolderAccess)"
    }
}

# --- NETWORK & FIREWALL ---
$expOut = if ($profile.NetworkAndFirewall.FirewallMode -eq "InboundBlockOnly") { "Allow" } else { "Block" }
$fwProfs = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue)
$fwOk = ($fwProfs.Count -eq 3) -and (@($fwProfs | Where-Object { $_.Enabled -eq $true -and $_.DefaultInboundAction -eq "Block" -and $_.DefaultOutboundAction -eq $expOut }).Count -eq 3)
Add-Check "N01" "Network" "Windows Firewall ($($profile.NetworkAndFirewall.FirewallMode))" $(if ($fwOk) { "PASS" } else { "FAIL" }) (($fwProfs | ForEach-Object { "$($_.Name):In=$($_.DefaultInboundAction)/Out=$($_.DefaultOutboundAction)" }) -join "; ")

$llmnr = Get-RegVal "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" "EnableMulticast"
$rdp   = Get-RegVal "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections"
Add-Check "N02" "Network" "LLMNR & RDP Disabled" $(if ($llmnr -eq 0 -and $rdp -eq 1) { "PASS" } else { "FAIL" }) "LLMNR=$llmnr, RDPDeny=$rdp"

# --- WDAC ---
if ($profile.AppsAndWdac.WdacMode -ne "Disabled") {
    try {
        $ciData = (& CiTool.exe --list-policies -json 2>$null | Out-String) | ConvertFrom-Json
        $aegisPols = @($ciData.Policies | Where-Object { $_.FriendlyName -like "AEGIS*" })
        $enforced  = @($aegisPols | Where-Object { $_.IsEnforced -eq $true })
        $wOk = if ($profile.AppsAndWdac.WdacMode -eq "Enforced") { $enforced.Count -ge 1 } else { $aegisPols.Count -ge 1 }
        Add-Check "W01" "WDAC" "WDAC App Control ($($profile.AppsAndWdac.WdacMode))" $(if ($wOk) { "PASS" } else { "FAIL" }) "AEGISPolicies=$($aegisPols.Count), Enforced=$($enforced.Count)"
    } catch { Add-Check "W01" "WDAC" "WDAC App Control" "WARN" "CiTool query failed" }
} else { Add-Check "W01" "WDAC" "WDAC App Control" "SKIP" "Disabled by Tier $($profile.TierLevel)" }

# --- PRIVACY & BROWSERS ---
$rec  = Get-RegVal "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI" "DisableAIDataAnalysis"
$tel  = Get-RegVal "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection" "AllowTelemetry"
Add-Check "P01" "Privacy" "Recall & Diagnostic Telemetry Disabled" $(if ($rec -eq 1 -and $tel -eq 0) { "PASS" } else { "FAIL" }) "RecallOff=$rec, Telemetry=$tel"

if ($profile.PrivacyAndBrowsers.DisableKernelCrashDumps -or $profile.PrivacyAndBrowsers.ClearPageFileAtShutdown) {
    $cr = Get-RegVal "HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl" "CrashDumpEnabled"
    $pg = Get-RegVal "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" "ClearPageFileAtShutdown"
    Add-Check "P02" "Privacy" "RAM/Dump Hygiene" $(if ($cr -eq 0) { "PASS" } else { "WARN" }) "CrashDump=$cr, ClearPageFile=$pg"
}

# --- AUDITING, WATCHDOG & SYSMON ---
$cmd = Get-RegVal "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" "ProcessCreationIncludeCmdLine_Enabled"
$sbL = Get-RegVal "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" "EnableScriptBlockLogging"
Add-Check "A01" "Auditing" "Process CmdLine & PowerShell ScriptBlock Logging" $(if ($cmd -eq 1 -and $sbL -eq 1) { "PASS" } else { "FAIL" }) "CmdLine=$cmd, ScriptBlock=$sbL"

if ($profile.ForensicsAndWatchdog.InstallTamperWatchdogTask) {
    $wt = Get-ScheduledTask -TaskName "AEGIS-IntegrityWatchdog" -ErrorAction SilentlyContinue
    Add-Check "A02" "Watchdog" "Autonomous SYSTEM Tamper Watchdog Task" $(if ($wt) { "PASS" } else { "FAIL" }) $(if ($wt) { "State=$($wt.State)" } else { "Missing" })
}

$sysSvc = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
Add-Check "A03" "Auditing" "Sysmon64 Forensic Driver" $(if ($sysSvc -and $sysSvc.Status -eq "Running") { "PASS" } else { "WARN" }) $(if ($sysSvc) { "Status=$($sysSvc.Status)" } else { "Optional: run tools\Install-Sysmon.ps1" })

# 24h Local Security Events
$since = (Get-Date).AddHours(-24)
$wdacBlocks = @(Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-CodeIntegrity/Operational"; Id = 3077; StartTime = $since } -ErrorAction SilentlyContinue).Count
$defAlerts  = @(Get-WinEvent -FilterHashtable @{ LogName = "Microsoft-Windows-Windows Defender/Operational"; Id = @(1116,1117,1121); StartTime = $since } -ErrorAction SilentlyContinue).Count
$failLogons = @(Get-WinEvent -FilterHashtable @{ LogName = "Security"; Id = 4625; StartTime = $since } -ErrorAction SilentlyContinue).Count

# Drift detection against previous audit
$prevFile    = Get-ChildItem -Path $auditDir -Filter "audit_*.json" -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
$driftAlerts = New-Object System.Collections.Generic.List[string]
if ($prevFile) {
    try {
        $prevDoc = Get-Content -LiteralPath $prevFile.FullName -Raw | ConvertFrom-Json
        $prevMap = @{}
        foreach ($pc in @($prevDoc.Checks)) { $prevMap[$pc.Id] = $pc.Status }
        foreach ($cur in $results) {
            if ($prevMap.ContainsKey($cur.Id) -and $prevMap[$cur.Id] -eq "PASS" -and $cur.Status -notin @("PASS","SKIP")) {
                $driftAlerts.Add("DRIFT ALERT [$($cur.Id)] $($cur.Title): PASS -> $($cur.Status) ($($cur.Details))")
            }
        }
    } catch { }
}

$activeChecks = @($results | Where-Object { $_.Status -ne "SKIP" })
$passCount    = @($activeChecks | Where-Object { $_.Status -eq "PASS" }).Count
$warnCount    = @($activeChecks | Where-Object { $_.Status -eq "WARN" }).Count
$failCount    = @($activeChecks | Where-Object { $_.Status -eq "FAIL" }).Count
$scorePct     = if ($activeChecks.Count -gt 0) { [math]::Round(($passCount / $activeChecks.Count) * 100, 1) } else { 100 }

$report = [ordered]@{
    Project     = "AEGIS-WIN11"
    Version     = "1.0.0"
    Builder     = "M M Taufiqur Rahman (Bangladesh)"
    Timestamp   = (Get-Date).ToString("o")
    TierLevel   = $profile.TierLevel
    TierName    = $profile.TierName
    ScorePct    = $scorePct
    PassCount   = $passCount
    WarnCount   = $warnCount
    FailCount   = $failCount
    Last24Hours = [ordered]@{ WdacBlocks = $wdacBlocks; DefenderAlerts = $defAlerts; FailedLogons = $failLogons }
    DriftAlerts = @($driftAlerts)
    Checks      = @($results)
}

$outFile = Join-Path $auditDir ("audit_" + (Get-Date).ToString("yyyyMMdd_HHmmss") + ".json")
$report | ConvertTo-Json -Depth 5 | Set-Content -Path $outFile -Encoding UTF8

if (-not $Quiet) {
    Write-Host ""
    Write-Host ("=" * 88) -ForegroundColor Cyan
    Write-Host ("  AEGIS-WIN11 AUDIT (Tier $($profile.TierLevel)) | SCORE: $scorePct%  (PASS:$passCount  WARN:$warnCount  FAIL:$failCount)") -ForegroundColor Cyan
    Write-Host ("=" * 88) -ForegroundColor Cyan
    foreach ($r in $results) {
        $c = switch ($r.Status) { "PASS" { "Green" } "WARN" { "Yellow" } "FAIL" { "Red" } default { "DarkGray" } }
        Write-Host ("  [{0,-4}] [{1,-3}] [{2,-9}] {3} -> {4}" -f $r.Status, $r.Id, $r.Domain, $r.Title, $r.Details) -ForegroundColor $c
    }
    Write-Host ""
    Write-Host "  24h Local Telemetry: WDAC Blocks=$wdacBlocks | Defender Alerts=$defAlerts | Failed Logons=$failLogons" -ForegroundColor Cyan
    if ($driftAlerts.Count -gt 0) {
        Write-Host "  !!! TAMPER / CONFIGURATION DRIFT DETECTED !!!" -ForegroundColor Red
        $driftAlerts | ForEach-Object { Write-Host "    $_" -ForegroundColor Red }
    }
    Write-Host "  Saved JSON report: $outFile" -ForegroundColor Gray
}

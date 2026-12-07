#Requires -Version 5.1
<#
.SYNOPSIS
    AEGIS-WIN11 v1.0.0 — Interactive Adaptive Terminal Security Wizard.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Project: Ultimate Security (Agents Only) — AEGIS-WIN11 v1.0.0

    Guides the operator through a rich interactive terminal questionnaire scaling from:
      Tier 1: Essential Hygiene (Lowest Hardening)
      Tier 2: Hardened Professional (CIS Level 1)
      Tier 3: High-Assurance Fortress (DISA STIG / CIS Level 2)
      Tier 4: Extreme Lockdown (Zero-Trust Workstation)
      Tier 5: ULTRA ULTIMATE EXTREME (Top-1 Sovereign Air-Shield)
    PLUS full 12-domain fine-grained customization!

    Once questions are answered, exports profiles\active-profile.json and hands off
    100% autonomous deployment + recursive self-healing remediation + verification
    to Invoke-AegisHardening.ps1.
.PARAMETER ProfileOnly
    Save profiles\active-profile.json without executing hardening immediately.
#>

[CmdletBinding()]
param(
    [switch]$ProfileOnly
)

$ErrorActionPreference = "Stop"
$repoRoot = $PSScriptRoot

function Show-AegisBanner {
    Clear-Host
    Write-Host ""
    Write-Host "  ==============================================================================" -ForegroundColor Cyan
    Write-Host "      ___    __________________   ______     _       _______   _____  ___ " -ForegroundColor Cyan
    Write-Host "     /   |  / ____/ ____/  _/ /  / ____/    | |     / /  _/ | / /  / /  / " -ForegroundColor Cyan
    Write-Host "    / /| | / __/ / / __ / // /   \__ \______| | /| / // //  |/ // / / /   " -ForegroundColor Cyan
    Write-Host "   / ___ |/ /___/ /_/ // // /______/ /_____/| |/ |/ // // /|  // / / /    " -ForegroundColor Cyan
    Write-Host "  /_/  |_/_____/\____/___/_____/____/       |__/|__/___/_/ |_//_/ /_/     " -ForegroundColor Cyan
    Write-Host ""
    Write-Host "          ULTIMATE SECURITY (AGENTS ONLY) — ADAPTIVE HARDENING ENGINE         " -ForegroundColor White
    Write-Host "          Version: v1.0.0 (2026 Edition) | Autonomous Self-Healing            " -ForegroundColor DarkCyan
    Write-Host "          Builder: M M Taufiqur Rahman (Bangladesh)                           " -ForegroundColor Yellow
    Write-Host "  ==============================================================================" -ForegroundColor Cyan
    Write-Host ""
}

function Show-SecurityMeter {
    param([int]$Tier)
    $bars = @{
        1 = "[##--------]  LEVEL 1/5 — Essential Hygiene (Lowest Friction)"
        2 = "[####------]  LEVEL 2/5 — Hardened Professional (CIS L1)"
        3 = "[######----]  LEVEL 3/5 — High-Assurance Fortress (DISA STIG / CIS L2)"
        4 = "[########--]  LEVEL 4/5 — Extreme Lockdown (Zero-Trust)"
        5 = "[##########]  LEVEL 5/5 — ULTRA ULTIMATE EXTREME (Top-1 Air-Shield)"
    }
    $colors = @{ 1 = "Gray"; 2 = "Cyan"; 3 = "Green"; 4 = "Yellow"; 5 = "Red" }
    Write-Host ("  Security Intensity: " + $bars[$Tier]) -ForegroundColor $colors[$Tier]
}

function Read-MenuChoice {
    param(
        [string]$Title,
        [string]$Prompt,
        [hashtable[]]$Options,
        [string]$DefaultKey
    )

    Write-Host ""
    Write-Host ("  --- " + $Title + " ---") -ForegroundColor Cyan
    foreach ($opt in $Options) {
        $marker = if ($opt.Key -eq $DefaultKey) { " (Default)" } else { "" }
        $color  = if ($opt.Key -eq $DefaultKey) { "Green" } else { "White" }
        Write-Host ("    [{0}] {1}{2}" -f $opt.Key, $opt.Label, $marker) -ForegroundColor $color
        if ($opt.ContainsKey("Desc") -and -not [string]::IsNullOrWhiteSpace($opt.Desc)) {
            Write-Host ("        {0}" -f $opt.Desc) -ForegroundColor DarkGray
        }
    }

    $validKeys = @($Options | ForEach-Object { $_.Key.ToUpperInvariant() })
    while ($true) {
        $raw = Read-Host ("  $Prompt [$DefaultKey]")
        if ([string]::IsNullOrWhiteSpace($raw)) {
            return $DefaultKey.ToUpperInvariant()
        }
        $clean = $raw.Trim().ToUpperInvariant()
        if ($validKeys -contains $clean) {
            return $clean
        }
        Write-Host ("  Invalid choice '$raw'. Valid options: " + ($validKeys -join ", ")) -ForegroundColor Red
    }
}

function Read-YesNo {
    param(
        [string]$Prompt,
        [bool]$Default = $true
    )
    $hint = if ($Default) { "Y/n" } else { "y/N" }
    while ($true) {
        $raw = Read-Host "  $Prompt [$hint]"
        if ([string]::IsNullOrWhiteSpace($raw)) { return $Default }
        if ($raw -match '^[Yy]') { return $true }
        if ($raw -match '^[Nn]') { return $false }
        Write-Host "  Please enter Y or N." -ForegroundColor Red
    }
}

Show-AegisBanner

# Quick live environment banner (non-blocking, StrictMode-safe)
function Get-WizReg { param([string]$P, [string]$N) try { return (Get-ItemProperty -LiteralPath $P -Name $N -ErrorAction Stop).$N } catch { return "Unknown" } }
$edition = Get-WizReg "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "EditionID"
$ver     = Get-WizReg "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "DisplayVersion"
$build   = Get-WizReg "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "CurrentBuild"
Write-Host "  Detected System : Windows 11 $edition ($ver, Build $build) | Host: $env:COMPUTERNAME" -ForegroundColor Gray
Write-Host "  Safety Net      : Full pre-change Backup + System Restore + Rollback + Recursive Auto-Heal" -ForegroundColor Gray

# QUESTION 1: Select Base Security Tier (1 Lowest -> 5 Ultra Ultimate Extreme)
$tierChoice = Read-MenuChoice `
    -Title "QUESTION 1/12: SELECT BASE SECURITY TIER (LOWEST TO ULTRA ULTIMATE EXTREME)" `
    -Prompt "Choose your baseline tier (1-5)" `
    -DefaultKey "5" `
    -Options @(
        @{ Key = "1"; Label = "Tier 1 — Essential Hygiene (Lowest Hardening)"; Desc = "Zero workflow friction. Core Defender, UAC, SMBv1/LLMNR off, Inbound Firewall, basic privacy & audit." }
        @{ Key = "2"; Label = "Tier 2 — Hardened Professional (CIS Level 1)"; Desc = "VBS/HVCI/Credential Guard, BitLocker TPM, Zero-Sample-Leak Defender, ASR Audit, DoH DNS, hardened browsers." }
        @{ Key = "3"; Label = "Tier 3 — High-Assurance Fortress (DISA STIG / CIS L2)"; Desc = "Dedicated Admin + Standard User split, BitLocker TPM+PIN, Hibernate, ASR Block (Safe), CFA, Hyper-V/Sandbox, Watchdog." }
        @{ Key = "4"; Label = "Tier 4 — Extreme Lockdown (Zero-Trust Workstation)"; Desc = "Default-Deny Outbound Firewall, Enforced WDAC + Publisher Allowlist, Block USB Storage/MTP, All 19 ASR Block, Camera/Mic Lock." }
        @{ Key = "5"; Label = "Tier 5 — ULTRA ULTIMATE EXTREME (Top-1 Sovereign Air-Shield)"; Desc = "Anti-BadUSB Device Seal, 20-char/3-try lockout, 12+ char BitLocker PIN, Enforced WDAC + Script Integrity, Auto-Healing 30-min Watchdog." }
    )

$profileFileMap = @{
    "1" = "tier1-essential-hygiene.json"
    "2" = "tier2-hardened-pro.json"
    "3" = "tier3-fortress-stig.json"
    "4" = "tier4-extreme-lockdown.json"
    "5" = "tier5-ultra-ultimate-extreme.json"
}

$baseProfilePath = Join-Path (Join-Path $repoRoot "profiles") $profileFileMap[$tierChoice]
$profile = Get-Content -LiteralPath $baseProfilePath -Raw | ConvertFrom-Json

Show-SecurityMeter -Tier ([int]$tierChoice)

# Ask whether to use the tier preset directly or customize every single domain (Questions 2-12)
$customizeMode = Read-MenuChoice `
    -Title "CONFIGURATION MODE" `
    -Prompt "Use Tier $tierChoice defaults or walk through all 12 fine-grained questions?" `
    -DefaultKey "C" `
    -Options @(
        @{ Key = "C"; Label = "Full Interactive 12-Domain Interview (Customize every branch higher or lower)"; Desc = "Answer every question individually with Tier $tierChoice values pre-selected as defaults." }
        @{ Key = "Q"; Label = "Express Tier $tierChoice Deployment (Accept all Tier $tierChoice defaults and run immediately)"; Desc = "Fastest path: goes straight to final review & autonomous execution." }
    )

if ($customizeMode -eq "C") {

    # QUESTION 2: Staging Mode (Immediate Enforcement vs Audit-First)
    $stageDef = if ($profile.Execution.StagingMode -eq "ImmediateEnforce") { "1" } else { "2" }
    $q2 = Read-MenuChoice -Title "QUESTION 2/12: ENFORCEMENT STAGING" -Prompt "Select enforcement staging" -DefaultKey $stageDef -Options @(
        @{ Key = "1"; Label = "Immediate Full Enforcement"; Desc = "Enforce WDAC, ASR Block, and Firewall immediately on first run (includes rollback & BootAuditOnFailure safety)." }
        @{ Key = "2"; Label = "Audit-First Safe Staging"; Desc = "Enforce OS/Network/Privacy now, stage WDAC & ASR in Audit mode first so you can inspect logs before locking." }
    )
    $profile.Execution.StagingMode = if ($q2 -eq "1") { "ImmediateEnforce" } else { "AuditFirst" }
    if ($q2 -eq "2" -and $profile.AppsAndWdac.WdacMode -eq "Enforced") { $profile.AppsAndWdac.WdacMode = "Audit" }

    # QUESTION 3: Identity & Account Separation
    $idDef = if ($profile.Identity.SeparateAdminAccount) { "1" } else { "3" }
    $q3 = Read-MenuChoice -Title "QUESTION 3/12: IDENTITY, ACCOUNT SEPARATION & UAC" -Prompt "Choose account privilege architecture" -DefaultKey $idDef -Options @(
        @{ Key = "1"; Label = "Full Least-Privilege Separation (Dedicated Admin + Demote Daily User NOW)"; Desc = "Creates dedicated local Admin, demotes daily user to Standard User, maximum UAC + Secure Desktop." }
        @{ Key = "2"; Label = "Create Dedicated Admin, Defer Daily Demotion"; Desc = "Creates dedicated Admin so you can test logging in first before demoting your daily account." }
        @{ Key = "3"; Label = "Keep Current Admin Account (Harden UAC, Lockout & NTLMv2 Only)"; Desc = "Hardens UAC/lockout/WDigest/NTLMv2 without splitting accounts." }
    )
    switch ($q3) {
        "1" { $profile.Identity.SeparateAdminAccount = $true;  $profile.Identity.DeferDailyDemotion = $false }
        "2" { $profile.Identity.SeparateAdminAccount = $true;  $profile.Identity.DeferDailyDemotion = $true }
        "3" { $profile.Identity.SeparateAdminAccount = $false; $profile.Identity.DeferDailyDemotion = $true }
    }
    if ($profile.Identity.SeparateAdminAccount) {
        $adminName = Read-Host "  Dedicated local Admin username [$($profile.Identity.DedicatedAdminName)]"
        if (-not [string]::IsNullOrWhiteSpace($adminName)) { $profile.Identity.DedicatedAdminName = $adminName.Trim() }
    }

    # QUESTION 4: BitLocker & Physical Pre-Boot Protection
    $blDefMap = @{ "TpmPinAndStartupKey" = "1"; "TpmAndPin" = "2"; "TpmOnly" = "3"; "PolicyOnly" = "4" }
    $blDef = $blDefMap[$profile.KernelAndBitLocker.BitLockerMode]
    $q4 = Read-MenuChoice -Title "QUESTION 4/12: BITLOCKER & COLD-BOOT / SLEEP PROTECTION" -Prompt "Choose physical encryption posture" -DefaultKey $blDef -Options @(
        @{ Key = "1"; Label = "TPM + Enhanced Pre-Boot PIN + Physical USB Startup Key (Maximum Physical Lock)"; Desc = "Requires both secret PIN and physical USB key at every boot + XTS-AES-256 + Hibernate." }
        @{ Key = "2"; Label = "TPM + Enhanced Pre-Boot PIN (Stops TPM Bus-Sniffing & Cold-Boot)"; Desc = "XTS-AES-256 + Pre-Boot PIN + offline-only recovery key + forced Hibernate." }
        @{ Key = "3"; Label = "TPM-Only Auto-Unlock BitLocker (XTS-AES-256)"; Desc = "Encrypts disk transparently without a pre-boot PIN prompt." }
        @{ Key = "4"; Label = "Policies Only (Do Not Alter Live BitLocker Protectors Now)"; Desc = "Writes FVE policies only; leaves existing disk encryption untouched." }
    )
    switch ($q4) {
        "1" { $profile.KernelAndBitLocker.BitLockerMode = "TpmPinAndStartupKey"; $profile.KernelAndBitLocker.ForceHibernateOverSleep = $true }
        "2" { $profile.KernelAndBitLocker.BitLockerMode = "TpmAndPin";           $profile.KernelAndBitLocker.ForceHibernateOverSleep = $true }
        "3" { $profile.KernelAndBitLocker.BitLockerMode = "TpmOnly" }
        "4" { $profile.KernelAndBitLocker.BitLockerMode = "PolicyOnly" }
    }
    $profile.KernelAndBitLocker.ForceHibernateOverSleep = Read-YesNo -Prompt "Force Hibernate instead of Modern Standby/Sleep (evicts RAM keys)?" -Default ([bool]$profile.KernelAndBitLocker.ForceHibernateOverSleep)

    # QUESTION 5: WDAC App Control & Dev Isolation
    $wdacDefMap = @{ "Enforced" = "1"; "Audit" = "2"; "Disabled" = "3" }
    $wdacDef = $wdacDefMap[$profile.AppsAndWdac.WdacMode]
    $q5 = Read-MenuChoice -Title "QUESTION 5/12: WDAC APPLICATION CONTROL & CODE INTEGRITY" -Prompt "Select binary allowlisting posture" -DefaultKey $wdacDef -Options @(
        @{ Key = "1"; Label = "Enforced WDAC Base + Publisher Supplemental + Script Integrity"; Desc = "Blocks ALL unapproved executables & scripts on host. Run unsigned dev code in Hyper-V/Sandbox." }
        @{ Key = "2"; Label = "WDAC Audit Mode (Log Only, No Blocking)"; Desc = "Records CodeIntegrity Event 3076 without blocking apps while you refine your allowlist." }
        @{ Key = "3"; Label = "Disabled (Rely on Defender + ASR + Exploit Protection Only)"; Desc = "Maximum software compatibility; no WDAC binary allowlisting." }
    )
    switch ($q5) {
        "1" { $profile.AppsAndWdac.WdacMode = "Enforced"; $profile.AppsAndWdac.EnforceScriptIntegrity = $true }
        "2" { $profile.AppsAndWdac.WdacMode = "Audit" }
        "3" { $profile.AppsAndWdac.WdacMode = "Disabled"; $profile.AppsAndWdac.EnforceScriptIntegrity = $false }
    }
    $profile.AppsAndWdac.EnableHyperVAndSandbox = Read-YesNo -Prompt "Enable Hyper-V & Windows Sandbox for isolated untrusted files/dev builds?" -Default ([bool]$profile.AppsAndWdac.EnableHyperVAndSandbox)

    # QUESTION 6: Allowed Software & Extra Executables
    Write-Host ""
    Write-Host "  --- QUESTION 6/12: APPROVED APPLICATION ALLOWLIST ---" -ForegroundColor Cyan
    Write-Host ("  Currently approved categories: " + ($profile.AppsAndWdac.AllowedAppCategories -join ", ")) -ForegroundColor Gray
    $allowDev = Read-YesNo -Prompt "Allow Developer & AI Tools (VS Code, Git, Antigravity) through WDAC & Firewall?" -Default ($profile.AppsAndWdac.AllowedAppCategories -contains "VSCode")
    if (-not $allowDev) {
        $profile.AppsAndWdac.AllowedAppCategories = @($profile.AppsAndWdac.AllowedAppCategories | Where-Object { $_ -notin @("VSCode", "Git", "Antigravity") })
    }
    $extraPathInput = Read-Host "  Optional extra executable full paths to allowlist (comma-separated, or Enter for none)"
    if (-not [string]::IsNullOrWhiteSpace($extraPathInput)) {
        $extras = @($extraPathInput -split ',' | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        $profile.AppsAndWdac.ExtraAllowedExecutables = $extras
    }

    # QUESTION 7: Network Firewall, DoH DNS & VPN Kill-Switch
    $fwDefMap = @{ "AirGappedDefault" = "1"; "DefaultDenyOutbound" = "2"; "InboundBlockOnly" = "3" }
    $fwDef = $fwDefMap[$profile.NetworkAndFirewall.FirewallMode]
    $q7 = Read-MenuChoice -Title "QUESTION 7/12: FIREWALL, ENCRYPTED DNS (DoH) & VPN KILL-SWITCH" -Prompt "Select network lockdown posture" -DefaultKey $fwDef -Options @(
        @{ Key = "1"; Label = "Air-Gapped Default (Block ALL Inbound AND Outbound except Loopback)"; Desc = "Zero network egress until you explicitly disable air-gap or allow specific paths." }
        @{ Key = "2"; Label = "Default-Deny Outbound + Allowlist + Ready VPN Kill-Switch"; Desc = "Blocks everything outbound except DoH DNS, DHCP, NTP, Windows/Defender updates, and approved apps." }
        @{ Key = "3"; Label = "Strict Inbound Block + Protocol Lockdown (Open Outbound)"; Desc = "Blocks all inbound + SMB/LLMNR/NetBIOS/mDNS/RDP/WinRM, keeps outbound open." }
    )
    switch ($q7) {
        "1" { $profile.NetworkAndFirewall.FirewallMode = "AirGappedDefault" }
        "2" { $profile.NetworkAndFirewall.FirewallMode = "DefaultDenyOutbound" }
        "3" { $profile.NetworkAndFirewall.FirewallMode = "InboundBlockOnly" }
    }

    $dohDefMap = @{ "Quad9" = "1"; "Cloudflare" = "2"; "Mullvad" = "3"; "SystemDefault" = "4" }
    $dohDef = $dohDefMap[$profile.NetworkAndFirewall.DohProvider]
    $q7b = Read-MenuChoice -Title "ENCRYPTED DNS-OVER-HTTPS (DoH) RESOLVER" -Prompt "Choose encrypted DNS provider" -DefaultKey $dohDef -Options @(
        @{ Key = "1"; Label = "Quad9 Malware-Blocking (9.9.9.9 / 149.112.112.112)"; Desc = "Swiss non-profit, DNSSEC + threat-intel blocking, zero PII logging." }
        @{ Key = "2"; Label = "Cloudflare Malware-Blocking (1.1.1.2 / 1.0.0.2)"; Desc = "Fast global anycast with malware filtering." }
        @{ Key = "3"; Label = "Mullvad Encrypted DNS (194.242.2.2 / 194.242.2.3)"; Desc = "Privacy-focused zero-logging ad/tracker/malware blocking." }
        @{ Key = "4"; Label = "Keep Existing System DNS"; Desc = "Do not override adapter DNS settings." }
    )
    switch ($q7b) {
        "1" { $profile.NetworkAndFirewall.DohProvider = "Quad9" }
        "2" { $profile.NetworkAndFirewall.DohProvider = "Cloudflare" }
        "3" { $profile.NetworkAndFirewall.DohProvider = "Mullvad" }
        "4" { $profile.NetworkAndFirewall.DohProvider = "SystemDefault" }
    }
    $profile.NetworkAndFirewall.ApplyTelemetryHostsSinkhole = Read-YesNo -Prompt "Apply reversible telemetry & tracker HOSTS sinkhole?" -Default ([bool]$profile.NetworkAndFirewall.ApplyTelemetryHostsSinkhole)

    # QUESTION 8: Hardware, USB & Sensors
    $usbDefMap = @{ "AntiBadUsbSeal" = "1"; "BlockMassStorageAndMtp" = "2"; "AllowBitLockerEncryptedOnly" = "3"; "AutoPlayOffOnly" = "4" }
    $usbDef = $usbDefMap[$profile.Hardware.UsbPolicy]
    $q8 = Read-MenuChoice -Title "QUESTION 8/12: HARDWARE, USB PORTS & SENSORS" -Prompt "Choose USB & peripheral lockdown level" -DefaultKey $usbDef -Options @(
        @{ Key = "1"; Label = "Anti-BadUSB Hardware Seal (Block ALL New USB Devices + Mass Storage/MTP)"; Desc = "Blocks USB storage AND blocks installing any new USB device not already paired (mitigates Rubber Ducky)." }
        @{ Key = "2"; Label = "Block USB Mass Storage & Phone MTP/WPD (Allow HID & FIDO2 Security Keys)"; Desc = "Stops flash drives & phone transfers while allowing keyboards, mice, and YubiKeys." }
        @{ Key = "3"; Label = "Allow BitLocker-Encrypted USB Drives Only (Block Unencrypted Writes)"; Desc = "Permits encrypted offline backups while denying unencrypted storage." }
        @{ Key = "4"; Label = "Disable AutoPlay/AutoRun Only (Allow All USB)"; Desc = "Lowest friction; preserves normal USB access." }
    )
    switch ($q8) {
        "1" { $profile.Hardware.UsbPolicy = "AntiBadUsbSeal" }
        "2" { $profile.Hardware.UsbPolicy = "BlockMassStorageAndMtp" }
        "3" { $profile.Hardware.UsbPolicy = "AllowBitLockerEncryptedOnly" }
        "4" { $profile.Hardware.UsbPolicy = "AutoPlayOffOnly" }
    }
    $profile.Hardware.DisableBluetooth          = Read-YesNo -Prompt "Disable Bluetooth stack and radio discovery?" -Default ([bool]$profile.Hardware.DisableBluetooth)
    $profile.Hardware.LockCameraAndMicByDefault = Read-YesNo -Prompt "Lock Camera & Microphone globally by default (reversible via Toggle-CameraMic.ps1)?" -Default ([bool]$profile.Hardware.LockCameraAndMicByDefault)

    # QUESTION 9: Defender Cloud Exfiltration & ASR
    $clDefMap = @{ "ZeroSampleLeak" = "1"; "StrictlyOffline" = "2"; "FullCloud" = "3" }
    $clDef = $clDefMap[$profile.DefenderAndExploit.CloudMode]
    $q9 = Read-MenuChoice -Title "QUESTION 9/12: DEFENDER CLOUD EXFILTRATION & ASR RULES" -Prompt "Choose Defender cloud privacy balance" -DefaultKey $clDef -Options @(
        @{ Key = "1"; Label = "Zero-Sample-Leak (Hash Reputation ON, SubmitSamplesConsent = NeverSend)"; Desc = "Strong zero-day hash blocking while guaranteeing NO local scripts or documents upload to Microsoft." }
        @{ Key = "2"; Label = "Strictly Offline Local-Only (Zero Cloud Lookups or Uploads)"; Desc = "Local signatures and behavioral heuristics only; zero cloud metadata sent." }
        @{ Key = "3"; Label = "Full Cloud Block-at-First-Sight (Safe Binary Samples Allowed)"; Desc = "Maximum cloud telemetry detection (never submits personal documents)." }
    )
    switch ($q9) {
        "1" { $profile.DefenderAndExploit.CloudMode = "ZeroSampleLeak" }
        "2" { $profile.DefenderAndExploit.CloudMode = "StrictlyOffline" }
        "3" { $profile.DefenderAndExploit.CloudMode = "FullCloud" }
    }

    $asrDefMap = @{ "BlockAll19" = "1"; "BlockSafe" = "2"; "Audit" = "3"; "Off" = "4" }
    $asrDef = $asrDefMap[$profile.DefenderAndExploit.AsrMode]
    $q9b = Read-MenuChoice -Title "ATTACK SURFACE REDUCTION (ASR) RULES" -Prompt "Select ASR enforcement level" -DefaultKey $asrDef -Options @(
        @{ Key = "1"; Label = "All 19 Official ASR Rules in BLOCK Mode (Maximum Defense)"; Desc = "Blocks LSASS theft, obfuscated scripts, WMI/PSExec, ransomware, Safe Mode hijack, vulnerable drivers, etc." }
        @{ Key = "2"; Label = "Core High-Confidence ASR Rules in BLOCK, High-Noise Rules in AUDIT"; Desc = "Strong protection with minimal false positives for dev/office workflows." }
        @{ Key = "3"; Label = "All 19 ASR Rules in AUDIT Mode (Log Only)"; Desc = "Logs alerts without blocking." }
        @{ Key = "4"; Label = "Leave ASR Rules Unchanged"; Desc = "Skip ASR rule deployment." }
    )
    switch ($q9b) {
        "1" { $profile.DefenderAndExploit.AsrMode = "BlockAll19" }
        "2" { $profile.DefenderAndExploit.AsrMode = "BlockSafe" }
        "3" { $profile.DefenderAndExploit.AsrMode = "Audit" }
        "4" { $profile.DefenderAndExploit.AsrMode = "Off" }
    }

    # QUESTION 10: Privacy, AI, RAM Forensics & Browsers
    Write-Host ""
    Write-Host "  --- QUESTION 10/12: PRIVACY, RAM HYGIENE & BROWSER HARDENING ---" -ForegroundColor Cyan
    $profile.PrivacyAndBrowsers.DisableRecallAndCopilot = Read-YesNo -Prompt "Disable Windows Recall (AI Snapshots) & Copilot?" -Default ([bool]$profile.PrivacyAndBrowsers.DisableRecallAndCopilot)
    $profile.PrivacyAndBrowsers.DisableOneDriveSync     = Read-YesNo -Prompt "Block OneDrive cloud file sync?" -Default ([bool]$profile.PrivacyAndBrowsers.DisableOneDriveSync)
    $profile.PrivacyAndBrowsers.DisableKernelCrashDumps = Read-YesNo -Prompt "Disable kernel crash dumps (prevents RAM secrets hitting MEMORY.DMP)?" -Default ([bool]$profile.PrivacyAndBrowsers.DisableKernelCrashDumps)
    $profile.PrivacyAndBrowsers.ClearPageFileAtShutdown = Read-YesNo -Prompt "Zero/clear virtual memory pagefile on shutdown?" -Default ([bool]$profile.PrivacyAndBrowsers.ClearPageFileAtShutdown)
    $profile.PrivacyAndBrowsers.HardenBraveGpo          = Read-YesNo -Prompt "Enforce strict privacy/security Enterprise policies on Brave, Edge, and Firefox?" -Default ([bool]$profile.PrivacyAndBrowsers.HardenBraveGpo)
    $profile.PrivacyAndBrowsers.HardenEdgeGpo           = $profile.PrivacyAndBrowsers.HardenBraveGpo
    $profile.PrivacyAndBrowsers.HardenFirefoxPolicy     = $profile.PrivacyAndBrowsers.HardenBraveGpo

    # QUESTION 11: Local Forensics, Sysmon & Autonomous Tamper Watchdog
    Write-Host ""
    Write-Host "  --- QUESTION 11/12: LOCAL FORENSICS, SYSMON & AUTONOMOUS WATCHDOG ---" -ForegroundColor Cyan
    $profile.ForensicsAndWatchdog.EnablePowerShellTranscription = Read-YesNo -Prompt "Enable PowerShell ScriptBlock + Module + Transcription logging (Admin-only local dir)?" -Default ([bool]$profile.ForensicsAndWatchdog.EnablePowerShellTranscription)
    $profile.ForensicsAndWatchdog.InstallTamperWatchdogTask     = Read-YesNo -Prompt "Install SYSTEM Scheduled Tamper-Watchdog (checks security drift automatically)?" -Default ([bool]$profile.ForensicsAndWatchdog.InstallTamperWatchdogTask)
    if ($profile.ForensicsAndWatchdog.InstallTamperWatchdogTask) {
        $profile.ForensicsAndWatchdog.WatchdogAutoHeal = Read-YesNo -Prompt "Enable Watchdog AUTO-HEAL (automatically reverts unauthorized policy tampering)?" -Default ([bool]$profile.ForensicsAndWatchdog.WatchdogAutoHeal)
    }
    $sysmonPath = Read-Host "  Optional path to local Sysmon64.exe for automatic offline install (Enter to skip now)"
    if (-not [string]::IsNullOrWhiteSpace($sysmonPath)) {
        $profile.ForensicsAndWatchdog.InstallSysmon    = $true
        $profile.ForensicsAndWatchdog.SysmonBinaryPath = $sysmonPath.Trim('" ')
    }
}

# QUESTION 12: Final Review, Save Profile & Autonomous Launch
$profile | Add-Member -NotePropertyName "GeneratedAt" -NotePropertyValue ((Get-Date).ToString("o")) -Force
$activeProfilePath = Join-Path (Join-Path $repoRoot "profiles") "active-profile.json"
$profile | ConvertTo-Json -Depth 8 | Set-Content -Path $activeProfilePath -Encoding UTF8

Write-Host ""
Write-Host "  ==============================================================================" -ForegroundColor Cyan
Write-Host "    QUESTION 12/12: FINAL CONFIGURATION REVIEW (SAVED TO active-profile.json)" -ForegroundColor Cyan
Write-Host "  ==============================================================================" -ForegroundColor Cyan
Write-Host ("    Base Tier        : Tier {0} — {1}" -f $profile.TierLevel, $profile.TierName) -ForegroundColor White
Write-Host ("    Staging / Heal   : {0} | Recursive Self-Heal: {1} (MaxAttempts={2}, Depth={3})" -f $profile.Execution.StagingMode, $profile.Execution.AutonomousSelfHeal, $profile.Execution.MaxRemediationAttempts, $profile.Execution.MaxRemediationDepth) -ForegroundColor White
Write-Host ("    Identity         : SplitAdmin={0} ({1}) | UAC={2} | Lockout={3} tries / {4}m" -f $profile.Identity.SeparateAdminAccount, $profile.Identity.DedicatedAdminName, $profile.Identity.UacLevel, $profile.Identity.AccountLockoutThreshold, $profile.Identity.AccountLockoutDurationMins) -ForegroundColor White
Write-Host ("    Kernel/BitLocker : VBS/HVCI={0} | CredGuard={1} | BitLocker={2} | Hibernate={3}" -f $profile.KernelAndBitLocker.EnforceVbsHvci, $profile.KernelAndBitLocker.EnforceCredentialGuardUefi, $profile.KernelAndBitLocker.BitLockerMode, $profile.KernelAndBitLocker.ForceHibernateOverSleep) -ForegroundColor White
Write-Host ("    Hardware/Sensors : USB={0} | BluetoothOff={1} | Camera/MicLocked={2}" -f $profile.Hardware.UsbPolicy, $profile.Hardware.DisableBluetooth, $profile.Hardware.LockCameraAndMicByDefault) -ForegroundColor White
Write-Host ("    Defender/ASR     : Cloud={0} | ASR={1} | CFA={2} | ExploitXML={3}" -f $profile.DefenderAndExploit.CloudMode, $profile.DefenderAndExploit.AsrMode, $profile.DefenderAndExploit.EnableControlledFolderAccess, $profile.DefenderAndExploit.ApplyExploitProtectionXml) -ForegroundColor White
Write-Host ("    Network/Firewall : Mode={0} | DoH={1} | IPv6Off={2} | HostsSinkhole={3}" -f $profile.NetworkAndFirewall.FirewallMode, $profile.NetworkAndFirewall.DohProvider, $profile.NetworkAndFirewall.DisableIpv6Leaks, $profile.NetworkAndFirewall.ApplyTelemetryHostsSinkhole) -ForegroundColor White
Write-Host ("    WDAC/Isolation   : WDAC={0} | ScriptIntegrity={1} | Hyper-V/Sandbox={2}" -f $profile.AppsAndWdac.WdacMode, $profile.AppsAndWdac.EnforceScriptIntegrity, $profile.AppsAndWdac.EnableHyperVAndSandbox) -ForegroundColor White
Write-Host ("    Privacy/Browsers : RecallOff={0} | OneDriveOff={1} | CrashDumpOff={2} | Brave/Edge/FF={3}" -f $profile.PrivacyAndBrowsers.DisableRecallAndCopilot, $profile.PrivacyAndBrowsers.DisableOneDriveSync, $profile.PrivacyAndBrowsers.DisableKernelCrashDumps, $profile.PrivacyAndBrowsers.HardenBraveGpo) -ForegroundColor White
Write-Host ("    Forensics/Watch  : Audit={0} | PSTranscript={1} | Watchdog={2} (AutoHeal={3})" -f $profile.ForensicsAndWatchdog.EnableAdvancedAuditPolicy, $profile.ForensicsAndWatchdog.EnablePowerShellTranscription, $profile.ForensicsAndWatchdog.InstallTamperWatchdogTask, $profile.ForensicsAndWatchdog.WatchdogAutoHeal) -ForegroundColor White
Write-Host "  ==============================================================================" -ForegroundColor Cyan
Write-Host ("  Profile saved to: $activeProfilePath") -ForegroundColor Green

if ($ProfileOnly) {
    Write-Host "  -ProfileOnly specified. Run .\Invoke-AegisHardening.ps1 -ProfilePath `"$activeProfilePath`" when ready." -ForegroundColor Yellow
    return
}

Write-Host ""
$go = Read-Host "  Type EXECUTE to begin 100% autonomous hardened setup & self-healing (or anything else to abort)"
if ($go -ne "EXECUTE") {
    Write-Host "  Execution aborted. Your chosen profile remains saved at $activeProfilePath." -ForegroundColor Yellow
    return
}

& (Join-Path $repoRoot "Invoke-AegisHardening.ps1") -ProfilePath $activeProfilePath -Force

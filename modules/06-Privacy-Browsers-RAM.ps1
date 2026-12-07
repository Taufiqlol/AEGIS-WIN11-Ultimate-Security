#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Module 06: Privacy Cutoff (Recall/Copilot/OneDrive/Telemetry), RAM/Dump Hygiene
               & Enterprise Browser Hardening (Brave, Microsoft Edge, AND Mozilla Firefox).
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [object]$Profile,
    [string]$BackupDir = ""
)

$ErrorActionPreference = "Stop"
. (Join-Path (Split-Path $PSScriptRoot -Parent) "lib\Common.ps1")

Assert-Administrator
if ([string]::IsNullOrWhiteSpace($BackupDir)) { $BackupDir = Get-LatestBackupDirectory }

$prCfg = $Profile.PrivacyAndBrowsers
Write-SecLog -Level SECTION -Message "MODULE 06: PRIVACY CUTOFF, RAM HYGIENE & BRAVE/EDGE/FIREFOX HARDENING"

# 1. Disable Windows Recall & Copilot
if ($prCfg.DisableRecallAndCopilot) {
    $aiPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI"
    Set-HardenedRegistryValue -Path $aiPol -Name "DisableAIDataAnalysis"  -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $aiPol -Name "AllowRecallEnablement"  -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $aiPol -Name "TurnOffSavingSnapshots" -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot" -Name "TurnOffWindowsCopilot" -Value 1 -Type DWord -BackupDir $BackupDir
    try {
        $rf = Get-WindowsOptionalFeature -Online -FeatureName "Recall" -ErrorAction SilentlyContinue
        if ($rf -and $rf.State -eq "Enabled") { Disable-WindowsOptionalFeature -Online -FeatureName "Recall" -NoRestart -ErrorAction SilentlyContinue | Out-Null }
    } catch { }
}

# 2. Disable OneDrive Cloud Sync
if ($prCfg.DisableOneDriveSync) {
    $od = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\OneDrive"
    Set-HardenedRegistryValue -Path $od -Name "DisableFileSyncNGSC"                   -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $od -Name "DisableFileSync"                       -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $od -Name "DisableMeteredNetworkFileSync"         -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $od -Name "DisableLibrariesDefaultSaveToOneDrive" -Value 1 -Type DWord -BackupDir $BackupDir
}

# 3. Telemetry, Cloud Clipboard, Activity History, Web Search & Error Reporting
if ($prCfg.DisableTelemetryAndCloudClipboard) {
    $sysPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"
    Set-HardenedRegistryValue -Path $sysPol -Name "AllowClipboardHistory"     -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $sysPol -Name "AllowCrossDeviceClipboard" -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $sysPol -Name "EnableActivityFeed"        -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $sysPol -Name "PublishUserActivities"     -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $sysPol -Name "UploadUserActivities"      -Value 0 -Type DWord -BackupDir $BackupDir

    $dcPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection"
    Set-HardenedRegistryValue -Path $dcPol -Name "AllowTelemetry"                 -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $dcPol -Name "DoNotShowFeedbackNotifications" -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $dcPol -Name "AllowDeviceNameInTelemetry"     -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $dcPol -Name "LimitDiagnosticLogCollection"   -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $dcPol -Name "LimitDumpCollection"            -Value 1 -Type DWord -BackupDir $BackupDir

    $srch = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search"
    Set-HardenedRegistryValue -Path $srch -Name "AllowCortana"          -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $srch -Name "DisableWebSearch"      -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $srch -Name "ConnectedSearchUseWeb" -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $srch -Name "AllowCloudSearch"      -Value 0 -Type DWord -BackupDir $BackupDir

    Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent"           -Name "DisableWindowsConsumerFeatures" -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo"        -Name "DisabledByGroupPolicy"          -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\SettingSync"            -Name "DisableSettingSync"             -Value 2 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting" -Name "Disabled"                      -Value 1 -Type DWord -BackupDir $BackupDir
}

# 4. RAM & Forensic Dump Hygiene
if ($prCfg.DisableKernelCrashDumps) {
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl" -Name "CrashDumpEnabled" -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl" -Name "SendAlert"        -Value 0 -Type DWord -BackupDir $BackupDir
}
if ($prCfg.ClearPageFileAtShutdown) {
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" -Name "ClearPageFileAtShutdown" -Value 1 -Type DWord -BackupDir $BackupDir
}

# Resolve chosen DoH template for browser consistency
$dohUrl = switch ($Profile.NetworkAndFirewall.DohProvider) {
    "Cloudflare" { "https://security.cloudflare-dns.com/dns-query" }
    "Mullvad"    { "https://dns.mullvad.net/dns-query" }
    default      { "https://dns.quad9.net/dns-query" }
}

# 5. Brave Browser Enterprise Policies
if ($prCfg.HardenBraveGpo) {
    $b = "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave"
    Set-HardenedRegistryValue -Path $b -Name "HttpsOnlyMode"                   -Value "force_enabled"           -Type String -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "WebRtcIPHandling"                -Value "disable_non_proxied_udp" -Type String -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "DnsOverHttpsMode"                -Value "secure"                  -Type String -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "DnsOverHttpsTemplates"           -Value $dohUrl                   -Type String -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "PasswordManagerEnabled"          -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "AutofillAddressEnabled"          -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "AutofillCreditCardEnabled"       -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "SyncDisabled"                    -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "MetricsReportingEnabled"         -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "BlockThirdPartyCookies"          -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "SitePerProcess"                  -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "BackgroundModeEnabled"           -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "DefaultGeolocationSetting"       -Value 2 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "DefaultWebUsbGuardSetting"       -Value 2 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "DefaultWebBluetoothGuardSetting" -Value 2 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "BraveRewardsDisabled"            -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "BraveWalletDisabled"             -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "BraveAIChatEnabled"              -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $b -Name "DownloadRestrictions"            -Value 2 -Type DWord -BackupDir $BackupDir
    Write-SecLog -Level OK -Message "Hardened Brave Browser Enterprise policies."
}

# 6. Microsoft Edge Enterprise Policies
if ($prCfg.HardenEdgeGpo) {
    $e = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"
    Set-HardenedRegistryValue -Path $e -Name "HttpsOnlyMode"                    -Value "force_enabled"           -Type String -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "WebRtcIPHandling"                 -Value "disable_non_proxied_udp" -Type String -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "DnsOverHttpsMode"                 -Value "secure"                  -Type String -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "DnsOverHttpsTemplates"            -Value $dohUrl                   -Type String -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "PasswordManagerEnabled"           -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "AutofillAddressEnabled"           -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "AutofillCreditCardEnabled"        -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "SyncDisabled"                     -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "DiagnosticData"                   -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "BlockThirdPartyCookies"           -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "SitePerProcess"                   -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "TrackingPrevention"               -Value 3 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "EnhanceSecurityMode"              -Value $(if ($prCfg.EdgeDisableJitStrict) { 2 } else { 1 }) -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "HubsSidebarEnabled"               -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "CopilotPageContext"               -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "SmartScreenEnabled"               -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $e -Name "PreventSmartScreenPromptOverride" -Value 1 -Type DWord -BackupDir $BackupDir
    Write-SecLog -Level OK -Message "Hardened Microsoft Edge Enterprise policies."
}

# 7. Mozilla Firefox Enterprise policies.json (if Firefox is installed)
if ($prCfg.HardenFirefoxPolicy -and (Test-Path "C:\Program Files\Mozilla Firefox")) {
    $ffDist = "C:\Program Files\Mozilla Firefox\distribution"
    if (-not (Test-Path -LiteralPath $ffDist)) { New-Item -Path $ffDist -ItemType Directory -Force | Out-Null }
    $ffPolicy = [ordered]@{
        policies = [ordered]@{
            DisableTelemetry          = $true
            DisableFirefoxStudies     = $true
            DisablePocket             = $true
            DisableFirefoxAccounts    = $true
            OfferToSaveLogins         = $false
            PasswordManagerEnabled    = $false
            HttpsOnlyMode             = "force_enabled"
            DNSOverHTTPS              = [ordered]@{ Enabled = $true; ProviderURL = $dohUrl; Locked = $true; Fallback = $false }
            EnableTrackingProtection  = [ordered]@{ Value = $true; Locked = $true; Cryptomining = $true; Fingerprinting = $true }
            Preferences               = [ordered]@{
                "media.peerconnection.enabled"  = [ordered]@{ Value = $false; Status = "locked" }
                "geo.enabled"                   = [ordered]@{ Value = $false; Status = "locked" }
                "network.IDN_show_punycode"     = [ordered]@{ Value = $true;  Status = "locked" }
            }
        }
    }
    $ffPolicy | ConvertTo-Json -Depth 6 | Set-Content -Path (Join-Path $ffDist "policies.json") -Encoding UTF8
    Write-SecLog -Level OK -Message "Hardened Mozilla Firefox via distribution\policies.json."
}

Write-SecLog -Level OK -Message "Module 06 complete."

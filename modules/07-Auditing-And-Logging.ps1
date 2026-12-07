#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Module 07: Adaptive Advanced Auditing, PowerShell Forensics, Event Log Buffers,
               Hyper-V / Windows Sandbox & Optional Sysmon Deployment.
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
if ([string]::IsNullOrWhiteSpace($BackupDir)) { $BackupDir = Get-LatestBackupDirectory }

$fCfg = $Profile.ForensicsAndWatchdog
Write-SecLog -Level SECTION -Message "MODULE 07: AUDITING, POWERSHELL FORENSICS & HYPER-V / SANDBOX"

# 1. Advanced Audit Policy (Locale-Independent Subcategory GUIDs + Self-Healing)
if ($fCfg.EnableAdvancedAuditPolicy) {
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "SCENoApplyLegacyAuditPolicy" -Value 1 -Type DWord -BackupDir $BackupDir
    if ($fCfg.EnableProcessCmdLineAudit) {
        Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Name "ProcessCreationIncludeCmdLine_Enabled" -Value 1 -Type DWord -BackupDir $BackupDir
    }

    $subcats = [ordered]@{
        "{0CCE922B-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # Process Creation
        "{0CCE922C-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "disable" } # Process Termination
        "{0CCE9215-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # Logon
        "{0CCE9216-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "disable" } # Logoff
        "{0CCE9217-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # Account Lockout
        "{0CCE921B-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # Special Logon
        "{0CCE921C-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # Other Logon/Logoff
        "{0CCE923F-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # Credential Validation
        "{0CCE9235-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # User Account Management
        "{0CCE9237-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # Security Group Management
        "{0CCE9228-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # Sensitive Privilege Use
        "{0CCE922F-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # Audit Policy Change
        "{0CCE9230-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # Auth Policy Change
        "{0CCE9232-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # MPSSVC Rule Change
        "{0CCE9210-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # Security State Change
        "{0CCE9211-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # Security System Extension
        "{0CCE9212-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # System Integrity
        "{0CCE9225-69AE-11D9-BED3-505054503030}" = @{ S = "disable"; F = "enable" }  # Filtering Platform Packet Drop
        "{0CCE9226-69AE-11D9-BED3-505054503030}" = @{ S = "disable"; F = "enable" }  # Filtering Platform Connection
        "{0CCE9245-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # Removable Storage
        "{0CCE9227-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # Other Object Access
        "{0CCE922E-69AE-11D9-BED3-505054503030}" = @{ S = "enable";  F = "enable" }  # Plug and Play Events
    }

    $audRes = Invoke-ResilientAction -ActionId "AUDITPOL_SET" -Description "Apply 22 Advanced Audit Policy subcategories" -HintClass "AUDITPOL_LOCALE_OR_CORRUPT" -Action {
        foreach ($kv in $subcats.GetEnumerator()) {
            & auditpol.exe /set /subcategory:"$($kv.Key)" /success:$($kv.Value.S) /failure:$($kv.Value.F) 2>$null | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "auditpol failed on $($kv.Key) with code $LASTEXITCODE" }
        }
    }
    Write-SecLog -Level OK -Message "Configured 22 Advanced Audit Policy subcategories (Success=$($audRes.Success))."
}

# 2. PowerShell ScriptBlock, Module & Local Transcription Logging
if ($fCfg.EnablePowerShellScriptBlockLog) {
    $psSb = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
    Set-HardenedRegistryValue -Path $psSb -Name "EnableScriptBlockLogging"           -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $psSb -Name "EnableScriptBlockInvocationLogging" -Value 1 -Type DWord -BackupDir $BackupDir
    $psMod = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging"
    Set-HardenedRegistryValue -Path $psMod -Name "EnableModuleLogging" -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path (Join-Path $psMod "ModuleNames") -Name "*" -Value "*" -Type String -BackupDir $BackupDir
}
if ($fCfg.EnablePowerShellTranscription) {
    $trDir = Join-Path $script:LogRoot "PS_Transcripts"
    Protect-AdminOnlyDirectory -Path $trDir
    $psTr = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription"
    Set-HardenedRegistryValue -Path $psTr -Name "EnableTranscripting"    -Value 1      -Type DWord  -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $psTr -Name "EnableInvocationHeader" -Value 1      -Type DWord  -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $psTr -Name "OutputDirectory"        -Value $trDir -Type String -BackupDir $BackupDir
}

# 3. Expand Critical Event Log Retention Buffers (Self-Healing)
$secBytes   = [int64]$fCfg.ExpandEventLogsMb * 1MB
$otherBytes = [math]::Max([int64]128MB, [int64]($secBytes / 2))
$channels = @{
    "Security"                                       = $secBytes
    "System"                                         = $otherBytes
    "Application"                                    = $otherBytes
    "Microsoft-Windows-PowerShell/Operational"       = $otherBytes
    "Windows PowerShell"                             = $otherBytes
    "Microsoft-Windows-CodeIntegrity/Operational"    = $otherBytes
    "Microsoft-Windows-AppLocker/MSI and Script"     = $otherBytes
    "Microsoft-Windows-Windows Defender/Operational" = $otherBytes
    "Microsoft-Windows-TaskScheduler/Operational"    = $otherBytes
    "Microsoft-Windows-WMI-Activity/Operational"     = $otherBytes
}
$evRes = Invoke-ResilientAction -ActionId "EVENTLOG_RESIZE" -Description "Resize security event logs ($($fCfg.ExpandEventLogsMb) MB)" -HintClass "EVENT_LOG_SERVICE_ERROR" -Action {
    foreach ($ch in $channels.GetEnumerator()) {
        & wevtutil.exe sl "$($ch.Key)" /e:true /ms:$($ch.Value) 2>$null | Out-Null
    }
}
Write-SecLog -Level OK -Message "Event log channels configured (Security=$($fCfg.ExpandEventLogsMb)MB)."

# 4. Self-Healing Hyper-V & Windows Sandbox Feature Enablement
if ($Profile.AppsAndWdac.EnableHyperVAndSandbox) {
    foreach ($featName in @("Microsoft-Hyper-V-All", "Containers-DisposableClientVM")) {
        $fRes = Invoke-ResilientAction -ActionId "FEAT_$featName" -Description "Enable Windows feature $featName" -HintClass "DISM_FEATURE_FAILED" -MaxAttempts 3 -Action {
            param($c)
            $feat = Get-WindowsOptionalFeature -Online -FeatureName $featName -ErrorAction Stop
            if ($feat -and $feat.State -ne "Enabled") {
                if ($c.ContainsKey("UseDismExeFallback") -and $c["UseDismExeFallback"]) {
                    & dism.exe /Online /Enable-Feature /FeatureName:$featName /All /NoRestart 2>$null | Out-Null
                } else {
                    Enable-WindowsOptionalFeature -Online -FeatureName $featName -All -NoRestart -ErrorAction Stop | Out-Null
                }
            }
        }
        if ($fRes.Success) { Write-SecLog -Level OK -Message "Isolation feature enabled: $featName" }
        else { Write-SecLog -Level WARN -Message "Feature '$featName' warning (verify VT-x/AMD-V in BIOS): $($fRes.LastError)" }
    }
}

# 5. Optional Offline Sysmon64 Deployment (if binary path provided in profile)
if ($fCfg.InstallSysmon -and -not [string]::IsNullOrWhiteSpace($fCfg.SysmonBinaryPath) -and (Test-Path -LiteralPath $fCfg.SysmonBinaryPath)) {
    & (Join-Path $repoRoot "tools\Install-Sysmon.ps1") -SysmonBinaryPath $fCfg.SysmonBinaryPath
}

Write-SecLog -Level OK -Message "Module 07 complete."

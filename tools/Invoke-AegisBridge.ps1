#Requires -Version 5.1
<#
.SYNOPSIS
    AEGIS-WIN11 Structured JSON Connector / Plugin Bridge for AI Agents, SIEMs & Automation.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Exposes read-only JSON endpoints so Antigravity skills, MCP servers, SIEM collectors,
    and external orchestration plugins can inspect profiles, audit posture, and remediation
    traces cleanly without brittle screen-scraping.
.EXAMPLE
    .\Invoke-AegisBridge.ps1 -Command profiles
    .\Invoke-AegisBridge.ps1 -Command status
    .\Invoke-AegisBridge.ps1 -Command remediation-trace
    .\Invoke-AegisBridge.ps1 -Command validate-profile -ProfilePath ..\profiles\tier5-ultra-ultimate-extreme.json
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("profiles", "status", "remediation-trace", "latest-audit", "validate-profile")]
    [string]$Command,

    [string]$ProfilePath = ""
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path $PSScriptRoot -Parent

switch ($Command) {
    "profiles" {
        $profDir = Join-Path $repoRoot "profiles"
        $list = Get-ChildItem -Path $profDir -Filter "tier*.json" | Sort-Object Name | ForEach-Object {
            $j = Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json
            [ordered]@{
                File        = $_.Name
                TierLevel   = $j.TierLevel
                TierName    = $j.TierName
                Description = $j.Description
                WdacMode    = $j.AppsAndWdac.WdacMode
                Firewall    = $j.NetworkAndFirewall.FirewallMode
                UsbPolicy   = $j.Hardware.UsbPolicy
                AsrMode     = $j.DefenderAndExploit.AsrMode
            }
        }
        [ordered]@{ Project = "AEGIS-WIN11"; Version = "1.0.0"; Builder = "M M Taufiqur Rahman (Bangladesh)"; Profiles = @($list) } | ConvertTo-Json -Depth 6
    }

    "status" {
        function Get-BridgeReg { param([string]$P, [string]$N) try { return (Get-ItemProperty -LiteralPath $P -Name $N -ErrorAction Stop).$N } catch { return $null } }
        $ed   = Get-BridgeReg "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "EditionID"
        $ver  = Get-BridgeReg "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "DisplayVersion"
        $bld  = Get-BridgeReg "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" "CurrentBuild"
        $sb   = Get-BridgeReg "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State" "UEFISecureBootEnabled"
        $vbs  = Get-BridgeReg "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard" "EnableVirtualizationBasedSecurity"
        $ppl  = Get-BridgeReg "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" "RunAsPPL"
        $usb  = Get-BridgeReg "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR" "Start"
        $rdp  = Get-BridgeReg "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" "fDenyTSConnections"
        $rec  = Get-BridgeReg "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI" "DisableAIDataAnalysis"
        [ordered]@{
            Project             = "AEGIS-WIN11"
            Version             = "1.0.0"
            Builder             = "M M Taufiqur Rahman (Bangladesh)"
            Timestamp           = (Get-Date).ToString("o")
            WindowsEdition      = $ed
            WindowsVersion      = $ver
            Build               = $bld
            SecureBootEnabled   = ($sb -eq 1)
            VbsConfigured       = ($vbs -eq 1)
            LsaRunAsPpl         = $ppl
            UsbStorStart        = $usb
            RdpDenied           = ($rdp -eq 1)
            RecallDisabled      = ($rec -eq 1)
            ActiveProfileExists = (Test-Path (Join-Path $repoRoot "profiles\active-profile.json"))
        } | ConvertTo-Json -Depth 4
    }

    "remediation-trace" {
        $traceFile = "C:\SecOps\Logs\remediation_trace.json"
        if (Test-Path -LiteralPath $traceFile) {
            Get-Content -LiteralPath $traceFile -Raw
        } else {
            [ordered]@{ Status = "No remediation trace recorded yet"; Path = $traceFile } | ConvertTo-Json
        }
    }

    "latest-audit" {
        $auditDir = "C:\SecOps\Logs\Audits"
        $latest = if (Test-Path -LiteralPath $auditDir) {
            Get-ChildItem -Path $auditDir -Filter "audit_*.json" | Sort-Object Name -Descending | Select-Object -First 1
        } else { $null }
        if ($latest) {
            Get-Content -LiteralPath $latest.FullName -Raw
        } else {
            [ordered]@{ Status = "No audit report found yet"; Hint = "Run Invoke-SecurityAudit.ps1 as Administrator." } | ConvertTo-Json
        }
    }

    "validate-profile" {
        if ([string]::IsNullOrWhiteSpace($ProfilePath) -or -not (Test-Path -LiteralPath $ProfilePath)) {
            throw "Specify a valid -ProfilePath to validate."
        }
        $p = Get-Content -LiteralPath $ProfilePath -Raw | ConvertFrom-Json
        $requiredSections = @("Execution","Identity","KernelAndBitLocker","Hardware","DefenderAndExploit","NetworkAndFirewall","AppsAndWdac","PrivacyAndBrowsers","ForensicsAndWatchdog")
        $missing = @($requiredSections | Where-Object { -not ($p.PSObject.Properties.Name -contains $_) })
        [ordered]@{
            Valid           = ($missing.Count -eq 0 -and $p.TierLevel -ge 1 -and $p.TierLevel -le 5)
            ProfilePath     = $ProfilePath
            TierLevel       = $p.TierLevel
            TierName        = $p.TierName
            MissingSections = $missing
        } | ConvertTo-Json -Depth 4
    }
}

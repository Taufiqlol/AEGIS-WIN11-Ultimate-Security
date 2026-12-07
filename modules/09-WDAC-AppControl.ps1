#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Module 09 (RUNS LAST): Adaptive Self-Healing WDAC (App Control for Business).
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Supports Disabled | Audit | Enforced modes.
    Includes autonomous multi-strategy remediation for VSS shadow copy locks (-NoShadowCopy),
    per-file rule fallback, missing inbox templates, and CiTool/CIM refresh fallbacks.
    Always includes a tamper-evident SHA-256 Hash Supplemental Policy for C:\SecOps\Aegis\
    so Admin Watchdog, Audit, Toggle, KillSwitch, and Rollback scripts execute cleanly
    under strict WDAC Script Enforcement while resisting modification.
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

$wdacCfg = $Profile.AppsAndWdac
Write-SecLog -Level SECTION -Message "MODULE 09: WDAC APP CONTROL ($($wdacCfg.WdacMode))"

if ($wdacCfg.WdacMode -eq "Disabled") {
    Write-SecLog -Level INFO -Message "WDAC set to Disabled by active profile; skipping policy deployment."
    return
}

if (-not (Get-Command New-CIPolicy -ErrorAction SilentlyContinue)) {
    Import-Module ConfigCI -ErrorAction SilentlyContinue
    if (-not (Get-Command New-CIPolicy -ErrorAction SilentlyContinue)) {
        throw "ConfigCI module unavailable on this OS build."
    }
}

$wdacWorkDir = Join-Path $script:WdacRoot ("Build_" + (Get-Date).ToString("yyyyMMdd_HHmmss"))
Protect-AdminOnlyDirectory -Path $wdacWorkDir

# 1. Locate Official Base Template with Resilient Fallback Chain
$baseXmlPath = Join-Path $wdacWorkDir "BasePolicy.xml"
$templates = @(
    "C:\Windows\schemas\CodeIntegrity\ExamplePolicies\DefaultWindows_Enforced.xml",
    "C:\Windows\schemas\CodeIntegrity\ExamplePolicies\AllowMicrosoft.xml",
    "C:\Windows\schemas\CodeIntegrity\ExamplePolicies\DefaultWindows_Audit.xml"
)
$chosenTemplate = $templates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1

if ($chosenTemplate) {
    Copy-Item -LiteralPath $chosenTemplate -Destination $baseXmlPath -Force
    Write-SecLog -Level INFO -Message "Base WDAC template: $chosenTemplate"
} else {
    Write-SecLog -Level WARN -Message "No inbox WDAC template found; synthesizing Base Policy from C:\Windows\System32..."
    New-CIPolicy -ScanPath "C:\Windows\System32" -FilePath $baseXmlPath -Level Publisher -Fallback Hash -UserPEs -NoShadowCopy -MultiplePolicyFormat | Out-Null
}

Set-CIPolicyIdInfo -FilePath $baseXmlPath -ResetPolicyID -PolicyName "AEGIS-Win11-Base-Tier$($Profile.TierLevel)" -PolicyId "AegisBase-v1"
Set-CIPolicyVersion -FilePath $baseXmlPath -Version "10.0.1.0"

# Configure Base Policy Rule Options
Set-RuleOption -FilePath $baseXmlPath -Option 0  # Enabled:UMCI
Set-RuleOption -FilePath $baseXmlPath -Option 2  # Required:WHQL
Set-RuleOption -FilePath $baseXmlPath -Option 6  # Enabled:Unsigned System Integrity Policy
Set-RuleOption -FilePath $baseXmlPath -Option 9  # Enabled:Advanced Boot Options Menu
Set-RuleOption -FilePath $baseXmlPath -Option 10 # Enabled:Boot Audit on Failure (anti-brick parachute)
Set-RuleOption -FilePath $baseXmlPath -Option 12 # Required:Enforce Store Applications
Set-RuleOption -FilePath $baseXmlPath -Option 16 # Enabled:Update Policy No Reboot
Set-RuleOption -FilePath $baseXmlPath -Option 17 # Enabled:Allow Supplemental Policies
Set-RuleOption -FilePath $baseXmlPath -Option 19 # Enabled:Dynamic Code Security

if ($wdacCfg.EnforceScriptIntegrity) {
    Set-RuleOption -FilePath $baseXmlPath -Option 11 -Delete # Enforce Script Integrity
} else {
    Set-RuleOption -FilePath $baseXmlPath -Option 11         # Disabled:Script Enforcement
}

if ($wdacCfg.WdacMode -eq "Audit") {
    Set-RuleOption -FilePath $baseXmlPath -Option 3
    Write-SecLog -Level OK -Message "Base WDAC policy configured in AUDIT mode."
} else {
    Set-RuleOption -FilePath $baseXmlPath -Option 3 -Delete
    Write-SecLog -Level OK -Message "Base WDAC policy configured in IMMEDIATE ENFORCED mode (BootAuditOnFailure parachute active)."
}

[xml]$baseDoc = Get-Content -LiteralPath $baseXmlPath
$basePolicyId = $baseDoc.SiPolicy.PolicyID.Trim()
$baseCipPath  = Join-Path $wdacWorkDir "$basePolicyId.cip"
ConvertFrom-CIPolicy -XmlFilePath $baseXmlPath -BinaryFilePath $baseCipPath | Out-Null

$deployedPolicies = New-Object System.Collections.Generic.List[hashtable]
$deployedPolicies.Add(@{ Name = "AEGIS-Base"; PolicyId = $basePolicyId; CipPath = $baseCipPath })

# 2. Supplemental Policy #1: Approved Applications (Publisher + Hash Fallback, Self-Healing Scan)
$approved = Get-ApprovedApplicationPaths -AllowedCategories $wdacCfg.AllowedAppCategories -AdditionalPaths $wdacCfg.ExtraAllowedExecutables
$scanDirs = New-Object System.Collections.Generic.List[string]
foreach ($app in $approved) {
    if (-not [string]::IsNullOrWhiteSpace($app.Dir) -and (Test-Path -LiteralPath $app.Dir) -and -not $scanDirs.Contains($app.Dir)) {
        $scanDirs.Add($app.Dir)
    }
}
if (Test-Path -LiteralPath "C:\SecOps\Sysmon") { $scanDirs.Add("C:\SecOps\Sysmon") }

$partXmls = New-Object System.Collections.Generic.List[string]
$idx = 0
foreach ($dir in $scanDirs) {
    $idx++
    $partXml = Join-Path $wdacWorkDir "AppPart_$idx.xml"
    $scanCtx = @{ Dir = $dir; OutXml = $partXml }

    $sRes = Invoke-ResilientAction -ActionId "WDAC_SCAN_$idx" -Description "Scan approved directory '$dir'" -Context $scanCtx -HintClass "WDAC_SCAN_OR_POLICY_ERROR" -MaxAttempts 3 -Action {
        param($c)
        if ($c.ContainsKey("WdacPerFileFallback") -and $c["WdacPerFileFallback"]) {
            $exes = @(Get-ChildItem -LiteralPath $c.Dir -Include "*.exe","*.dll" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 40 -ExpandProperty FullName)
            if ($exes.Count -gt 0) {
                $rules = New-CIPolicyRule -DriverFilePath $exes -Level Publisher -Fallback Hash
                New-CIPolicy -Rules $rules -FilePath $c.OutXml -UserPEs -MultiplePolicyFormat -ErrorAction Stop | Out-Null
            }
        } elseif ($c.ContainsKey("WdacNoShadowCopy") -and $c["WdacNoShadowCopy"]) {
            New-CIPolicy -ScanPath $c.Dir -FilePath $c.OutXml -Level Publisher -Fallback Hash -UserPEs -NoShadowCopy -MultiplePolicyFormat -ErrorAction Stop | Out-Null
        } else {
            New-CIPolicy -ScanPath $c.Dir -FilePath $c.OutXml -Level Publisher -Fallback Hash -UserPEs -MultiplePolicyFormat -ErrorAction Stop | Out-Null
        }
    }
    if ($sRes.Success -and (Test-Path -LiteralPath $partXml)) {
        $partXmls.Add($partXml)
    }
}

if ($partXmls.Count -gt 0) {
    $appsSuppXml = Join-Path $wdacWorkDir "ApprovedApps_Supplemental.xml"
    if ($partXmls.Count -eq 1) { Copy-Item -LiteralPath $partXmls[0] -Destination $appsSuppXml -Force }
    else { Merge-CIPolicy -PolicyPaths $partXmls.ToArray() -OutputFilePath $appsSuppXml | Out-Null }

    Set-CIPolicyIdInfo -FilePath $appsSuppXml -SupplementsBasePolicyID $basePolicyId -PolicyName "AEGIS-ApprovedApps-Supplemental" -PolicyId "AegisApps-v1"
    Set-CIPolicyVersion -FilePath $appsSuppXml -Version "10.0.1.0"
    Set-RuleOption -FilePath $appsSuppXml -Option 6
    Set-RuleOption -FilePath $appsSuppXml -Option 3 -Delete

    [xml]$appsDoc = Get-Content -LiteralPath $appsSuppXml
    $appsId       = $appsDoc.SiPolicy.PolicyID.Trim()
    $appsCip      = Join-Path $wdacWorkDir "$appsId.cip"
    ConvertFrom-CIPolicy -XmlFilePath $appsSuppXml -BinaryFilePath $appsCip | Out-Null
    $deployedPolicies.Add(@{ Name = "AEGIS-ApprovedApps-Supplemental"; PolicyId = $appsId; CipPath = $appsCip })
    Write-SecLog -Level OK -Message "Built ApprovedApps Supplemental Policy ($appsId) across $($partXmls.Count) directories."
}

# 3. Supplemental Policy #2: Tamper-Evident SHA-256 Hash Allowlist for C:\SecOps\Aegis
if ($wdacCfg.IncludeAdminScriptsHashPolicy -and (Test-Path -LiteralPath $script:ToolsRoot)) {
    $adminXml = Join-Path $wdacWorkDir "AegisAdminScripts_Supplemental.xml"
    $aRes = Invoke-ResilientAction -ActionId "WDAC_ADMIN_SCRIPTS" -Description "Hash-allowlist C:\SecOps\Aegis admin scripts" -HintClass "WDAC_SCAN_OR_POLICY_ERROR" -MaxAttempts 2 -Action {
        param($c)
        New-CIPolicy -ScanPath $script:ToolsRoot -FilePath $adminXml -Level Hash -UserPEs -NoShadowCopy -MultiplePolicyFormat -ErrorAction Stop | Out-Null
    }
    if ($aRes.Success -and (Test-Path -LiteralPath $adminXml)) {
        Set-CIPolicyIdInfo -FilePath $adminXml -SupplementsBasePolicyID $basePolicyId -PolicyName "AEGIS-AdminScripts-Supplemental" -PolicyId "AegisAdmin-v1"
        Set-CIPolicyVersion -FilePath $adminXml -Version "10.0.1.0"
        Set-RuleOption -FilePath $adminXml -Option 6
        Set-RuleOption -FilePath $adminXml -Option 3 -Delete

        [xml]$admDoc = Get-Content -LiteralPath $adminXml
        $admId       = $admDoc.SiPolicy.PolicyID.Trim()
        $admCip      = Join-Path $wdacWorkDir "$admId.cip"
        ConvertFrom-CIPolicy -XmlFilePath $adminXml -BinaryFilePath $admCip | Out-Null
        $deployedPolicies.Add(@{ Name = "AEGIS-AdminScripts-Supplemental"; PolicyId = $admId; CipPath = $admCip })
        Write-SecLog -Level OK -Message "Built tamper-evident SHA-256 AdminScripts Supplemental Policy ($admId)."
    }
}

# 4. Clean Old AEGIS Policies & Deploy Active .cip Policies Live via CiTool (+ CIM Fallback)
$activeDir    = "C:\Windows\System32\CodeIntegrity\CiPolicies\Active"
$manifestPath = Join-Path $script:WdacRoot "deployed_policy_ids.json"
if (-not (Test-Path -LiteralPath $activeDir)) { New-Item -Path $activeDir -ItemType Directory -Force | Out-Null }

if (Test-Path -LiteralPath $manifestPath) {
    try {
        foreach ($oldId in @(Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json)) {
            $trimId = $oldId.ToString().Trim()
            if (-not [string]::IsNullOrWhiteSpace($trimId)) {
                & CiTool.exe --remove-policy $trimId -json 2>$null | Out-Null
                $oldCip = Join-Path $activeDir "$trimId.cip"
                if (Test-Path -LiteralPath $oldCip) { Remove-Item -LiteralPath $oldCip -Force -ErrorAction SilentlyContinue }
            }
        }
    } catch { }
}

$newIds = @()
foreach ($pol in $deployedPolicies) {
    $destCip = Join-Path $activeDir "$($pol.PolicyId).cip"
    Copy-Item -LiteralPath $pol.CipPath -Destination $destCip -Force
    $dCtx = @{ LastCipPath = $destCip }
    $dRes = Invoke-ResilientAction -ActionId "WDAC_DEPLOY_$($pol.Name)" -Description "Activate WDAC policy $($pol.Name)" -Context $dCtx -HintClass "WDAC_SCAN_OR_POLICY_ERROR" -MaxAttempts 2 -Action {
        param($c)
        & CiTool.exe --update-policy $c.LastCipPath -json 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "CiTool --update-policy returned $LASTEXITCODE" }
    }
    $newIds += $pol.PolicyId
    Write-SecLog -Level OK -Message "Activated WDAC policy: $($pol.Name) ($($pol.PolicyId), LiveRefresh=$($dRes.Success))."
}

[ordered]@{
    BasePolicyId = $basePolicyId
    BuildDir     = $wdacWorkDir
    UpdatedAt    = (Get-Date).ToString("o")
    Mode         = $wdacCfg.WdacMode
    TierLevel    = $Profile.TierLevel
} | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $script:WdacRoot "base_policy_meta.json") -Encoding UTF8

$newIds | ConvertTo-Json | Set-Content -Path $manifestPath -Encoding UTF8
Write-SecLog -Level OK -Message "Module 09 complete."

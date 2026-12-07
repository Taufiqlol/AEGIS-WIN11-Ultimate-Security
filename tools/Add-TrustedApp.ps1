#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Approves a new trusted application or folder under AEGIS WDAC, Controlled Folder Access,
    and (optionally) Default-Deny Outbound Firewall.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string]$Path,
    [Parameter(Mandatory = $true)] [string]$Name,
    [ValidateSet("Publisher", "Hash")] [string]$TrustLevel = "Publisher",
    [string]$ExecutableForFirewall = "",
    [int[]]$AllowOutboundPorts = @(),
    [switch]$AllowUdp,
    [switch]$AllowControlledFolderAccess,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $repoRoot "lib\Common.ps1")

Assert-Administrator
Initialize-SecOpsDirectories

if (-not (Test-Path -LiteralPath $Path)) { throw "Target path not found: $Path" }

$metaPath = Join-Path $script:WdacRoot "base_policy_meta.json"
if (-not (Test-Path -LiteralPath $metaPath)) {
    throw "WDAC base policy metadata missing ($metaPath). Deploy WDAC via module 09 first."
}

$baseMeta     = Get-Content -LiteralPath $metaPath -Raw | ConvertFrom-Json
$basePolicyId = $baseMeta.BasePolicyId.Trim()
$safeName     = ($Name -replace '[^a-zA-Z0-9_-]', '')

Write-SecLog -Level SECTION -Message "AEGIS APPROVE TRUSTED APP: $safeName"

$inspectFile = $Path
if ((Get-Item -LiteralPath $Path).PSIsContainer) {
    if (-not [string]::IsNullOrWhiteSpace($ExecutableForFirewall) -and (Test-Path -LiteralPath $ExecutableForFirewall)) {
        $inspectFile = $ExecutableForFirewall
    } else {
        $firstExe = Get-ChildItem -LiteralPath $Path -Filter "*.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($firstExe) { $inspectFile = $firstExe.FullName }
    }
}

if (Test-Path -LiteralPath $inspectFile -PathType Leaf) {
    $sig        = Get-AuthenticodeSignature -FilePath $inspectFile
    $signerSubj = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "<Unsigned>" }
    $hash       = (Get-FileHash -LiteralPath $inspectFile -Algorithm SHA256).Hash
    Write-SecLog -Level INFO -Message "Sample Binary : $inspectFile"
    Write-SecLog -Level INFO -Message "Signature     : $($sig.Status) | Signer: $signerSubj"
    Write-SecLog -Level INFO -Message "SHA-256       : $hash"
}

if (-not $Force) {
    $ans = Read-Host "Approve '$Path' at WDAC level '$TrustLevel'? [Y/n]"
    if (-not ([string]::IsNullOrWhiteSpace($ans) -or $ans -match '^[Yy]')) {
        Write-SecLog -Level WARN -Message "Cancelled by operator."
        return
    }
}

$suppDir = Join-Path $script:WdacRoot "Supplemental"
Protect-AdminOnlyDirectory -Path $suppDir
$stamp   = (Get-Date).ToString("yyyyMMdd_HHmmss")
$xmlOut  = Join-Path $suppDir "Supp_${safeName}_${stamp}.xml"

if ((Get-Item -LiteralPath $Path).PSIsContainer) {
    New-CIPolicy -ScanPath $Path -FilePath $xmlOut -Level $TrustLevel -Fallback Hash -UserPEs -NoShadowCopy -MultiplePolicyFormat | Out-Null
} else {
    $rules = New-CIPolicyRule -DriverFilePath $Path -Level $TrustLevel -Fallback Hash
    New-CIPolicy -Rules $rules -FilePath $xmlOut -UserPEs -MultiplePolicyFormat | Out-Null
}

Set-CIPolicyIdInfo -FilePath $xmlOut -SupplementsBasePolicyID $basePolicyId -PolicyName "AEGIS-Supp-$safeName" -PolicyId "Aegis-$safeName"
Set-CIPolicyVersion -FilePath $xmlOut -Version "10.0.1.0"
Set-RuleOption -FilePath $xmlOut -Option 6
Set-RuleOption -FilePath $xmlOut -Option 3 -Delete

[xml]$doc = Get-Content -LiteralPath $xmlOut
$suppId   = $doc.SiPolicy.PolicyID.Trim()
$cipOut   = Join-Path $suppDir "$suppId.cip"
ConvertFrom-CIPolicy -XmlFilePath $xmlOut -BinaryFilePath $cipOut | Out-Null

$activeCip = Join-Path "C:\Windows\System32\CodeIntegrity\CiPolicies\Active" "$suppId.cip"
Copy-Item -LiteralPath $cipOut -Destination $activeCip -Force
& CiTool.exe --update-policy $activeCip -json 2>$null | Out-Null
Write-SecLog -Level OK -Message "Deployed WDAC Supplemental Policy '$safeName' ($suppId)."

$manifestPath = Join-Path $script:WdacRoot "deployed_policy_ids.json"
$existingIds  = if (Test-Path -LiteralPath $manifestPath) { @(Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json) } else { @() }
if ($existingIds -notcontains $suppId) {
    $existingIds += $suppId
    $existingIds | ConvertTo-Json | Set-Content -Path $manifestPath -Encoding UTF8
}

$fwExe = if (-not [string]::IsNullOrWhiteSpace($ExecutableForFirewall)) { $ExecutableForFirewall } elseif (Test-Path -LiteralPath $Path -PathType Leaf) { $Path } else { "" }

if ($AllowControlledFolderAccess -and -not [string]::IsNullOrWhiteSpace($fwExe) -and (Test-Path -LiteralPath $fwExe -PathType Leaf)) {
    Add-MpPreference -ControlledFolderAccessAllowedApplications $fwExe -ErrorAction SilentlyContinue
    Write-SecLog -Level OK -Message "Added '$fwExe' to Controlled Folder Access allowlist."
}

if ($AllowOutboundPorts.Count -gt 0 -and -not [string]::IsNullOrWhiteSpace($fwExe) -and (Test-Path -LiteralPath $fwExe -PathType Leaf)) {
    $portStrings = @($AllowOutboundPorts | ForEach-Object { $_.ToString() })
    New-NetFirewallRule -DisplayName "AEGIS: Allow App - $safeName (TCP)" -Group "AEGIS-Hardening" `
                        -Direction Outbound -Action Allow -Enabled True -Profile Any `
                        -Protocol TCP -RemotePort $portStrings -Program $fwExe | Out-Null
    if ($AllowUdp) {
        New-NetFirewallRule -DisplayName "AEGIS: Allow App - $safeName (UDP)" -Group "AEGIS-Hardening" `
                            -Direction Outbound -Action Allow -Enabled True -Profile Any `
                            -Protocol UDP -RemotePort $portStrings -Program $fwExe | Out-Null
    }
    Write-SecLog -Level OK -Message "Added Firewall outbound rules for '$fwExe' (Ports: $($portStrings -join ','))."
}

#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Offline-ready Sysmon64 installer/updater with Microsoft Authenticode & SHA-256 verification.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string]$SysmonBinaryPath,
    [string]$ExpectedSha256 = "",
    [string]$ConfigPath = ""
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $repoRoot "lib\Common.ps1")

Assert-Administrator
Initialize-SecOpsDirectories

if (-not (Test-Path -LiteralPath $SysmonBinaryPath)) { throw "Sysmon binary not found: $SysmonBinaryPath" }
if ([string]::IsNullOrWhiteSpace($ConfigPath)) { $ConfigPath = Join-Path $repoRoot "config\sysmon-hardened-config.xml" }
if (-not (Test-Path -LiteralPath $ConfigPath)) { throw "Sysmon XML config not found: $ConfigPath" }

Write-SecLog -Level SECTION -Message "AEGIS SYSMON64 FORENSIC DEPLOYMENT"

$sig        = Get-AuthenticodeSignature -FilePath $SysmonBinaryPath
$signerSubj = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "<Unsigned>" }
if ($sig.Status -ne "Valid" -or ($signerSubj -notmatch "CN=Microsoft Corporation")) {
    throw "SECURITY ABORT: '$SysmonBinaryPath' failed Microsoft Authenticode check! Status=$($sig.Status), Subject=$signerSubj"
}
Write-SecLog -Level OK -Message "Verified valid Microsoft Corporation signature on Sysmon64.exe."

$actualHash = (Get-FileHash -LiteralPath $SysmonBinaryPath -Algorithm SHA256).Hash
Write-SecLog -Level INFO -Message "Sysmon64.exe SHA-256: $actualHash"
if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256) -and ($actualHash -ne $ExpectedSha256.Trim().ToUpperInvariant())) {
    throw "SECURITY ABORT: SHA-256 mismatch! Expected=$ExpectedSha256, Actual=$actualHash"
}

[void]([xml](Get-Content -LiteralPath $ConfigPath -Raw))

$sysmonDir = "C:\SecOps\Sysmon"
Protect-AdminOnlyDirectory -Path $sysmonDir
$destBin = Join-Path $sysmonDir "Sysmon64.exe"
$destCfg = Join-Path $sysmonDir "sysmon-hardened-config.xml"
Copy-Item -LiteralPath $SysmonBinaryPath -Destination $destBin -Force
Copy-Item -LiteralPath $ConfigPath       -Destination $destCfg -Force

$existingSvc = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
if ($existingSvc) {
    & $destBin -c $destCfg
} else {
    & $destBin -accepteula -i $destCfg
}
if ($LASTEXITCODE -ne 0) { throw "Sysmon64 exited with code $LASTEXITCODE" }

& wevtutil.exe sl "Microsoft-Windows-Sysmon/Operational" /e:true /ms:268435456 2>$null | Out-Null
Write-SecLog -Level OK -Message "Sysmon64 active and logging (256 MB ring buffer)."

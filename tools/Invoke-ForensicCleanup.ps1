#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Safe Local Operational Artifact & Cache Hygiene Tool.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Flushes DNS resolver cache, clears clipboard, clears Windows Temp & Recent/JumpList
    MRU artifacts without touching user documents or system binaries.
    Optionally wipes free disk space on a specified volume using native cipher.exe /w.
#>

[CmdletBinding()]
param(
    [switch]$WipeFreeSpaceOnC
)

$ErrorActionPreference = "Continue"
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $repoRoot "lib\Common.ps1")

Assert-Administrator
Write-SecLog -Level SECTION -Message "AEGIS OPERATIONAL ARTIFACT CLEANUP"

# 1. Flush DNS Cache & ARP cache
Clear-DnsClientCache -ErrorAction SilentlyContinue
& ipconfig.exe /flushdns 2>$null | Out-Null
Write-SecLog -Level OK -Message "Flushed DNS resolver cache."

# 2. Clear Clipboard
try { Set-Clipboard -Value $null -ErrorAction SilentlyContinue } catch { }
Write-SecLog -Level OK -Message "Cleared system clipboard."

# 3. Clean System Temp & User Temp / Recent MRU artifacts
$cleanDirs = @("C:\Windows\Temp")
foreach ($uDir in @(Get-ChildItem "C:\Users" -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @("Public","Default","Default User","All Users") })) {
    $cleanDirs += (Join-Path $uDir.FullName "AppData\Local\Temp")
    $cleanDirs += (Join-Path $uDir.FullName "AppData\Roaming\Microsoft\Windows\Recent")
}

$removed = 0
foreach ($d in $cleanDirs) {
    if (Test-Path -LiteralPath $d) {
        Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue | ForEach-Object {
            try {
                Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction Stop
                $removed++
            } catch { }
        }
    }
}
Write-SecLog -Level OK -Message "Purged $removed transient temp/recent MRU items."

if ($WipeFreeSpaceOnC) {
    Write-SecLog -Level WARN -Message "Running native cipher.exe /w:C:\TempWipe (overwrite free unallocated space - may take several minutes)..."
    $wipeDir = "C:\SecOps\FreeSpaceWipe"
    New-Item -Path $wipeDir -ItemType Directory -Force | Out-Null
    & cipher.exe /w:$wipeDir
    Remove-Item -LiteralPath $wipeDir -Force -ErrorAction SilentlyContinue
    Write-SecLog -Level OK -Message "Completed free-space zeroing pass."
}

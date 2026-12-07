#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Deactivates the AEGIS VPN Kill-Switch while preserving the Default-Deny Outbound Firewall.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $repoRoot "lib\Common.ps1")

Assert-Administrator
Write-SecLog -Level SECTION -Message "DEACTIVATING VPN KILL-SWITCH"

Get-NetFirewallRule -Group "AEGIS-VpnKillSwitch" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue

$unpinned = 0
foreach ($rule in @(Get-NetFirewallRule -Group "AEGIS-Hardening" -Direction Outbound -Action Allow -ErrorAction SilentlyContinue)) {
    Set-NetFirewallRule -Name $rule.Name -InterfaceAlias Any
    $unpinned++
}

Write-SecLog -Level OK -Message "Unpinned $unpinned rules back to Any interface (Default-Deny Firewall remains active)."

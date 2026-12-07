#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Activates a strict OS-level Windows Firewall VPN Kill-Switch.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Pins all AEGIS-Hardening outbound rules exclusively to the active VPN adapter so
    zero non-VPN packets can leak onto Wi-Fi/Ethernet if the VPN drops.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string]$VpnInterfaceAlias,
    [Parameter(Mandatory = $true)] [string]$VpnExecutable,
    [string[]]$VpnServerIPs = @("Any"),
    [string[]]$VpnUdpPorts  = @("51820", "1194", "443", "53"),
    [string[]]$VpnTcpPorts  = @("443")
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $repoRoot "lib\Common.ps1")

Assert-Administrator
Write-SecLog -Level SECTION -Message "AEGIS STRICT OS-LEVEL VPN KILL-SWITCH"

$vpnNic = Get-NetAdapter -Name $VpnInterfaceAlias -ErrorAction SilentlyContinue
if (-not $vpnNic) {
    $avail = (Get-NetAdapter | Select-Object -ExpandProperty Name) -join ", "
    throw "VPN adapter '$VpnInterfaceAlias' not found. Connect VPN first. Available adapters: $avail"
}
if (-not (Test-Path -LiteralPath $VpnExecutable -PathType Leaf)) {
    throw "VPN executable not found: $VpnExecutable"
}

Get-NetFirewallRule -Group "AEGIS-VpnKillSwitch" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue

$pinned = 0
foreach ($rule in @(Get-NetFirewallRule -Group "AEGIS-Hardening" -Direction Outbound -Action Allow -ErrorAction SilentlyContinue)) {
    if ($rule.DisplayName -match "Loopback|DHCP|VPN") { continue }
    Set-NetFirewallRule -Name $rule.Name -InterfaceAlias $VpnInterfaceAlias
    $pinned++
}
Write-SecLog -Level OK -Message "Pinned $pinned outbound rules strictly to VPN interface '$VpnInterfaceAlias'."

New-NetFirewallRule -DisplayName "AEGIS-VPN: Allow Tunnel UDP" -Group "AEGIS-VpnKillSwitch" `
                    -Direction Outbound -Action Allow -Enabled True -Profile Any `
                    -Protocol UDP -RemotePort $VpnUdpPorts -RemoteAddress $VpnServerIPs -Program $VpnExecutable | Out-Null

New-NetFirewallRule -DisplayName "AEGIS-VPN: Allow Tunnel TCP" -Group "AEGIS-VpnKillSwitch" `
                    -Direction Outbound -Action Allow -Enabled True -Profile Any `
                    -Protocol TCP -RemotePort $VpnTcpPorts -RemoteAddress $VpnServerIPs -Program $VpnExecutable | Out-Null

foreach ($pnic in @(Get-NetAdapter | Where-Object { $_.Name -ne $VpnInterfaceAlias })) {
    Disable-NetAdapterBinding -Name $pnic.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
}

Write-SecLog -Level OK -Message "VPN Kill-Switch ACTIVE. Zero non-VPN traffic can leave physical interfaces."

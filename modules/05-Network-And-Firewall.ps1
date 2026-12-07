#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Module 05: Adaptive Windows Firewall (InboundBlock / DefaultDenyOutbound / AirGapped),
               Encrypted DoH DNS (Quad9/Cloudflare/Mullvad), Protocol Lockdown & HOSTS Sinkhole.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Self-heals Firewall/BFE service errors, DoH registration conflicts (with netsh dns fallback),
    and adapter glitches. Applies reversible telemetry HOSTS sinkhole when enabled by profile.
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

$netCfg = $Profile.NetworkAndFirewall
Write-SecLog -Level SECTION -Message "MODULE 05: NETWORK, FIREWALL ($($netCfg.FirewallMode)) & DoH ($($netCfg.DohProvider))"

# 1. Protocol & Lateral Attack Surface Lockdown
if ($netCfg.DisableSmbv1AndInsecureGuest) {
    try { Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true -EncryptData $true -Force -ErrorAction SilentlyContinue } catch { }
    try { Set-SmbClientConfiguration -RequireSecuritySignature $true -EnableInsecureGuestLogons $false -Force -ErrorAction SilentlyContinue } catch { }
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"      -Name "SMB1" -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"      -Name "RequireSecuritySignature" -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"      -Name "AutoShareWks" -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters" -Name "AllowInsecureGuestAuth" -Value 0 -Type DWord -BackupDir $BackupDir
}
if ($netCfg.DisableSmbServer) {
    try { Set-SmbServerConfiguration -EnableSMB2Protocol $false -Force -ErrorAction SilentlyContinue } catch { }
    Set-ServiceStateSafe -Name "LanmanServer" -StartupType Disabled -StopNow -BackupDir $BackupDir
}
if ($netCfg.DisableLlmnrNetbiosMdns) {
    Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" -Name "EnableMDNS" -Value 0 -Type DWord -BackupDir $BackupDir
    foreach ($iface in (Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces" -ErrorAction SilentlyContinue)) {
        Set-HardenedRegistryValue -Path $iface.PSPath -Name "NetbiosOptions" -Value 2 -Type DWord -BackupDir $BackupDir
    }
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters" -Name "NodeType" -Value 2 -Type DWord -BackupDir $BackupDir
}
if ($netCfg.DisableRdpAndWinRM) {
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server"   -Name "fDenyTSConnections" -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance" -Name "fAllowToGetHelp"    -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance" -Name "fAllowFullControl"  -Value 0 -Type DWord -BackupDir $BackupDir
    Set-ServiceStateSafe -Name "TermService" -StartupType Disabled -StopNow -BackupDir $BackupDir
    Set-ServiceStateSafe -Name "WinRM"       -StartupType Disabled -StopNow -BackupDir $BackupDir
}

# TCP/IP stack hardening + WPAD + Teredo/ISATAP/6to4 off
& netsh.exe interface teredo set state disabled 2>$null | Out-Null
& netsh.exe interface isatap set state disabled 2>$null | Out-Null
& netsh.exe interface 6to4 set state disabled 2>$null | Out-Null
Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Wpad" -Name "WpadOverride" -Value 1 -Type DWord -BackupDir $BackupDir
$tcp = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
Set-HardenedRegistryValue -Path $tcp -Name "DisableIPSourceRouting" -Value 2 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $tcp -Name "EnableICMPRedirect"     -Value 0 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $tcp -Name "PerformRouterDiscovery" -Value 0 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $tcp -Name "SynAttackProtect"       -Value 1 -Type DWord -BackupDir $BackupDir

$adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne "Disabled" })
if ($netCfg.DisableIpv6Leaks) {
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters" -Name "DisabledComponents" -Value 0xFF -Type DWord -BackupDir $BackupDir
    foreach ($nic in $adapters) {
        Disable-NetAdapterBinding -Name $nic.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
        Set-NetConnectionProfile -InterfaceIndex $nic.ifIndex -NetworkCategory Public -ErrorAction SilentlyContinue
    }
}

# 2. Self-Healing Encrypted DNS-over-HTTPS (DoH)
$dohCatalog = @{
    "Quad9"      = @{ Servers = @("9.9.9.9", "149.112.112.112"); Template = "https://dns.quad9.net/dns-query" }
    "Cloudflare" = @{ Servers = @("1.1.1.2", "1.0.0.2");         Template = "https://security.cloudflare-dns.com/dns-query" }
    "Mullvad"    = @{ Servers = @("194.242.2.2", "194.242.2.3"); Template = "https://dns.mullvad.net/dns-query" }
}
$dohServers = @()
if ($netCfg.DohProvider -ne "SystemDefault" -and $dohCatalog.ContainsKey($netCfg.DohProvider)) {
    $dohSpec    = $dohCatalog[$netCfg.DohProvider]
    $dohServers = $dohSpec.Servers
    $allowUdp   = [bool]$netCfg.AllowDohUdpFallback
    $udpWord    = if ($allowUdp) { "yes" } else { "no" }

    foreach ($dnsIp in $dohServers) {
        $dohRes = Invoke-ResilientAction -ActionId "DOH_$dnsIp" -Description "Configure DoH for $dnsIp" -HintClass "DOH_DNS_CONFIG_FAILED" -Action {
            param($c)
            if ($c.ContainsKey("UseNetshDohFallback") -and $c["UseNetshDohFallback"]) {
                & netsh.exe dns add encryption server=$dnsIp dohtemplate=$($dohSpec.Template) autoupgrade=yes udpfallback=$udpWord 2>$null | Out-Null
            } else {
                $existing = Get-DnsClientDohServerAddress -ServerAddress $dnsIp -ErrorAction SilentlyContinue
                if ($existing) {
                    Set-DnsClientDohServerAddress -ServerAddress $dnsIp -DohTemplate $dohSpec.Template -AllowFallbackToUdp $allowUdp -AutoUpgrade $true -ErrorAction Stop
                } else {
                    Add-DnsClientDohServerAddress -ServerAddress $dnsIp -DohTemplate $dohSpec.Template -AllowFallbackToUdp $allowUdp -AutoUpgrade $true -ErrorAction Stop
                }
            }
        }
        if ($dohRes.Success) { Write-SecLog -Level OK -Message "Configured DoH resolver: $dnsIp ($($dohSpec.Template), UdpFallback=$allowUdp)" }
    }

    foreach ($nic in $adapters) {
        Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $dohServers -ErrorAction SilentlyContinue
    }
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters" -Name "EnableAutoDoh" -Value 2 -Type DWord -BackupDir $BackupDir
}

# 3. Reversible Telemetry & Tracker HOSTS Sinkhole
if ($netCfg.ApplyTelemetryHostsSinkhole) {
    $hostsPath = "C:\Windows\System32\drivers\etc\hosts"
    $startMark = "# >>> AEGIS-WIN11 TELEMETRY SINKHOLE START"
    $endMark   = "# <<< AEGIS-WIN11 TELEMETRY SINKHOLE END"
    $sinkholeDomains = @(
        "vortex.data.microsoft.com",
        "vortex-win.data.microsoft.com",
        "telecommand.telemetry.microsoft.com",
        "oca.telemetry.microsoft.com",
        "sqm.telemetry.microsoft.com",
        "watson.telemetry.microsoft.com",
        "watson.microsoft.com",
        "settings-win.data.microsoft.com",
        "diagnostics.support.microsoft.com",
        "telemetry.microsoft.com",
        "telemetry.urs.microsoft.com",
        "feedback.windows.com",
        "feedback.microsoft-hohm.com",
        "rad.msn.com",
        "ads.msn.com",
        "doubleclick.net",
        "googleadservices.com"
    )
    try {
        $existingHosts = if (Test-Path -LiteralPath $hostsPath) { Get-Content -LiteralPath $hostsPath -Raw } else { "" }
        # Strip prior AEGIS block to stay idempotent
        $cleaned = [regex]::Replace($existingHosts, "(?s)\r?\n?$([regex]::Escape($startMark)).*?$([regex]::Escape($endMark))\r?\n?", "")
        $blockLines = @("", $startMark) + ($sinkholeDomains | ForEach-Object { "0.0.0.0 $_" }) + @($endMark, "")
        ($cleaned.TrimEnd() + "`r`n" + ($blockLines -join "`r`n")) | Set-Content -LiteralPath $hostsPath -Encoding ASCII
        Write-SecLog -Level OK -Message "Applied reversible HOSTS telemetry sinkhole ($($sinkholeDomains.Count) domains)."
    } catch {
        Write-SecLog -Level WARN -Message "Could not update HOSTS sinkhole: $($_.Exception.Message)"
    }
}

# 4. Self-Healing Adaptive Windows Firewall (InboundBlockOnly | DefaultDenyOutbound | AirGappedDefault)
$fwLogFile = Join-Path (Join-Path $script:LogRoot "Firewall") "pfirewall.log"
$outDefault = if ($netCfg.FirewallMode -eq "InboundBlockOnly") { "Allow" } else { "Block" }

$fwRes = Invoke-ResilientAction -ActionId "FW_CORE_PROFILES" -Description "Configure Windows Firewall ($($netCfg.FirewallMode))" -HintClass "FIREWALL_SERVICE_LOCKED" -Action {
    param($c)
    Get-NetFirewallRule -Group "AEGIS-Hardening" -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue

    # Always disable unsolicited inbound Allow rules
    Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue | Disable-NetFirewallRule -ErrorAction SilentlyContinue

    if ($outDefault -eq "Block") {
        Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True -ErrorAction SilentlyContinue |
            Where-Object { $_.Group -ne "AEGIS-Hardening" } |
            Disable-NetFirewallRule -ErrorAction SilentlyContinue
    }

    Set-NetFirewallProfile -Name Domain,Private,Public `
        -Enabled True `
        -DefaultInboundAction Block `
        -DefaultOutboundAction $outDefault `
        -AllowInboundRules False `
        -AllowLocalFirewallRules True `
        -AllowLocalIPsecRules True `
        -AllowUnicastResponseToMulticast False `
        -NotifyOnListen True `
        -LogFileName $fwLogFile `
        -LogMaxSizeKilobytes 32767 `
        -LogBlocked True `
        -LogAllowed False -ErrorAction Stop
}
if (-not $fwRes.Success) { Write-SecLog -Level ERROR -Message "Firewall profile hardening failed: $($fwRes.LastError)" }

function Add-AegisOutboundRule {
    param([string]$DisplayName, [string]$Protocol = "TCP", [string[]]$RemotePort = @("443"), [string[]]$RemoteAddress = @("Any"), [string]$Program = "", [string]$Service = "")
    $p = @{ DisplayName = $DisplayName; Group = "AEGIS-Hardening"; Direction = "Outbound"; Action = "Allow"; Enabled = "True"; Profile = "Any"; Protocol = $Protocol; RemoteAddress = $RemoteAddress }
    if ($Protocol -in @("TCP", "UDP") -and $RemotePort -and $RemotePort[0] -ne "Any") { $p["RemotePort"] = $RemotePort }
    if (-not [string]::IsNullOrWhiteSpace($Program)) { $p["Program"] = $Program }
    if (-not [string]::IsNullOrWhiteSpace($Service)) { $p["Service"] = $Service }
    New-NetFirewallRule @p | Out-Null
}

# Always permit loopback IPC
Add-AegisOutboundRule -DisplayName "AEGIS: Allow Loopback IPC" -Protocol "Any" -RemotePort @("Any") -RemoteAddress @("127.0.0.1")

if ($netCfg.FirewallMode -eq "DefaultDenyOutbound") {
    Add-AegisOutboundRule -DisplayName "AEGIS: Allow DHCP" -Protocol "UDP" -RemotePort @("67","68") -Service "Dhcp"
    if ($dohServers.Count -gt 0) {
        Add-AegisOutboundRule -DisplayName "AEGIS: Allow DoH DNS (Dnscache)" -Protocol "TCP" -RemotePort @("443") -RemoteAddress $dohServers -Service "Dnscache"
        Add-AegisOutboundRule -DisplayName "AEGIS: Allow DoH DNS (System)"   -Protocol "TCP" -RemotePort @("443") -RemoteAddress $dohServers -Program "System"
        if ($netCfg.AllowDohUdpFallback) {
            Add-AegisOutboundRule -DisplayName "AEGIS: Allow DNS UDP Fallback" -Protocol "UDP" -RemotePort @("53") -RemoteAddress $dohServers -Service "Dnscache"
        }
    } else {
        Add-AegisOutboundRule -DisplayName "AEGIS: Allow System DNS" -Protocol "UDP" -RemotePort @("53") -Service "Dnscache"
    }
    Add-AegisOutboundRule -DisplayName "AEGIS: Allow NTP Time"               -Protocol "UDP" -RemotePort @("123")      -Service "W32Time"
    Add-AegisOutboundRule -DisplayName "AEGIS: Allow Windows Update"         -Protocol "TCP" -RemotePort @("443")      -Service "wuauserv"
    Add-AegisOutboundRule -DisplayName "AEGIS: Allow BITS"                   -Protocol "TCP" -RemotePort @("443")      -Service "BITS"
    Add-AegisOutboundRule -DisplayName "AEGIS: Allow Delivery Optimization"  -Protocol "TCP" -RemotePort @("443")      -Service "DoSvc"
    Add-AegisOutboundRule -DisplayName "AEGIS: Allow Cert Revocation (CRL)"  -Protocol "TCP" -RemotePort @("80","443") -Service "CryptSvc"
    Add-AegisOutboundRule -DisplayName "AEGIS: Allow Defender Service"       -Protocol "TCP" -RemotePort @("443")      -Service "WinDefend"

    $defBins = @()
    if (Test-Path "C:\ProgramData\Microsoft\Windows Defender\Platform") {
        $defBins += Get-ChildItem -Path "C:\ProgramData\Microsoft\Windows Defender\Platform" -Recurse -Include "MsMpEng.exe","MpCmdRun.exe" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
    }
    foreach ($dp in @("C:\Program Files\Windows Defender\MsMpEng.exe", "C:\Program Files\Windows Defender\MpCmdRun.exe")) {
        if (Test-Path -LiteralPath $dp) { $defBins += $dp }
    }
    foreach ($b in ($defBins | Select-Object -Unique)) {
        Add-AegisOutboundRule -DisplayName "AEGIS: Allow Defender ($([System.IO.Path]::GetFileName($b)))" -Protocol "TCP" -RemotePort @("443") -Program $b
    }

    $approved = Get-ApprovedApplicationPaths -AllowedCategories $Profile.AppsAndWdac.AllowedAppCategories -AdditionalPaths $Profile.AppsAndWdac.ExtraAllowedExecutables
    foreach ($app in $approved) {
        $ports = @($app.Ports | ForEach-Object { $_.ToString() })
        Add-AegisOutboundRule -DisplayName "AEGIS: Allow App - $($app.App)" -Protocol "TCP" -RemotePort $ports -Program $app.Path
        if ($app.Cat -eq "VPN") {
            Add-AegisOutboundRule -DisplayName "AEGIS: Allow VPN UDP - $($app.App)" -Protocol "UDP" -RemotePort @("51820","1194","53","443") -Program $app.Path
        }
    }
    Write-SecLog -Level OK -Message "Default-Deny Outbound Firewall active with $($approved.Count) approved application rules."
} elseif ($netCfg.FirewallMode -eq "AirGappedDefault") {
    Write-SecLog -Level OK -Message "AIR-GAPPED DEFAULT FIREWALL ACTIVE: ALL inbound & outbound blocked (Loopback only)."
} else {
    Write-SecLog -Level OK -Message "Inbound Block Firewall active (outbound open per Tier $($Profile.TierLevel))."
}

# Explicit P2P Block (qBittorrent / uTorrent)
if ($Profile.AppsAndWdac.ExplicitBlockP2P) {
    foreach ($p2p in @("C:\Program Files\qBittorrent\qbittorrent.exe", "C:\Program Files (x86)\qBittorrent\qbittorrent.exe")) {
        if (Test-Path -LiteralPath $p2p) {
            New-NetFirewallRule -DisplayName "AEGIS: Explicit Block P2P" -Group "AEGIS-Hardening" -Direction Outbound -Action Block -Enabled True -Profile Any -Program $p2p | Out-Null
            Write-SecLog -Level OK -Message "Explicitly blocked untrusted P2P client: $p2p"
        }
    }
}

# Activate VPN Kill-Switch immediately if configured in profile
if ($netCfg.EnableVpnKillSwitch -and -not [string]::IsNullOrWhiteSpace($netCfg.VpnInterfaceAlias) -and -not [string]::IsNullOrWhiteSpace($netCfg.VpnExecutable)) {
    & (Join-Path $repoRoot "tools\Enable-VpnKillSwitch.ps1") -VpnInterfaceAlias $netCfg.VpnInterfaceAlias -VpnExecutable $netCfg.VpnExecutable
}

Write-SecLog -Level OK -Message "Module 05 complete."

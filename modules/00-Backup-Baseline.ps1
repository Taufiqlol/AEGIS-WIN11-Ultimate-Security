#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Module 00: Self-Healing Pre-Hardening Baseline Backup & System Restore Point.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Captures a complete recoverable snapshot in Admin-ACL'd C:\SecOps\Backups\<timestamp>\:
      - Windows System Restore Point (with autonomous VSS/throttle self-healing)
      - Windows Firewall (.wfw), Local Security Policy (.inf), Audit Policy (.csv)
      - Active WDAC policies, HOSTS file, Defender JSON, Network/DNS JSON, Services JSON,
        Local Administrators SID snapshot, and critical Registry policy exports
#>

[CmdletBinding()]
param(
    [string]$BackupDir = ""
)

$ErrorActionPreference = "Stop"
. (Join-Path (Split-Path $PSScriptRoot -Parent) "lib\Common.ps1")

Assert-Administrator
Initialize-SecOpsDirectories

if ([string]::IsNullOrWhiteSpace($BackupDir)) {
    $stamp     = (Get-Date).ToString("yyyyMMdd_HHmmss")
    $BackupDir = Join-Path $script:BackupRoot $stamp
}
Protect-AdminOnlyDirectory -Path $BackupDir

Write-SecLog -Level SECTION -Message "MODULE 00: PRE-HARDENING BACKUP & SYSTEM RESTORE POINT"
Write-SecLog -Level INFO -Message "Backup destination: $BackupDir"

# 1. Self-Healing System Restore Point
$srRes = Invoke-ResilientAction `
    -ActionId "BACKUP_SYSTEM_RESTORE" `
    -Description "Create Windows System Restore Point" `
    -HintClass "SYSTEM_RESTORE_VSS_FAILED" `
    -MaxAttempts 3 `
    -Action {
        param($c)
        Enable-ComputerRestore -Drive "C:\" -ErrorAction SilentlyContinue
        $srKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore"
        if (Test-Path $srKey) {
            Set-ItemProperty -Path $srKey -Name "SystemRestorePointCreationFrequency" -Value 0 -Type DWord -ErrorAction SilentlyContinue
        }
        Checkpoint-Computer -Description "AEGIS-PreHardening-$((Get-Date).ToString('yyyyMMdd-HHmm'))" -RestorePointType "MODIFY_SETTINGS" -ErrorAction Stop
    }
if ($srRes.Success) {
    Write-SecLog -Level OK -Message "Windows System Restore Point created (Attempts=$($srRes.Attempts))."
} else {
    Write-SecLog -Level WARN -Message "System Restore Point unavailable ($($srRes.LastError)); continuing with complete file-based rollback snapshot."
}

# 2. Windows Firewall Policy Export (.wfw)
$wfwPath = Join-Path $BackupDir "firewall_original.wfw"
$fwRes = Invoke-ResilientAction -ActionId "BACKUP_FIREWALL" -Description "Export Windows Firewall WFW" -HintClass "FIREWALL_SERVICE_LOCKED" -Action {
    & netsh.exe advfirewall export $wfwPath | Out-Null
    if (-not (Test-Path -LiteralPath $wfwPath)) { throw "netsh advfirewall export did not create $wfwPath" }
}
if ($fwRes.Success) { Write-SecLog -Level OK -Message "Exported Firewall baseline to $wfwPath" }

# 3. Local Security Policy (secedit) & Advanced Audit Policy (auditpol)
$secInfPath   = Join-Path $BackupDir "secedit_original.inf"
$auditCsvPath = Join-Path $BackupDir "auditpol_original.csv"
& secedit.exe /export /cfg $secInfPath /quiet 2>$null | Out-Null
& auditpol.exe /backup /file:$auditCsvPath 2>$null | Out-Null
Write-SecLog -Level OK -Message "Exported Local Security Policy & Advanced Audit Policy."

# 4. HOSTS file backup
$hostsFile = "C:\Windows\System32\drivers\etc\hosts"
if (Test-Path -LiteralPath $hostsFile) {
    Copy-Item -LiteralPath $hostsFile -Destination (Join-Path $BackupDir "hosts_original") -Force
    Write-SecLog -Level OK -Message "Backed up HOSTS file."
}

# 5. Active WDAC Policies Snapshot
$wdacActiveDir = "C:\Windows\System32\CodeIntegrity\CiPolicies\Active"
$wdacBackupDir = Join-Path $BackupDir "WDAC_Active_Original"
Protect-AdminOnlyDirectory -Path $wdacBackupDir
if (Test-Path -LiteralPath $wdacActiveDir) {
    Copy-Item -Path (Join-Path $wdacActiveDir "*") -Destination $wdacBackupDir -Recurse -Force -ErrorAction SilentlyContinue
    Write-SecLog -Level OK -Message "Backed up active WDAC policies."
}

# 6. Defender, Network, Services & Local Admins JSON Snapshots
try {
    (Get-MpPreference -ErrorAction Stop) | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $BackupDir "defender_prefs_original.json") -Encoding UTF8
} catch { }

try {
    $netInfo = Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
        $alias = $_.Name
        $dns   = (Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
        $ipv6  = (Get-NetAdapterBinding -Name $alias -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue).Enabled
        [ordered]@{ Name = $alias; ifIndex = $_.ifIndex; Status = $_.Status; IPv4DNS = $dns; IPv6Enabled = $ipv6 }
    }
    $netInfo | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $BackupDir "network_original.json") -Encoding UTF8
} catch { }

try {
    Get-CimInstance Win32_Service | Select-Object Name, DisplayName, StartMode, State |
        ConvertTo-Json -Depth 3 | Set-Content -Path (Join-Path $BackupDir "services_original.json") -Encoding UTF8
} catch { }

try {
    $adminsGrp = Get-LocalGroupNameBySid -SidString "S-1-5-32-544"
    Get-LocalGroupMember -Group $adminsGrp | Select-Object Name, ObjectClass, PrincipalSource |
        ConvertTo-Json -Depth 3 | Set-Content -Path (Join-Path $BackupDir "local_admins_original.json") -Encoding UTF8
} catch { }

# 7. Critical Registry Policy Exports
$regBackupDir = Join-Path $BackupDir "RegExports"
Protect-AdminOnlyDirectory -Path $regBackupDir
$regTrees = @{
    "Policies_Microsoft"    = "HKLM\SOFTWARE\Policies\Microsoft"
    "Policies_System"       = "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies"
    "Control_Lsa"           = "HKLM\SYSTEM\CurrentControlSet\Control\Lsa"
    "Control_DeviceGuard"   = "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard"
    "Control_Power"         = "HKLM\SYSTEM\CurrentControlSet\Control\Power"
    "Services_USBSTOR"      = "HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR"
    "Services_LanmanServer" = "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
    "TerminalServer"        = "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server"
}
foreach ($entry in $regTrees.GetEnumerator()) {
    & reg.exe export $entry.Value (Join-Path $regBackupDir "$($entry.Key).reg") /y 2>$null | Out-Null
}
Write-SecLog -Level OK -Message "Baseline backup snapshot complete."

Write-Output $BackupDir

#Requires -Version 5.1
<#
.SYNOPSIS
    AEGIS-WIN11 Remediation Knowledge Base (18 Real Windows 11 Failure Classes).
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Classifies Windows hardening exceptions / verification failures into structured
    failure classes and provides progressive, ordered autonomous remediation strategies
    (surgical fix -> dependency/service repair -> native API/binary fallback -> post-reboot).
#>

Set-StrictMode -Version Latest

function Enable-AegisPrivilege {
    <#
    .SYNOPSIS
        Enables a Windows token privilege (e.g., SeTakeOwnershipPrivilege, SeRestorePrivilege)
        on the current elevated Admin process for repairing TrustedInstaller-locked registry keys.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$PrivilegeName
    )

    if (-not ("AegisNative.TokenPrivilege" -as [type])) {
        $csharp = @"
using System;
using System.Runtime.InteropServices;

namespace AegisNative {
    public static class TokenPrivilege {
        [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
        internal static extern bool AdjustTokenPrivileges(IntPtr htok, bool disall, ref TokPriv1Luid newst, int len, IntPtr prev, IntPtr relen);

        [DllImport("kernel32.dll", ExactSpelling = true)]
        internal static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
        internal static extern bool OpenProcessToken(IntPtr h, int acc, ref IntPtr phtok);

        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern bool LookupPrivilegeValue(string host, string name, ref long pluid);

        [StructLayout(LayoutKind.Sequential, Pack = 1)]
        internal struct TokPriv1Luid {
            public int Count;
            public long Luid;
            public int Attr;
        }

        internal const int SE_PRIVILEGE_ENABLED = 0x00000002;
        internal const int TOKEN_QUERY = 0x00000008;
        internal const int TOKEN_ADJUST_PRIVILEGES = 0x00000020;

        public static bool Enable(string privilege) {
            IntPtr htok = IntPtr.Zero;
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ref htok))
                return false;
            TokPriv1Luid tp = new TokPriv1Luid { Count = 1, Luid = 0, Attr = SE_PRIVILEGE_ENABLED };
            if (!LookupPrivilegeValue(null, privilege, ref tp.Luid))
                return false;
            return AdjustTokenPrivileges(htok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
        }
    }
}
"@
        Add-Type -TypeDefinition $csharp -ErrorAction SilentlyContinue
    }

    try {
        return [AegisNative.TokenPrivilege]::Enable($PrivilegeName)
    } catch {
        return $false
    }
}

function Repair-RegistryKeyAcl {
    <#
    .SYNOPSIS
        Grants BUILTIN\Administrators FullControl on a protected HKLM registry key so
        hardening policies can be applied reliably.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RegistryPath
    )

    [void](Enable-AegisPrivilege -PrivilegeName "SeTakeOwnershipPrivilege")
    [void](Enable-AegisPrivilege -PrivilegeName "SeRestorePrivilege")

    $subKey = $RegistryPath -replace '^HKLM:\\', '' -replace '^HKEY_LOCAL_MACHINE\\', ''
    $adminsSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")

    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        $subKey,
        [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [System.Security.AccessControl.RegistryRights]::TakeOwnership
    )
    if ($null -eq $key) {
        throw "Registry key '$subKey' could not be opened for TakeOwnership."
    }
    try {
        $acl = $key.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Owner)
        $acl.SetOwner($adminsSid)
        $key.SetAccessControl($acl)
    } finally {
        $key.Close()
    }

    $key2 = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
        $subKey,
        [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [System.Security.AccessControl.RegistryRights]::ChangePermissions
    )
    if ($null -eq $key2) {
        throw "Registry key '$subKey' could not be opened for ChangePermissions."
    }
    try {
        $acl2 = $key2.GetAccessControl()
        $rule = New-Object System.Security.AccessControl.RegistryAccessRule(
            $adminsSid,
            [System.Security.AccessControl.RegistryRights]::FullControl,
            [System.Security.AccessControl.InheritanceFlags]::ContainerInherit,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        $acl2.SetAccessRule($rule)
        $key2.SetAccessControl($acl2)
    } finally {
        $key2.Close()
    }
}

function Get-AegisFailureClass {
    <#
    .SYNOPSIS
        Maps an error message / exception to one of 18 concrete Windows failure classes.
    #>
    [CmdletBinding()]
    param(
        [string]$ErrorMessage = "",
        [string]$HintClass = ""
    )

    if (-not [string]::IsNullOrWhiteSpace($HintClass) -and $script:AegisKnowledgeBase.ContainsKey($HintClass)) {
        return $HintClass
    }

    $msg = if ($ErrorMessage) { $ErrorMessage } else { "" }

    if ($msg -match 'Tamper|0x80070005.*MpPreference|Set-MpPreference.*denied|Operation did not complete successfully.*Defender') { return "DEFENDER_TAMPER_PROTECTED" }
    if ($msg -match 'WinDefend|WdNisSvc|MpCmdRun|Defender.*service|Antivirus.*not running|MSFT_MpPreference')                   { return "DEFENDER_SERVICE_UNHEALTHY" }
    if ($msg -match 'CIM resource|0x80041002|0x8004100e|InvalidNamespace|Invalid class|WMI|Winmgmt|MSFT_Net')                  { return "WMI_CIM_CORRUPTED" }
    if ($msg -match 'MpsSvc|Base Filtering Engine|BFE|Firewall|advfirewall|NetFirewall')                                       { return "FIREWALL_SERVICE_LOCKED" }
    if ($msg -match 'BitLocker|TPM|WinRE|0x803100|TpmPin|KeyProtector|manage-bde|PCR')                                         { return "BITLOCKER_TPM_OR_WINRE" }
    if ($msg -match 'CIPolicy|CiTool|CodeIntegrity|ShadowCopy|WDAC|ExamplePolicies|Merge-CIPolicy')                            { return "WDAC_SCAN_OR_POLICY_ERROR" }
    if ($msg -match 'Requested registry access is not allowed|UnauthorizedAccessException.*Registry|Access.*denied.*HKLM')     { return "REGISTRY_ACL_DENIED" }
    if ($msg -match 'Cannot open Service|Service.*cannot be stopped|dependent services|Set-Service|StartType')                 { return "SERVICE_PROTECTED_OR_DEPENDENCY" }
    if ($msg -match 'DISM|0x800f081f|WindowsOptionalFeature|Component Store|CBS|TrustedInstaller')                             { return "DISM_FEATURE_FAILED" }
    if ($msg -match 'Checkpoint-Computer|SystemRestore|VSS|Volume Shadow Copy|srservice|frequency')                            { return "SYSTEM_RESTORE_VSS_FAILED" }
    if ($msg -match 'DohServerAddress|DnsClient|Dnscache|already exists.*DoH|DNS')                                             { return "DOH_DNS_CONFIG_FAILED" }
    if ($msg -match 'not recognized as the name of a cmdlet|ExecutionPolicy|could not be loaded|Import-Module')                { return "POWERSHELL_MODULE_OR_POLICY" }
    if ($msg -match 'auditpol|Audit Policy|subcategory')                                                                       { return "AUDITPOL_LOCALE_OR_CORRUPT" }
    if ($msg -match 'ProcessMitigation|exploit-protection|MitigationPolicy')                                                   { return "EXPLOIT_PROTECTION_XML_ERROR" }
    if ($msg -match 'wevtutil|EventLog|Event Log|channel')                                                                     { return "EVENT_LOG_SERVICE_ERROR" }
    if ($msg -match 'NetAdapter|InterfaceAlias|ms_tcpip6|NetConnectionProfile')                                                { return "NETWORK_ADAPTER_ERROR" }
    if ($msg -match 'LocalGroup|Administrators.*not found|PrincipalNotFound|LocalUser')                                        { return "ACCOUNT_GROUP_LOCALE_ERROR" }
    if ($msg -match 'reboot.*pending|restart.*required|0x80070bc2|3010')                                                       { return "PENDING_REBOOT_LOCK" }

    return "GENERIC_TRANSIENT_OR_UNKNOWN"
}

# Master 18-Class Progressive Multi-Strategy Autonomous Remediation Registry
$script:AegisKnowledgeBase = [ordered]@{

    "DEFENDER_TAMPER_PROTECTED" = @(
        @{
            Id   = "DEF_TP_1_GPO_PERSIST"
            Name = "Persist Defender ASR & Zero-Sample-Leak controls via Group Policy Registry"
            Run  = {
                param($ctx)
                $spynet = "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet"
                if (-not (Test-Path $spynet)) { New-Item $spynet -Force | Out-Null }
                Set-ItemProperty -Path $spynet -Name "SubmitSamplesConsent" -Value 2 -Type DWord -Force
                $ctx["UseRegistryPolicyFallback"] = $true
            }
        }
        @{
            Id   = "DEF_TP_2_REFRESH_SERVICE"
            Name = "Ensure WinDefend and SecurityHealthService are running and refresh GP"
            Run  = {
                param($ctx)
                Start-Service -Name "WinDefend" -ErrorAction SilentlyContinue
                Start-Service -Name "SecurityHealthService" -ErrorAction SilentlyContinue
                & gpupdate.exe /target:computer /force 2>$null | Out-Null
            }
        }
    )

    "DEFENDER_SERVICE_UNHEALTHY" = @(
        @{
            Id   = "DEF_SVC_1_START_DEPS"
            Name = "Start Base Filtering Engine, RPC, and WinDefend services"
            Run  = {
                param($ctx)
                foreach ($s in @("RpcSs", "BFE", "WinDefend", "WdNisSvc", "SecurityHealthService")) {
                    $svc = Get-Service -Name $s -ErrorAction SilentlyContinue
                    if ($svc -and $svc.Status -ne "Running") {
                        Set-Service -Name $s -StartupType Automatic -ErrorAction SilentlyContinue
                        Start-Service -Name $s -ErrorAction SilentlyContinue
                    }
                }
            }
        }
        @{
            Id   = "DEF_SVC_2_REREGISTER_MOF"
            Name = "Re-compile Defender WMI MOF definitions and reset platform"
            Run  = {
                param($ctx)
                $mof = "C:\Program Files\Windows Defender\ProtectionManagement.mof"
                if (Test-Path -LiteralPath $mof) {
                    & mofcomp.exe $mof 2>$null | Out-Null
                }
                $mpCmd = "C:\Program Files\Windows Defender\MpCmdRun.exe"
                if (Test-Path -LiteralPath $mpCmd) {
                    & $mpCmd -SignatureUpdate -MMPC 2>$null | Out-Null
                }
            }
        }
    )

    "WMI_CIM_CORRUPTED" = @(
        @{
            Id   = "WMI_1_RESTART_WINMGMT"
            Name = "Verify WMI repository integrity and restart winmgmt"
            Run  = {
                param($ctx)
                $verify = & winmgmt.exe /verifyrepository 2>&1 | Out-String
                if ($verify -notmatch "consistent") {
                    & winmgmt.exe /salvagerepository 2>$null | Out-Null
                }
                Restart-Service -Name "Winmgmt" -Force -ErrorAction SilentlyContinue
                Start-Sleep -Seconds 2
            }
        }
        @{
            Id   = "WMI_2_RECOMPILE_CORE_MOFS"
            Name = "Re-compile NetSecurity, Defender, and Storage WMI MOF providers"
            Run  = {
                param($ctx)
                $mofs = @(
                    "C:\Windows\System32\wbem\NetSecurity.mof",
                    "C:\Windows\System32\wbem\dnsclientcim.mof",
                    "C:\Program Files\Windows Defender\ProtectionManagement.mof"
                )
                foreach ($m in $mofs) {
                    if (Test-Path -LiteralPath $m) { & mofcomp.exe $m 2>$null | Out-Null }
                }
            }
        }
    )

    "FIREWALL_SERVICE_LOCKED" = @(
        @{
            Id   = "FW_1_START_BFE_MPSSVC"
            Name = "Start Base Filtering Engine (BFE) and Windows Firewall (MpsSvc)"
            Run  = {
                param($ctx)
                foreach ($s in @("BFE", "MpsSvc")) {
                    Set-Service -Name $s -StartupType Automatic -ErrorAction SilentlyContinue
                    Start-Service -Name $s -ErrorAction Stop
                }
            }
        }
        @{
            Id   = "FW_2_RESET_CORRUPT_STORE"
            Name = "Reset corrupted Firewall policy store cleanly (post-backup) and restart MpsSvc"
            Run  = {
                param($ctx)
                & netsh.exe advfirewall reset 2>$null | Out-Null
                Restart-Service -Name "MpsSvc" -Force -ErrorAction SilentlyContinue
            }
        }
    )

    "BITLOCKER_TPM_OR_WINRE" = @(
        @{
            Id   = "BL_1_ENABLE_WINRE"
            Name = "Verify and enable Windows Recovery Environment (WinRE) required by BitLocker"
            Run  = {
                param($ctx)
                $reInfo = & reagentc.exe /info 2>&1 | Out-String
                if ($reInfo -match "Disabled") {
                    & reagentc.exe /enable 2>$null | Out-Null
                }
            }
        }
        @{
            Id   = "BL_2_INIT_TPM"
            Name = "Check TPM readiness and initialize non-destructively (AllowClear=false)"
            Run  = {
                param($ctx)
                $tpm = Get-Tpm -ErrorAction SilentlyContinue
                if ($tpm -and $tpm.TpmPresent -and -not $tpm.TpmReady) {
                    Initialize-Tpm -AllowClear:$false -AllowPhysicalPresence:$false -ErrorAction SilentlyContinue | Out-Null
                }
            }
        }
        @{
            Id   = "BL_3_CLEAR_CONFLICTING_TPM_ONLY"
            Name = "Ensure RecoveryPassword exists and remove conflicting TPM-only protector before TPM+PIN"
            Run  = {
                param($ctx)
                $vol = Get-BitLockerVolume -MountPoint "C:" -ErrorAction Stop
                $hasRec = @($vol.KeyProtector | Where-Object { $_.KeyProtectorType -eq "RecoveryPassword" }).Count -gt 0
                if (-not $hasRec) {
                    Add-BitLockerKeyProtector -MountPoint "C:" -RecoveryPasswordProtector | Out-Null
                }
                $tpmOnly = @($vol.KeyProtector | Where-Object { $_.KeyProtectorType -eq "Tpm" })
                foreach ($tp in $tpmOnly) {
                    Remove-BitLockerKeyProtector -MountPoint "C:" -KeyProtectorId $tp.KeyProtectorId | Out-Null
                }
            }
        }
    )

    "WDAC_SCAN_OR_POLICY_ERROR" = @(
        @{
            Id   = "WDAC_1_NO_SHADOW_COPY"
            Name = "Switch WDAC scan to -NoShadowCopy mode (bypasses VSS/locked file failures)"
            Run  = {
                param($ctx)
                $ctx["WdacNoShadowCopy"] = $true
            }
        }
        @{
            Id   = "WDAC_2_FALLBACK_PER_FILE"
            Name = "Switch WDAC supplemental build to resilient per-file rule fallback"
            Run  = {
                param($ctx)
                $ctx["WdacPerFileFallback"] = $true
            }
        }
        @{
            Id   = "WDAC_3_REFRESH_VIA_CIM"
            Name = "Refresh WDAC policies using direct CIM PS_UpdateAndCompareCIPolicy fallback"
            Run  = {
                param($ctx)
                & CiTool.exe --refresh -json 2>$null | Out-Null
                try {
                    Invoke-CimMethod -Namespace root\Microsoft\Windows\CI -ClassName PS_UpdateAndCompareCIPolicy -MethodName Update -Arguments @{ FilePath = $ctx["LastCipPath"] } -ErrorAction SilentlyContinue | Out-Null
                } catch { }
            }
        }
    )

    "REGISTRY_ACL_DENIED" = @(
        @{
            Id   = "REG_1_TAKE_OWNERSHIP_AND_GRANT_ADMIN"
            Name = "Elevate SeTakeOwnership/SeRestore and grant BUILTIN\Administrators FullControl on target key"
            Run  = {
                param($ctx)
                if ($ctx.ContainsKey("RegistryPath") -and -not [string]::IsNullOrWhiteSpace($ctx["RegistryPath"])) {
                    Repair-RegistryKeyAcl -RegistryPath $ctx["RegistryPath"]
                } else {
                    throw "Context missing RegistryPath for ACL repair."
                }
            }
        }
        @{
            Id   = "REG_2_REG_EXE_FALLBACK"
            Name = "Flag native reg.exe fallback write mode"
            Run  = {
                param($ctx)
                $ctx["UseRegExeFallback"] = $true
            }
        }
    )

    "SERVICE_PROTECTED_OR_DEPENDENCY" = @(
        @{
            Id   = "SVC_1_STOP_DEPENDENTS"
            Name = "Stop dependent services topologically before modifying target service"
            Run  = {
                param($ctx)
                if ($ctx.ContainsKey("ServiceName")) {
                    $svc = Get-Service -Name $ctx["ServiceName"] -ErrorAction SilentlyContinue
                    if ($svc) {
                        foreach ($dep in @($svc.DependentServices)) {
                            Stop-Service -Name $dep.Name -Force -ErrorAction SilentlyContinue
                        }
                    }
                }
            }
        }
        @{
            Id   = "SVC_2_SC_EXE_CONFIG"
            Name = "Apply startup configuration via native sc.exe"
            Run  = {
                param($ctx)
                if ($ctx.ContainsKey("ServiceName")) {
                    & sc.exe config "$($ctx['ServiceName'])" start= disabled 2>$null | Out-Null
                }
            }
        }
        @{
            Id   = "SVC_3_DIRECT_REGISTRY_START"
            Name = "Write HKLM Services\<name>\Start = 4 directly (triggers REGISTRY_ACL_DENIED recursion if locked)"
            Run  = {
                param($ctx)
                if ($ctx.ContainsKey("ServiceName")) {
                    $p = "HKLM:\SYSTEM\CurrentControlSet\Services\$($ctx['ServiceName'])"
                    $ctx["RegistryPath"] = $p
                    Set-ItemProperty -Path $p -Name "Start" -Value 4 -Type DWord -ErrorAction Stop
                }
            }
        }
    )

    "DISM_FEATURE_FAILED" = @(
        @{
            Id   = "DISM_1_START_SERVICING_STACK"
            Name = "Start TrustedInstaller and wuauserv servicing stack"
            Run  = {
                param($ctx)
                foreach ($s in @("TrustedInstaller", "wuauserv", "BITS")) {
                    Set-Service -Name $s -StartupType Manual -ErrorAction SilentlyContinue
                    Start-Service -Name $s -ErrorAction SilentlyContinue
                }
            }
        }
        @{
            Id   = "DISM_2_CHECK_AND_REPAIR_IMAGE"
            Name = "Run DISM CheckHealth/ScanHealth to heal component store"
            Run  = {
                param($ctx)
                & dism.exe /Online /Cleanup-Image /CheckHealth 2>$null | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    & dism.exe /Online /Cleanup-Image /RestoreHealth 2>$null | Out-Null
                }
                $ctx["UseDismExeFallback"] = $true
            }
        }
    )

    "SYSTEM_RESTORE_VSS_FAILED" = @(
        @{
            Id   = "VSS_1_START_AND_BYPASS_THROTTLE"
            Name = "Start VSS/swprv services, allocate shadow storage, and clear 24h restore frequency cap"
            Run  = {
                param($ctx)
                foreach ($s in @("VSS", "swprv")) {
                    Set-Service -Name $s -StartupType Manual -ErrorAction SilentlyContinue
                    Start-Service -Name $s -ErrorAction SilentlyContinue
                }
                $srKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore"
                if (Test-Path $srKey) {
                    Set-ItemProperty -Path $srKey -Name "SystemRestorePointCreationFrequency" -Value 0 -Type DWord -Force -ErrorAction SilentlyContinue
                }
                & vssadmin.exe resize shadowstorage /for=C: /on=C: /maxsize=10% 2>$null | Out-Null
                Enable-ComputerRestore -Drive "C:\" -ErrorAction SilentlyContinue
            }
        }
    )

    "DOH_DNS_CONFIG_FAILED" = @(
        @{
            Id   = "DOH_1_START_DNSCACHE"
            Name = "Ensure DNS Client (Dnscache) service is running"
            Run  = {
                param($ctx)
                Start-Service -Name "Dnscache" -ErrorAction SilentlyContinue
            }
        }
        @{
            Id   = "DOH_2_NETSH_DNS_FALLBACK"
            Name = "Configure DoH encryption via native netsh dns fallback"
            Run  = {
                param($ctx)
                $ctx["UseNetshDohFallback"] = $true
            }
        }
    )

    "POWERSHELL_MODULE_OR_POLICY" = @(
        @{
            Id   = "PS_1_REIMPORT_INBOX_MODULES"
            Name = "Reload core Windows PowerShell inbox modules explicitly"
            Run  = {
                param($ctx)
                foreach ($m in @("Defender", "NetSecurity", "BitLocker", "ConfigCI", "DnsClient", "SmbShare", "ProcessMitigations", "Microsoft.PowerShell.LocalAccounts")) {
                    Import-Module -Name $m -Force -ErrorAction SilentlyContinue
                }
            }
        }
    )

    "AUDITPOL_LOCALE_OR_CORRUPT" = @(
        @{
            Id   = "AUD_1_FORCE_SUBCATEGORY_OVERRIDE"
            Name = "Enforce SCENoApplyLegacyAuditPolicy=1 and clear conflicting local audit.csv"
            Run  = {
                param($ctx)
                Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "SCENoApplyLegacyAuditPolicy" -Value 1 -Type DWord -Force
                & auditpol.exe /clear /y 2>$null | Out-Null
            }
        }
    )

    "EXPLOIT_PROTECTION_XML_ERROR" = @(
        @{
            Id   = "EP_1_SYSTEM_CMDLET_FALLBACK"
            Name = "Apply system-wide Exploit Protection directly via Set-ProcessMitigation -System cmdlet"
            Run  = {
                param($ctx)
                Set-ProcessMitigation -System -Enable DEP, BottomUp, HighEntropy, CFG, SEHOP, TerminateOnError -ErrorAction Stop
                $ctx["ExploitCmdletApplied"] = $true
            }
        }
    )

    "EVENT_LOG_SERVICE_ERROR" = @(
        @{
            Id   = "EVL_1_START_EVENTLOG"
            Name = "Ensure Windows EventLog service is running"
            Run  = {
                param($ctx)
                Set-Service -Name "EventLog" -StartupType Automatic -ErrorAction SilentlyContinue
                Start-Service -Name "EventLog" -ErrorAction SilentlyContinue
            }
        }
    )

    "NETWORK_ADAPTER_ERROR" = @(
        @{
            Id   = "NET_1_REFRESH_ADAPTERS"
            Name = "Refresh active Up physical adapters and bypass disconnected interfaces"
            Run  = {
                param($ctx)
                $ctx["UpAdaptersOnly"] = $true
            }
        }
    )

    "ACCOUNT_GROUP_LOCALE_ERROR" = @(
        @{
            Id   = "ACC_1_RESOLVE_BY_SID"
            Name = "Resolve BUILTIN\Administrators (S-1-5-32-544) & Users (S-1-5-32-545) by invariant SID"
            Run  = {
                param($ctx)
                $admSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")
                $usrSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-545")
                $ctx["AdminsGroupName"] = ($admSid.Translate([System.Security.Principal.NTAccount]).Value -split '\\')[-1]
                $ctx["UsersGroupName"]  = ($usrSid.Translate([System.Security.Principal.NTAccount]).Value -split '\\')[-1]
            }
        }
    )

    "PENDING_REBOOT_LOCK" = @(
        @{
            Id   = "REB_1_MARK_POST_REBOOT_RESUME"
            Name = "Flag action for automatic post-reboot continuation via SecOps-PostReboot-Resume"
            Run  = {
                param($ctx)
                $ctx["RequiresPostRebootResume"] = $true
            }
        }
    )

    "GENERIC_TRANSIENT_OR_UNKNOWN" = @(
        @{
            Id   = "GEN_1_BACKOFF_AND_MODULE_REFRESH"
            Name = "Pause briefly (transient lock backoff) and refresh Windows inbox modules"
            Run  = {
                param($ctx)
                Start-Sleep -Milliseconds 750
                Import-Module NetSecurity, Defender, DnsClient -ErrorAction SilentlyContinue
            }
        }
    )
}

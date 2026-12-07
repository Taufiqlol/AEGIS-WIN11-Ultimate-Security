#Requires -Version 5.1
<#
.SYNOPSIS
    AEGIS-WIN11 Core Library (Self-Healing Registry/Service Primitives, SID Resolution, Profile Loader).
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Project: Ultimate Security (Agents Only) — AEGIS-WIN11 v1.0.0
#>

Set-StrictMode -Version Latest

$script:AegisRepoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $script:AegisRepoRoot "engine\RemediationEngine.ps1")

$script:SecOpsRoot    = "C:\SecOps"
$script:BackupRoot    = "C:\SecOps\Backups"
$script:LogRoot       = "C:\SecOps\Logs"
$script:ToolsRoot     = "C:\SecOps\Aegis"
$script:WdacRoot      = "C:\SecOps\WDAC"

function Assert-Administrator {
    $identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "AEGIS-WIN11 requires an elevated Administrator PowerShell session."
    }
}

function Get-LocalGroupNameBySid {
    <#
    .SYNOPSIS
        Resolves built-in Windows local group names locale-independently via SID
        (S-1-5-32-544 = Administrators, S-1-5-32-545 = Users). Works on any OS language.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$SidString
    )
    $sid = New-Object System.Security.Principal.SecurityIdentifier($SidString)
    $nt  = $sid.Translate([System.Security.Principal.NTAccount]).Value
    return ($nt -split '\\')[-1]
}

function Protect-AdminOnlyDirectory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -Path $Path -ItemType Directory -Force | Out-Null
    }

    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)

    $inheritFlags = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor `
                    [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $propFlags    = [System.Security.AccessControl.PropagationFlags]::None
    $allowType    = [System.Security.AccessControl.AccessControlType]::Allow
    $fullControl  = [System.Security.AccessControl.FileSystemRights]::FullControl

    $systemSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
    $adminsSid = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")

    $acl.SetOwner($adminsSid)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($systemSid, $fullControl, $inheritFlags, $propFlags, $allowType)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($adminsSid, $fullControl, $inheritFlags, $propFlags, $allowType)))

    Set-Acl -Path $Path -AclObject $acl
}

function Initialize-SecOpsDirectories {
    foreach ($dir in @(
        $script:SecOpsRoot,
        $script:BackupRoot,
        $script:LogRoot,
        $script:ToolsRoot,
        $script:WdacRoot,
        (Join-Path $script:LogRoot "PS_Transcripts"),
        (Join-Path $script:LogRoot "Audits"),
        (Join-Path $script:LogRoot "Firewall")
    )) {
        Protect-AdminOnlyDirectory -Path $dir
    }
}

function Write-SecLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Message,
        [ValidateSet("INFO", "OK", "WARN", "ERROR", "SECTION")] [string]$Level = "INFO",
        [string]$LogFile = ""
    )

    $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    $line = "[$timestamp] [$Level] $Message"

    switch ($Level) {
        "SECTION" {
            Write-Host ""
            Write-Host ("=" * 82) -ForegroundColor Cyan
            Write-Host "  $Message" -ForegroundColor Cyan
            Write-Host ("=" * 82) -ForegroundColor Cyan
        }
        "OK"      { Write-Host $line -ForegroundColor Green }
        "WARN"    { Write-Host $line -ForegroundColor Yellow }
        "ERROR"   { Write-Host $line -ForegroundColor Red }
        default   { Write-Host $line -ForegroundColor Gray }
    }

    if ([string]::IsNullOrWhiteSpace($LogFile) -and (Test-Path -LiteralPath $script:LogRoot)) {
        $LogFile = Join-Path $script:LogRoot "aegis_hardening.log"
    }

    if (-not [string]::IsNullOrWhiteSpace($LogFile)) {
        try { Add-Content -Path $LogFile -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue } catch { }
    }
}

function Get-AegisProfile {
    [CmdletBinding()]
    param(
        [string]$ProfilePath = "",
        [int]$Tier = 0
    )

    if (-not [string]::IsNullOrWhiteSpace($ProfilePath)) {
        if (-not (Test-Path -LiteralPath $ProfilePath)) {
            throw "Profile file not found: $ProfilePath"
        }
        return (Get-Content -LiteralPath $ProfilePath -Raw | ConvertFrom-Json)
    }

    $tierMap = @{
        1 = "tier1-essential-hygiene.json"
        2 = "tier2-hardened-pro.json"
        3 = "tier3-fortress-stig.json"
        4 = "tier4-extreme-lockdown.json"
        5 = "tier5-ultra-ultimate-extreme.json"
    }

    if ($Tier -ge 1 -and $Tier -le 5) {
        $p = Join-Path (Join-Path $script:AegisRepoRoot "profiles") $tierMap[$Tier]
        return (Get-Content -LiteralPath $p -Raw | ConvertFrom-Json)
    }

    $active = Join-Path (Join-Path $script:AegisRepoRoot "profiles") "active-profile.json"
    if (Test-Path -LiteralPath $active) {
        return (Get-Content -LiteralPath $active -Raw | ConvertFrom-Json)
    }

    # Default to Tier 4 if invoked directly without profile
    $def = Join-Path (Join-Path $script:AegisRepoRoot "profiles") $tierMap[4]
    return (Get-Content -LiteralPath $def -Raw | ConvertFrom-Json)
}

function Get-SafeRegistryValue {
    [CmdletBinding()]
    param([string]$Path, [string]$Name)
    try {
        return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name
    } catch {
        return $null
    }
}

function Get-LatestBackupDirectory {
    if (-not (Test-Path -LiteralPath $script:BackupRoot)) { return $null }
    $latest = Get-ChildItem -Path $script:BackupRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1
    if ($latest) { return $latest.FullName }
    return $null
}

function Save-RegistryOriginalValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [Parameter(Mandatory = $true)] [string]$Name,
        [string]$BackupDir = ""
    )

    if ([string]::IsNullOrWhiteSpace($BackupDir)) { $BackupDir = Get-LatestBackupDirectory }
    if ([string]::IsNullOrWhiteSpace($BackupDir)) { return }

    $ledgerPath = Join-Path $BackupDir "registry_ledger.jsonl"
    $existed    = $false
    $origValue  = $null
    $origType   = $null

    if (Test-Path -LiteralPath $Path) {
        try {
            $item = Get-Item -LiteralPath $Path -ErrorAction Stop
            if ($item.Property -contains $Name) {
                $existed   = $true
                $origValue = $item.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $origType  = $item.GetValueKind($Name).ToString()
            }
        } catch { }
    }

    $entry = [ordered]@{
        Timestamp = (Get-Date).ToString("o")
        Path      = $Path
        Name      = $Name
        Existed   = $existed
        Type      = $origType
        Value     = $origValue
    }
    try { ($entry | ConvertTo-Json -Compress) | Add-Content -Path $ledgerPath -Encoding UTF8 } catch { }
}

function Set-HardenedRegistryValue {
    <#
    .SYNOPSIS
        Self-healing, rollback-tracked Registry writer. Automatically triggers
        REGISTRY_ACL_DENIED ownership/ACL repair or reg.exe fallback if blocked.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [Parameter(Mandatory = $true)] [string]$Name,
        [Parameter(Mandatory = $true)] $Value,
        [ValidateSet("String", "ExpandString", "Binary", "DWord", "MultiString", "QWord")]
        [string]$Type = "DWord",
        [string]$BackupDir = ""
    )

    Save-RegistryOriginalValue -Path $Path -Name $Name -BackupDir $BackupDir

    $ctx = @{ RegistryPath = $Path; Name = $Name; Value = $Value; Type = $Type }
    $regTypeMap = @{ "DWord" = "REG_DWORD"; "QWord" = "REG_QWORD"; "String" = "REG_SZ"; "ExpandString" = "REG_EXPAND_SZ"; "MultiString" = "REG_MULTI_SZ"; "Binary" = "REG_BINARY" }

    $res = Invoke-ResilientAction `
        -ActionId "REG_SET_$Name" `
        -Description "Set $Path\$Name = $Value" `
        -Context $ctx `
        -MaxAttempts 4 `
        -MaxRecursionDepth 3 `
        -Action {
            param($c)
            if (-not (Test-Path -LiteralPath $c.RegistryPath)) {
                New-Item -Path $c.RegistryPath -Force -ErrorAction Stop | Out-Null
            }
            if ($c.ContainsKey("UseRegExeFallback") -and $c["UseRegExeFallback"]) {
                $nativeKey = $c.RegistryPath -replace '^HKLM:\\', 'HKLM\' -replace '^HKCU:\\', 'HKCU\'
                & reg.exe add $nativeKey /v $c.Name /t $regTypeMap[$c.Type] /d "$($c.Value)" /f 2>$null | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "reg.exe add failed with code $LASTEXITCODE" }
            } else {
                New-ItemProperty -Path $c.RegistryPath -Name $c.Name -Value $c.Value -PropertyType $c.Type -Force -ErrorAction Stop | Out-Null
            }
        } `
        -FallbackAction {
            param($c)
            $nativeKey = $c.RegistryPath -replace '^HKLM:\\', 'HKLM\' -replace '^HKCU:\\', 'HKCU\'
            & reg.exe add $nativeKey /v $c.Name /t $regTypeMap[$c.Type] /d "$($c.Value)" /f 2>$null | Out-Null
        }

    if (-not $res.Success) {
        Write-SecLog -Level WARN -Message "Registry write [$Path\$Name] could not complete after self-healing: $($res.LastError)"
    }
}

function Set-ServiceStateSafe {
    <#
    .SYNOPSIS
        Self-healing service disabler/configurator with topological dependent stop,
        sc.exe fallback, and recursive TrustedInstaller Registry ACL repair.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Name,
        [ValidateSet("Disabled", "Manual", "Automatic")] [string]$StartupType = "Disabled",
        [switch]$StopNow,
        [string]$BackupDir = ""
    )

    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) { return }

    $svcRegPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    Save-RegistryOriginalValue -Path $svcRegPath -Name "Start" -BackupDir $BackupDir
    $startMap = @{ "Automatic" = 2; "Manual" = 3; "Disabled" = 4 }
    $targetCode = $startMap[$StartupType]

    $ctx = @{ ServiceName = $Name; RegistryPath = $svcRegPath; TargetCode = $targetCode; StartupType = $StartupType; StopNow = [bool]$StopNow }

    $res = Invoke-ResilientAction `
        -ActionId "SVC_$Name" `
        -Description "Set service '$Name' to $StartupType" `
        -Context $ctx `
        -HintClass "SERVICE_PROTECTED_OR_DEPENDENCY" `
        -MaxAttempts 4 `
        -MaxRecursionDepth 4 `
        -Action {
            param($c)
            if ($c.StopNow) {
                $cur = Get-Service -Name $c.ServiceName -ErrorAction SilentlyContinue
                if ($cur -and $cur.Status -ne "Stopped") {
                    Stop-Service -Name $c.ServiceName -Force -ErrorAction SilentlyContinue
                }
            }
            Set-Service -Name $c.ServiceName -StartupType $c.StartupType -ErrorAction Stop
        } `
        -Verify {
            param($c)
            $val = Get-SafeRegistryValue -Path $c.RegistryPath -Name "Start"
            return ($val -eq $c.TargetCode)
        } `
        -FallbackAction {
            param($c)
            Set-HardenedRegistryValue -Path $c.RegistryPath -Name "Start" -Value $c.TargetCode -Type DWord -BackupDir $BackupDir
        }

    if ($res.Success) {
        Write-SecLog -Level OK -Message "Service '$Name' verified at $StartupType (Attempts=$($res.Attempts))."
    } else {
        Write-SecLog -Level WARN -Message "Protected service '$Name' resisted modification: $($res.LastError)"
    }
}

function Get-ApprovedApplicationPaths {
    <#
    .SYNOPSIS
        Discovers installed executable paths filtered by the profile's AllowedAppCategories
        plus any user-supplied ExtraAllowedExecutables.
    #>
    [CmdletBinding()]
    param(
        [string[]]$AllowedCategories = @("CoreOS","Brave","Edge","Firefox","VSCode","Git","Antigravity","Bitwarden","KeePassXC","Signal","Thunderbird","VPN"),
        [string[]]$AdditionalPaths = @()
    )

    $userProfiles = Get-ChildItem -Path "C:\Users" -Directory -ErrorAction SilentlyContinue |
                    Where-Object { $_.Name -notin @("Public", "Default", "Default User", "All Users") } |
                    Select-Object -ExpandProperty FullName

    $candidates = New-Object System.Collections.Generic.List[hashtable]

    $systemSpecs = @(
        @{ Cat = "Brave";       App = "Brave";       Path = "C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe"; Ports = @(443); Dir = "C:\Program Files\BraveSoftware\Brave-Browser\Application" }
        @{ Cat = "Edge";        App = "Edge";        Path = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";       Ports = @(443); Dir = "C:\Program Files (x86)\Microsoft\Edge\Application" }
        @{ Cat = "Edge";        App = "Edge64";      Path = "C:\Program Files\Microsoft\Edge\Application\msedge.exe";             Ports = @(443); Dir = "C:\Program Files\Microsoft\Edge\Application" }
        @{ Cat = "Firefox";     App = "Firefox";     Path = "C:\Program Files\Mozilla Firefox\firefox.exe";                       Ports = @(443); Dir = "C:\Program Files\Mozilla Firefox" }
        @{ Cat = "VSCode";      App = "VSCode";      Path = "C:\Program Files\Microsoft VS Code\Code.exe";                        Ports = @(443); Dir = "C:\Program Files\Microsoft VS Code" }
        @{ Cat = "Git";         App = "Git";         Path = "C:\Program Files\Git\cmd\git.exe";                                   Ports = @(443, 22); Dir = "C:\Program Files\Git" }
        @{ Cat = "Git";         App = "GitRemote";   Path = "C:\Program Files\Git\mingw64\libexec\git-core\git-remote-https.exe"; Ports = @(443); Dir = "C:\Program Files\Git" }
        @{ Cat = "Git";         App = "GitSSH";      Path = "C:\Program Files\Git\usr\bin\ssh.exe";                               Ports = @(22, 443); Dir = "C:\Program Files\Git" }
        @{ Cat = "Bitwarden";   App = "Bitwarden";   Path = "C:\Program Files\Bitwarden\Bitwarden.exe";                           Ports = @(443); Dir = "C:\Program Files\Bitwarden" }
        @{ Cat = "KeePassXC";   App = "KeePassXC";   Path = "C:\Program Files\KeePassXC\KeePassXC.exe";                           Ports = @(443); Dir = "C:\Program Files\KeePassXC" }
        @{ Cat = "Thunderbird"; App = "Thunderbird"; Path = "C:\Program Files\Mozilla Thunderbird\thunderbird.exe";               Ports = @(443, 993, 465, 587); Dir = "C:\Program Files\Mozilla Thunderbird" }
        @{ Cat = "VPN";         App = "WireGuard";   Path = "C:\Program Files\WireGuard\wireguard.exe";                           Ports = @(443, 51820); Dir = "C:\Program Files\WireGuard" }
        @{ Cat = "VPN";         App = "Mullvad";     Path = "C:\Program Files\Mullvad VPN\resources\mullvad-daemon.exe";          Ports = @(443, 51820, 53); Dir = "C:\Program Files\Mullvad VPN" }
        @{ Cat = "VPN";         App = "ProtonVPN";   Path = "C:\Program Files\Proton\VPN\ProtonVPN.exe";                          Ports = @(443, 51820, 1194); Dir = "C:\Program Files\Proton\VPN" }
    )

    foreach ($spec in $systemSpecs) {
        if (($AllowedCategories -contains $spec.Cat) -and (Test-Path -LiteralPath $spec.Path)) {
            $candidates.Add($spec)
        }
    }

    foreach ($uProfile in $userProfiles) {
        $userSpecs = @(
            @{ Cat = "Antigravity"; App = "Antigravity";       Path = (Join-Path $uProfile "AppData\Local\Programs\Antigravity\Antigravity.exe");         Ports = @(443); Dir = (Join-Path $uProfile "AppData\Local\Programs\Antigravity") }
            @{ Cat = "Antigravity"; App = "AntigravityServer"; Path = (Join-Path $uProfile "AppData\Local\Programs\Antigravity\resources\app\extensions\antigravity\bin\language_server_windows_x64.exe"); Ports = @(443); Dir = (Join-Path $uProfile "AppData\Local\Programs\Antigravity") }
            @{ Cat = "VSCode";      App = "VSCodeUser";        Path = (Join-Path $uProfile "AppData\Local\Programs\Microsoft VS Code\Code.exe");          Ports = @(443); Dir = (Join-Path $uProfile "AppData\Local\Programs\Microsoft VS Code") }
            @{ Cat = "Bitwarden";   App = "BitwardenUser";     Path = (Join-Path $uProfile "AppData\Local\Programs\Bitwarden\Bitwarden.exe");             Ports = @(443); Dir = (Join-Path $uProfile "AppData\Local\Programs\Bitwarden") }
            @{ Cat = "Signal";      App = "Signal";            Path = (Join-Path $uProfile "AppData\Local\Programs\signal-desktop\Signal.exe");           Ports = @(443); Dir = (Join-Path $uProfile "AppData\Local\Programs\signal-desktop") }
            @{ Cat = "Brave";       App = "BraveUser";         Path = (Join-Path $uProfile "AppData\Local\BraveSoftware\Brave-Browser\Application\brave.exe"); Ports = @(443); Dir = (Join-Path $uProfile "AppData\Local\BraveSoftware\Brave-Browser\Application") }
        )
        foreach ($spec in $userSpecs) {
            if (($AllowedCategories -contains $spec.Cat) -and (Test-Path -LiteralPath $spec.Path)) {
                $candidates.Add($spec)
            }
        }
    }

    foreach ($extra in $AdditionalPaths) {
        if (-not [string]::IsNullOrWhiteSpace($extra) -and (Test-Path -LiteralPath $extra)) {
            $dir  = Split-Path -Path $extra -Parent
            $name = [System.IO.Path]::GetFileNameWithoutExtension($extra)
            $candidates.Add(@{ Cat = "Custom"; App = "Custom_$name"; Path = $extra; Ports = @(443); Dir = $dir })
        }
    }

    return $candidates
}

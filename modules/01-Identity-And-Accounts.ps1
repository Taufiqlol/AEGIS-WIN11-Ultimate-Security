#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Module 01: Adaptive Identity, Locale-Independent Account Separation, UAC & Auth Hardening.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Adapts cleanly across Tiers 1-5 using the active JSON profile and resolves built-in
    Windows groups by invariant SID (S-1-5-32-544 / S-1-5-32-545) so it works globally.
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [object]$Profile,
    [string]$BackupDir = "",
    [switch]$NonInteractive
)

$ErrorActionPreference = "Stop"
. (Join-Path (Split-Path $PSScriptRoot -Parent) "lib\Common.ps1")

Assert-Administrator
if ([string]::IsNullOrWhiteSpace($BackupDir)) { $BackupDir = Get-LatestBackupDirectory }

$idCfg       = $Profile.Identity
$adminsGroup = Get-LocalGroupNameBySid -SidString "S-1-5-32-544"
$usersGroup  = Get-LocalGroupNameBySid -SidString "S-1-5-32-545"
$currentUser = $env:USERNAME

Write-SecLog -Level SECTION -Message "MODULE 01: IDENTITY, ACCOUNT SEPARATION & UAC (Tier $($Profile.TierLevel))"

# 1. Dedicated Local Administrator & Safe Daily Demotion (Tiers 3-5 or Custom)
if ($idCfg.SeparateAdminAccount) {
    $dedName = $idCfg.DedicatedAdminName
    $existingAdmin = Get-LocalUser -Name $dedName -ErrorAction SilentlyContinue
    $adminReady = $false

    if (-not $existingAdmin) {
        if ($NonInteractive) {
            Write-SecLog -Level WARN -Message "NonInteractive: Skipping dedicated Admin creation ('$dedName')."
        } else {
            Write-Host ""
            Write-Host "Creating dedicated local Admin '$dedName' (min $($idCfg.MinPasswordLength) chars)." -ForegroundColor Yellow
            $pwValid = $false
            $secPw   = $null
            while (-not $pwValid) {
                $p1 = Read-Host "Set strong passphrase for '$dedName' (min $($idCfg.MinPasswordLength) chars)" -AsSecureString
                $p2 = Read-Host "Confirm passphrase for '$dedName'" -AsSecureString
                $b1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($p1)
                $b2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($p2)
                try {
                    $s1 = [Runtime.InteropServices.Marshal]::PtrToStringAuto($b1)
                    $s2 = [Runtime.InteropServices.Marshal]::PtrToStringAuto($b2)
                    if ($s1 -ne $s2) { Write-Host "Passphrases do not match." -ForegroundColor Red }
                    elseif ($s1.Length -lt [int]$idCfg.MinPasswordLength) { Write-Host "Minimum length is $($idCfg.MinPasswordLength) characters." -ForegroundColor Red }
                    else { $secPw = $p1; $pwValid = $true }
                } finally {
                    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b1)
                    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b2)
                    $s1 = $null; $s2 = $null
                }
            }

            $res = Invoke-ResilientAction -ActionId "ID_CREATE_ADMIN" -Description "Create dedicated Admin $dedName" -HintClass "ACCOUNT_GROUP_LOCALE_ERROR" -Action {
                New-LocalUser -Name $dedName -Password $secPw -FullName "AEGIS Dedicated Administrator" `
                              -Description "Privileged maintenance account only." -AccountNeverExpires -PasswordNeverExpires:$false | Out-Null
                Add-LocalGroupMember -Group $adminsGroup -Member $dedName
            }
            if ($res.Success) {
                Write-SecLog -Level OK -Message "Created dedicated local Admin '$dedName' in '$adminsGroup'."
                $adminReady = $true
            }
        }
    } else {
        if (-not $existingAdmin.Enabled) { Enable-LocalUser -Name $dedName }
        $isMem = @(Get-LocalGroupMember -Group $adminsGroup | Where-Object { $_.Name -like "*\$dedName" }).Count -gt 0
        if (-not $isMem) { Add-LocalGroupMember -Group $adminsGroup -Member $dedName }
        Write-SecLog -Level OK -Message "Verified dedicated Admin '$dedName' active in '$adminsGroup'."
        $adminReady = $true
    }

    if ($adminReady -and ($currentUser -ne $dedName)) {
        $curIsAdmin = @(Get-LocalGroupMember -Group $adminsGroup | Where-Object { $_.Name -like "*\$currentUser" }).Count -gt 0
        if ($curIsAdmin) {
            if ($idCfg.DeferDailyDemotion -or $NonInteractive) {
                Write-SecLog -Level WARN -Message "Daily account demotion deferred. After verifying '$dedName' login, run: Remove-LocalGroupMember -Group '$adminsGroup' -Member '$currentUser'"
            } else {
                Remove-LocalGroupMember -Group $adminsGroup -Member $currentUser
                $inUsers = @(Get-LocalGroupMember -Group $usersGroup -ErrorAction SilentlyContinue | Where-Object { $_.Name -like "*\$currentUser" }).Count -gt 0
                if (-not $inUsers) { Add-LocalGroupMember -Group $usersGroup -Member $currentUser -ErrorAction SilentlyContinue }
                Write-SecLog -Level OK -Message "Demoted daily account '$currentUser' to Standard User (effective next logon)."
            }
        }
    }
}

# 2. Disable Built-in Guest & Administrator Accounts (Safe Check)
if ($idCfg.DisableBuiltInAccounts) {
    $guest = Get-LocalUser | Where-Object { $_.SID.Value -like "*-501" } | Select-Object -First 1
    if ($guest -and $guest.Enabled) {
        Disable-LocalUser -SID $guest.SID
        Write-SecLog -Level OK -Message "Disabled built-in Guest account."
    }
    $bAdmin = Get-LocalUser | Where-Object { $_.SID.Value -like "*-500" } | Select-Object -First 1
    $otherAdmins = @(Get-LocalGroupMember -Group $adminsGroup | ForEach-Object {
        Get-LocalUser -Name (($_.Name -split '\\')[-1]) -ErrorAction SilentlyContinue
    } | Where-Object { $_ -and $_.Enabled -and ($_.SID.Value -notlike "*-500") })
    if ($bAdmin -and $bAdmin.Enabled -and $otherAdmins.Count -ge 1) {
        Disable-LocalUser -SID $bAdmin.SID
        Write-SecLog -Level OK -Message "Disabled built-in Administrator account (replacement active admin verified)."
    }
}

# 3. Account Lockout & Password Length
& net.exe accounts /lockoutthreshold:$($idCfg.AccountLockoutThreshold) `
                   /lockoutduration:$($idCfg.AccountLockoutDurationMins) `
                   /lockoutwindow:$($idCfg.AccountLockoutDurationMins) `
                   /minpwlen:$($idCfg.MinPasswordLength) 2>$null | Out-Null
Write-SecLog -Level OK -Message "Account lockout set ($($idCfg.AccountLockoutThreshold) attempts -> $($idCfg.AccountLockoutDurationMins)m; min length $($idCfg.MinPasswordLength))."

# 4. Adaptive UAC Hardening
$uacPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
Set-HardenedRegistryValue -Path $uacPath -Name "EnableLUA"              -Value 1 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $uacPath -Name "PromptOnSecureDesktop"  -Value 1 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $uacPath -Name "EnableInstallerDetection" -Value 1 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $uacPath -Name "EnableSecureUIAPaths"   -Value 1 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $uacPath -Name "EnableVirtualization"   -Value 1 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $uacPath -Name "FilterAdministratorToken" -Value 1 -Type DWord -BackupDir $BackupDir

switch ($idCfg.UacLevel) {
    "MaximumSignedSecureDesktop" {
        Set-HardenedRegistryValue -Path $uacPath -Name "ConsentPromptBehaviorAdmin"  -Value 1 -Type DWord -BackupDir $BackupDir
        Set-HardenedRegistryValue -Path $uacPath -Name "ConsentPromptBehaviorUser"   -Value 1 -Type DWord -BackupDir $BackupDir
        Set-HardenedRegistryValue -Path $uacPath -Name "ValidateAdminCodeSignatures" -Value 1 -Type DWord -BackupDir $BackupDir
    }
    "High" {
        Set-HardenedRegistryValue -Path $uacPath -Name "ConsentPromptBehaviorAdmin"  -Value 2 -Type DWord -BackupDir $BackupDir
        Set-HardenedRegistryValue -Path $uacPath -Name "ConsentPromptBehaviorUser"   -Value 1 -Type DWord -BackupDir $BackupDir
        Set-HardenedRegistryValue -Path $uacPath -Name "ValidateAdminCodeSignatures" -Value 0 -Type DWord -BackupDir $BackupDir
    }
    default {
        Set-HardenedRegistryValue -Path $uacPath -Name "ConsentPromptBehaviorAdmin"  -Value 2 -Type DWord -BackupDir $BackupDir
        Set-HardenedRegistryValue -Path $uacPath -Name "ConsentPromptBehaviorUser"   -Value 3 -Type DWord -BackupDir $BackupDir
    }
}

Set-HardenedRegistryValue -Path $uacPath -Name "InactivityTimeoutSecs"       -Value ([int]$idCfg.IdleLockSeconds) -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $uacPath -Name "DontDisplayLastUserName"     -Value $(if ($idCfg.HideLastUsername) { 1 } else { 0 }) -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $uacPath -Name "DisableCAD"                  -Value $(if ($idCfg.RequireCtrlAltDel) { 0 } else { 1 }) -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $uacPath -Name "LocalAccountTokenFilterPolicy" -Value 0 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $uacPath -Name "ShutdownWithoutLogon"        -Value 0 -Type DWord -BackupDir $BackupDir

# 5. LSA / NTLMv2 / WDigest / Cached Logons
$lsaPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
if ($idCfg.EnforceNtlmV2Only) {
    Set-HardenedRegistryValue -Path $lsaPath -Name "LmCompatibilityLevel"      -Value 5 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $lsaPath -Name "NoLMHash"                  -Value 1 -Type DWord -BackupDir $BackupDir
}
Set-HardenedRegistryValue -Path $lsaPath -Name "RestrictAnonymous"         -Value 1 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $lsaPath -Name "RestrictAnonymousSAM"      -Value 1 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $lsaPath -Name "EveryoneIncludesAnonymous" -Value 0 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $lsaPath -Name "LimitBlankPasswordUse"     -Value 1 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $lsaPath -Name "DisableDomainCreds"        -Value 1 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $lsaPath -Name "RestrictRemoteSAM"         -Value "O:BAG:BAD:(A;;RC;;;BA)" -Type String -BackupDir $BackupDir

if ($idCfg.DisableWDigest) {
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" -Name "UseLogonCredential" -Value 0 -Type DWord -BackupDir $BackupDir
}
if ($idCfg.ZeroCachedLogons) {
    Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -Name "CachedLogonsCount" -Value "0" -Type String -BackupDir $BackupDir
}
Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -Name "AutoAdminLogon" -Value "0" -Type String -BackupDir $BackupDir
Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization" -Name "NoLockScreenCamera" -Value 1 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredUI" -Name "DisablePasswordReveal" -Value 1 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "DisableLockScreenAppNotifications" -Value 1 -Type DWord -BackupDir $BackupDir

Write-SecLog -Level OK -Message "Module 01 complete (UAC=$($idCfg.UacLevel), IdleLock=$($idCfg.IdleLockSeconds)s)."

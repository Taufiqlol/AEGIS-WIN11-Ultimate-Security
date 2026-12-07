#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Module 02: Adaptive Kernel Isolation (VBS/HVCI/Credential Guard), BitLocker & Hibernate.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Supports BitLocker modes: PolicyOnly | TpmOnly | TpmAndPin | TpmPinAndStartupKey
    Includes autonomous self-healing for WinRE disabled, uninitialized TPM, and TPM-only
    protector conflicts.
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

$kbCfg = $Profile.KernelAndBitLocker
Write-SecLog -Level SECTION -Message "MODULE 02: KERNEL ISOLATION, BITLOCKER ($($kbCfg.BitLockerMode)) & HIBERNATE"

# 1. VBS, HVCI, Credential Guard, LSA PPL, Shadow Stacks & Driver Blocklist
if ($kbCfg.EnforceVbsHvci) {
    $dgPath = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard"
    Set-HardenedRegistryValue -Path $dgPath -Name "EnableVirtualizationBasedSecurity" -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $dgPath -Name "RequirePlatformSecurityFeatures"   -Value 3 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $dgPath -Name "Locked"                            -Value 1 -Type DWord -BackupDir $BackupDir

    $hvciPath = "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity"
    Set-HardenedRegistryValue -Path $hvciPath -Name "Enabled" -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $hvciPath -Name "Locked"  -Value 1 -Type DWord -BackupDir $BackupDir

    $dgPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard"
    Set-HardenedRegistryValue -Path $dgPol -Name "EnableVirtualizationBasedSecurity" -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $dgPol -Name "RequirePlatformSecurityFeatures"   -Value 3 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $dgPol -Name "HypervisorEnforcedCodeIntegrity"   -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $dgPol -Name "ConfigureSystemGuardLaunch"        -Value 1 -Type DWord -BackupDir $BackupDir
}

if ($kbCfg.EnforceCredentialGuardUefi) {
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\CredentialGuard" -Name "Enabled" -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "LsaCfgFlags" -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard" -Name "LsaCfgFlags" -Value 1 -Type DWord -BackupDir $BackupDir
}

if ($kbCfg.EnforceLsaRunAsPpl) {
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL" -Value 1 -Type DWord -BackupDir $BackupDir
}
if ($kbCfg.EnforceKernelShadowStacks) {
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\KernelShadowStacks" -Name "Enabled" -Value 1 -Type DWord -BackupDir $BackupDir
}
if ($kbCfg.EnforceVulnerableDriverBlocklist) {
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config" -Name "VulnerableDriverBlocklistEnable" -Value 1 -Type DWord -BackupDir $BackupDir
}
Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch" -Name "DriverLoadPolicy" -Value 3 -Type DWord -BackupDir $BackupDir

if ($kbCfg.HardenBcdFlags) {
    & bcdedit.exe /set "{current}" debug off 2>$null | Out-Null
    & bcdedit.exe /set "{current}" testsigning off 2>$null | Out-Null
    & bcdedit.exe /set "{current}" nointegritychecks off 2>$null | Out-Null
    & bcdedit.exe /set "{current}" nx AlwaysOn 2>$null | Out-Null
    & bcdedit.exe /set "{current}" hypervisorlaunchtype auto 2>$null | Out-Null
    Write-SecLog -Level OK -Message "Kernel VBS/HVCI/LSA/BCD flags hardened."
}

# 2. BitLocker FVE Group Policies (XTS-AES-256)
$fvePath = "HKLM:\SOFTWARE\Policies\Microsoft\FVE"
Set-HardenedRegistryValue -Path $fvePath -Name "EncryptionMethodWithXtsOs"  -Value 7 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $fvePath -Name "EncryptionMethodWithXtsFdv" -Value 7 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $fvePath -Name "EncryptionMethodWithXtsRdv" -Value 7 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $fvePath -Name "UseAdvancedStartup"         -Value 1 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $fvePath -Name "EnableBDEWithNoTPM"         -Value 0 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $fvePath -Name "UseEnhancedPin"             -Value 1 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $fvePath -Name "MinimumPIN"                 -Value ([int]$kbCfg.BitLockerMinPinLength) -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path $fvePath -Name "OSRecovery"                 -Value 1 -Type DWord -BackupDir $BackupDir

if ($kbCfg.BitLockerMode -in @("TpmAndPin", "TpmPinAndStartupKey")) {
    Set-HardenedRegistryValue -Path $fvePath -Name "UseTPM"       -Value 2 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $fvePath -Name "UseTPMPIN"    -Value $(if ($kbCfg.BitLockerMode -eq "TpmAndPin") { 1 } else { 2 }) -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $fvePath -Name "UseTPMKeyPIN" -Value $(if ($kbCfg.BitLockerMode -eq "TpmPinAndStartupKey") { 1 } else { 2 }) -Type DWord -BackupDir $BackupDir
}
if ($kbCfg.BlockCloudRecoveryBackup) {
    Set-HardenedRegistryValue -Path $fvePath -Name "OSActiveDirectoryBackup"        -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $fvePath -Name "OSRequireActiveDirectoryBackup" -Value 0 -Type DWord -BackupDir $BackupDir
}
if ($kbCfg.DenyUnencryptedDriveWrite) {
    Set-HardenedRegistryValue -Path $fvePath -Name "FDVDenyWriteAccess" -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $fvePath -Name "RDVDenyWriteAccess" -Value 1 -Type DWord -BackupDir $BackupDir
}

# 3. Live Self-Healing BitLocker Provisioning
if ($kbCfg.BitLockerMode -ne "PolicyOnly" -and -not $NonInteractive) {
    $blRes = Invoke-ResilientAction `
        -ActionId "BITLOCKER_PROVISION" `
        -Description "Provision BitLocker ($($kbCfg.BitLockerMode)) on C:" `
        -HintClass "BITLOCKER_TPM_OR_WINRE" `
        -MaxAttempts 4 `
        -Action {
            param($c)
            $vol = Get-BitLockerVolume -MountPoint "C:" -ErrorAction Stop
            $hasRec = @($vol.KeyProtector | Where-Object { $_.KeyProtectorType -eq "RecoveryPassword" }).Count -gt 0
            if (-not $hasRec) {
                Add-BitLockerKeyProtector -MountPoint "C:" -RecoveryPasswordProtector | Out-Null
                $vol = Get-BitLockerVolume -MountPoint "C:"
            }

            # Export 48-digit recovery password strictly offline
            $recList = @($vol.KeyProtector | Where-Object { $_.KeyProtectorType -eq "RecoveryPassword" })
            $keyFile = Join-Path $BackupDir "BITLOCKER_RECOVERY_KEY_MOVE_OFFLINE.txt"
            $lines = @("AEGIS-WIN11 BITLOCKER RECOVERY KEY - PRINT/WRITE OFFLINE THEN DELETE IMMEDIATELY!", "")
            foreach ($rp in $recList) { $lines += "ID: $($rp.KeyProtectorId)  |  KEY: $($rp.RecoveryPassword)" }
            $lines | Set-Content -Path $keyFile -Encoding UTF8

            if ($kbCfg.BitLockerMode -eq "TpmOnly") {
                if ($vol.VolumeStatus -eq "FullyDecrypted") {
                    Enable-BitLocker -MountPoint "C:" -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmProtector -SkipHardwareTest | Out-Null
                } elseif ($vol.ProtectionStatus -ne "On") {
                    Resume-BitLocker -MountPoint "C:" | Out-Null
                }
                return
            }

            $targetTypes = if ($kbCfg.BitLockerMode -eq "TpmPinAndStartupKey") { @("TpmPinAndStartupKey") } else { @("TpmPin", "TpmPinAndStartupKey") }
            $alreadySet  = @($vol.KeyProtector | Where-Object { $_.KeyProtectorType -in $targetTypes }).Count -gt 0
            if ($alreadySet) {
                if ($vol.ProtectionStatus -ne "On") { Resume-BitLocker -MountPoint "C:" | Out-Null }
                Write-SecLog -Level OK -Message "BitLocker protector ($($kbCfg.BitLockerMode)) already active on C:."
                return
            }

            Write-Host ""
            $lines | ForEach-Object { Write-Host $_ -ForegroundColor Cyan }
            Write-Host "Saved temporarily to: $keyFile — RECORD OFFLINE & DELETE FILE!" -ForegroundColor Red
            $ack = Read-Host "Type SAVED after writing down the 48-digit Recovery Key offline"
            if ($ack -ne "SAVED") { return }

            $minPin = [int]$kbCfg.BitLockerMinPinLength
            $secPin = $null
            while ($null -eq $secPin) {
                $p1 = Read-Host "Enter Pre-Boot Enhanced PIN (min $minPin printable ASCII chars, US layout)" -AsSecureString
                $p2 = Read-Host "Confirm Pre-Boot Enhanced PIN" -AsSecureString
                $b1 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($p1)
                $b2 = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($p2)
                try {
                    $s1 = [Runtime.InteropServices.Marshal]::PtrToStringAuto($b1)
                    $s2 = [Runtime.InteropServices.Marshal]::PtrToStringAuto($b2)
                    if ($s1 -ne $s2) { Write-Host "PINs do not match." -ForegroundColor Red }
                    elseif ($s1.Length -lt $minPin -or $s1 -match '[^\x20-\x7E]') { Write-Host "PIN must be >= $minPin printable ASCII chars." -ForegroundColor Red }
                    else { $secPin = $p1 }
                } finally {
                    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b1); [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b2)
                    $s1 = $null; $s2 = $null
                }
            }

            $usbPath = ""
            if ($kbCfg.BitLockerMode -eq "TpmPinAndStartupKey") {
                $usbPath = (Read-Host "Insert FAT32 USB key and enter drive letter (e.g. E:)").Trim()
                if (-not (Test-Path -LiteralPath $usbPath)) { throw "USB Startup Key drive '$usbPath' not found." }
            }

            if ($vol.VolumeStatus -eq "FullyDecrypted") {
                if ($kbCfg.BitLockerMode -eq "TpmPinAndStartupKey") {
                    Enable-BitLocker -MountPoint "C:" -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmAndPinAndStartupKeyProtector -Pin $secPin -StartupKeyPath $usbPath -SkipHardwareTest | Out-Null
                } else {
                    Enable-BitLocker -MountPoint "C:" -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmAndPinProtector -Pin $secPin -SkipHardwareTest | Out-Null
                }
            } else {
                # Remove conflicting TPM-only protector safely (RecoveryPassword verified above)
                foreach ($tp in @($vol.KeyProtector | Where-Object { $_.KeyProtectorType -eq "Tpm" })) {
                    Remove-BitLockerKeyProtector -MountPoint "C:" -KeyProtectorId $tp.KeyProtectorId | Out-Null
                }
                if ($kbCfg.BitLockerMode -eq "TpmPinAndStartupKey") {
                    Add-BitLockerKeyProtector -MountPoint "C:" -TpmAndPinAndStartupKeyProtector -Pin $secPin -StartupKeyPath $usbPath | Out-Null
                } else {
                    Add-BitLockerKeyProtector -MountPoint "C:" -TpmAndPinProtector -Pin $secPin | Out-Null
                }
                if ($vol.ProtectionStatus -ne "On") { Resume-BitLocker -MountPoint "C:" | Out-Null }
            }
        }
    if ($blRes.Success) { Write-SecLog -Level OK -Message "BitLocker ($($kbCfg.BitLockerMode)) provisioned cleanly." }
    else { Write-SecLog -Level WARN -Message "BitLocker provisioning deferred/warning: $($blRes.LastError)" }
}

# 4. Hibernate Over Modern Standby / Sleep
if ($kbCfg.ForceHibernateOverSleep) {
    & powercfg.exe /hibernate on 2>$null | Out-Null
    & powercfg.exe /hibernate /type full 2>$null | Out-Null
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Power" -Name "PlatformAoAcOverride" -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Power" -Name "HibernateEnabled"     -Value 1 -Type DWord -BackupDir $BackupDir
    $netStandby = "HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9"
    Set-HardenedRegistryValue -Path $netStandby -Name "ACSettingIndex" -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $netStandby -Name "DCSettingIndex" -Value 0 -Type DWord -BackupDir $BackupDir
    & powercfg.exe /setacvalueindex SCHEME_CURRENT SUB_BUTTONS LIDACTION 2 2>$null | Out-Null
    & powercfg.exe /setdcvalueindex SCHEME_CURRENT SUB_BUTTONS LIDACTION 2 2>$null | Out-Null
    & powercfg.exe /setacvalueindex SCHEME_CURRENT SUB_BUTTONS PBUTTONACTION 2 2>$null | Out-Null
    & powercfg.exe /setdcvalueindex SCHEME_CURRENT SUB_BUTTONS PBUTTONACTION 2 2>$null | Out-Null
    & powercfg.exe /setacvalueindex SCHEME_CURRENT SUB_SLEEP STANDBYIDLE 0 2>$null | Out-Null
    & powercfg.exe /setdcvalueindex SCHEME_CURRENT SUB_SLEEP STANDBYIDLE 0 2>$null | Out-Null
    & powercfg.exe /setacvalueindex SCHEME_CURRENT SUB_SLEEP HIBERNATEIDLE 1800 2>$null | Out-Null
    & powercfg.exe /setdcvalueindex SCHEME_CURRENT SUB_SLEEP HIBERNATEIDLE 900 2>$null | Out-Null
    & powercfg.exe /setactive SCHEME_CURRENT 2>$null | Out-Null
    Write-SecLog -Level OK -Message "Forced full Hibernate over Sleep/Modern Standby."
}

Write-SecLog -Level OK -Message "Module 02 complete."

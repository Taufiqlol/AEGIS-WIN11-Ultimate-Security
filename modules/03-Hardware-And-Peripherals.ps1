#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Module 03: Adaptive Hardware, USB (up to Anti-BadUSB Seal), Kernel DMA, Wireless & Sensor Lockdown.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Supports 4 USB postures:
      - AutoPlayOffOnly              (Tier 1)
      - AllowBitLockerEncryptedOnly  (Tier 2-3)
      - BlockMassStorageAndMtp       (Tier 4 — blocks USBSTOR & WPD/MTP, allows HID & FIDO2)
      - AntiBadUsbSeal               (Tier 5 — blocks USBSTOR, WPD/MTP AND blocks installing
                                      any NEW unapproved USB/external device via DeviceInstall\Restrictions)
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [object]$Profile,
    [string]$BackupDir = ""
)

$ErrorActionPreference = "Stop"
. (Join-Path (Split-Path $PSScriptRoot -Parent) "lib\Common.ps1")

Assert-Administrator
if ([string]::IsNullOrWhiteSpace($BackupDir)) { $BackupDir = Get-LatestBackupDirectory }

$hwCfg = $Profile.Hardware
Write-SecLog -Level SECTION -Message "MODULE 03: HARDWARE, USB ($($hwCfg.UsbPolicy)), DMA & SENSORS"

# 1. Always disable AutoPlay & AutoRun
Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name "NoDriveTypeAutoRun" -Value 255 -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name "NoAutorun"          -Value 1   -Type DWord -BackupDir $BackupDir
Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer" -Name "NoAutoplayfornonVolume" -Value 1 -Type DWord -BackupDir $BackupDir

# 2. Tiered USB & Anti-BadUSB Enforcement
$remBase = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"
$devRest = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions"

switch ($hwCfg.UsbPolicy) {
    "AntiBadUsbSeal" {
        Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR"  -Name "Start" -Value 4 -Type DWord -BackupDir $BackupDir
        Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\UASPStor" -Name "Start" -Value 4 -Type DWord -BackupDir $BackupDir
        foreach ($cls in @(
            "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}", "{53f56308-b6bf-11d0-94f2-00a0c91efb8b}",
            "{53f5630b-b6bf-11d0-94f2-00a0c91efb8b}", "{53f56311-b6bf-11d0-94f2-00a0c91efb8b}",
            "{6AC27878-A6FA-4155-BA85-F98F491D4F33}", "{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}"
        )) {
            $p = Join-Path $remBase $cls
            Set-HardenedRegistryValue -Path $p -Name "Deny_Read"    -Value 1 -Type DWord -BackupDir $BackupDir
            Set-HardenedRegistryValue -Path $p -Name "Deny_Write"   -Value 1 -Type DWord -BackupDir $BackupDir
            Set-HardenedRegistryValue -Path $p -Name "Deny_Execute" -Value 1 -Type DWord -BackupDir $BackupDir
        }
        Set-HardenedRegistryValue -Path $remBase -Name "Deny_All" -Value 1 -Type DWord -BackupDir $BackupDir

        # Anti-BadUSB: Prevent installation of ANY new unapproved device not already enumerated
        # AllowAdminInstall = 1 ensures Admin can still intentionally install a trusted device when needed
        Set-HardenedRegistryValue -Path $devRest -Name "DenyUnspecified"   -Value 1 -Type DWord -BackupDir $BackupDir
        Set-HardenedRegistryValue -Path $devRest -Name "AllowAdminInstall" -Value 1 -Type DWord -BackupDir $BackupDir
        Write-SecLog -Level OK -Message "Anti-BadUSB Hardware Seal active (USBSTOR/MTP blocked + new unapproved USB device installation denied)."
    }

    "BlockMassStorageAndMtp" {
        Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR"  -Name "Start" -Value 4 -Type DWord -BackupDir $BackupDir
        Set-HardenedRegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\UASPStor" -Name "Start" -Value 4 -Type DWord -BackupDir $BackupDir
        foreach ($cls in @(
            "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}", "{53f56308-b6bf-11d0-94f2-00a0c91efb8b}",
            "{6AC27878-A6FA-4155-BA85-F98F491D4F33}", "{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}"
        )) {
            $p = Join-Path $remBase $cls
            Set-HardenedRegistryValue -Path $p -Name "Deny_Read"    -Value 1 -Type DWord -BackupDir $BackupDir
            Set-HardenedRegistryValue -Path $p -Name "Deny_Write"   -Value 1 -Type DWord -BackupDir $BackupDir
            Set-HardenedRegistryValue -Path $p -Name "Deny_Execute" -Value 1 -Type DWord -BackupDir $BackupDir
        }
        Set-HardenedRegistryValue -Path $remBase -Name "Deny_All" -Value 1 -Type DWord -BackupDir $BackupDir
        Write-SecLog -Level OK -Message "Blocked USB mass storage & WPD/MTP transfers (HID & FIDO2 security keys preserved)."
    }

    "AllowBitLockerEncryptedOnly" {
        Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\FVE" -Name "RDVDenyWriteAccess" -Value 1 -Type DWord -BackupDir $BackupDir
        Set-HardenedRegistryValue -Path (Join-Path $remBase "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}") -Name "Deny_Execute" -Value 1 -Type DWord -BackupDir $BackupDir
        Write-SecLog -Level OK -Message "Enforced BitLocker-encrypted USB write policy + blocked execution from USB."
    }

    default {
        Write-SecLog -Level OK -Message "AutoPlay/AutoRun disabled; standard USB access preserved."
    }
}

# 3. Kernel DMA Protection
if ($hwCfg.EnforceKernelDmaProtection) {
    Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection" -Name "DeviceEnumerationPolicy" -Value 0 -Type DWord -BackupDir $BackupDir
    Write-SecLog -Level OK -Message "Kernel DMA external PCIe/Thunderbolt protection enforced."
}

# 4. Bluetooth, Wi-Fi Sense, Location & Nearby Sharing
if ($hwCfg.DisableBluetooth) {
    foreach ($btSvc in @("bthserv", "BTAGService", "BthAvctpSvc", "BluetoothUserService")) {
        Set-ServiceStateSafe -Name $btSvc -StartupType Disabled -StopNow -BackupDir $BackupDir
    }
    $btPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Bluetooth"
    Set-HardenedRegistryValue -Path $btPol -Name "AllowDiscoverableMode" -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $btPol -Name "AllowAdvertising"      -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $btPol -Name "AllowPrepairing"       -Value 0 -Type DWord -BackupDir $BackupDir
}

if ($hwCfg.DisableNearbySharingAndWifiSense) {
    Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Microsoft\WcmSvc\wifinetworkmanager\config" -Name "AutoConnectAllowedOEM" -Value 0 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy" -Name "fMinimizeConnections" -Value 3 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy" -Name "fDisableWiFiSenseHotspots" -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System" -Name "EnableCdp" -Value 0 -Type DWord -BackupDir $BackupDir
    Set-ServiceStateSafe -Name "CDPSvc"   -StartupType Disabled -StopNow -BackupDir $BackupDir
    Set-ServiceStateSafe -Name "SEMgrSvc" -StartupType Disabled -StopNow -BackupDir $BackupDir
}

if ($hwCfg.DisableLocationAndSensors) {
    $locPol = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors"
    Set-HardenedRegistryValue -Path $locPol -Name "DisableLocation"          -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $locPol -Name "DisableLocationScripting" -Value 1 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $locPol -Name "DisableSensors"           -Value 1 -Type DWord -BackupDir $BackupDir
    Set-ServiceStateSafe -Name "lfsvc" -StartupType Disabled -StopNow -BackupDir $BackupDir
}

# 5. Camera & Microphone Global Lock (Toggleable via tools\Toggle-CameraMic.ps1)
if ($hwCfg.LockCameraAndMicByDefault) {
    $appPriv  = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy"
    Set-HardenedRegistryValue -Path $appPriv -Name "LetAppsAccessCamera"     -Value 2 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $appPriv -Name "LetAppsAccessMicrophone" -Value 2 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $appPriv -Name "LetAppsAccessLocation"   -Value 2 -Type DWord -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $appPriv -Name "LetAppsAccessRadios"     -Value 2 -Type DWord -BackupDir $BackupDir

    $camStore = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam"
    $micStore = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone"
    Set-HardenedRegistryValue -Path $camStore -Name "Value" -Value "Deny" -Type String -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path $micStore -Name "Value" -Value "Deny" -Type String -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path (Join-Path $camStore "NonPackaged") -Name "Value" -Value "Deny" -Type String -BackupDir $BackupDir
    Set-HardenedRegistryValue -Path (Join-Path $micStore "NonPackaged") -Name "Value" -Value "Deny" -Type String -BackupDir $BackupDir
    Write-SecLog -Level OK -Message "Camera & Microphone locked (use tools\Toggle-CameraMic.ps1 to toggle)."
}

Write-SecLog -Level OK -Message "Module 03 complete."

#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Admin toggle for Camera and Microphone hardware privacy policies.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Enabled", "Disabled", "Status")]
    [string]$State,
    [switch]$CameraOnly,
    [switch]$MicOnly
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path $PSScriptRoot -Parent
. (Join-Path $repoRoot "lib\Common.ps1")

Assert-Administrator

$appPriv  = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppPrivacy"
$camStore = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam"
$micStore = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\microphone"

if ($State -eq "Status") {
    $camPol = Get-SafeRegistryValue -Path $appPriv  -Name "LetAppsAccessCamera"
    $micPol = Get-SafeRegistryValue -Path $appPriv  -Name "LetAppsAccessMicrophone"
    $camVal = Get-SafeRegistryValue -Path $camStore -Name "Value"
    $micVal = Get-SafeRegistryValue -Path $micStore -Name "Value"
    Write-Host "Camera     : Policy=$camPol (2=ForceDeny, 0=UserControl) | ConsentStore=$camVal" -ForegroundColor Cyan
    Write-Host "Microphone : Policy=$micPol (2=ForceDeny, 0=UserControl) | ConsentStore=$micVal" -ForegroundColor Cyan
    return
}

$doCam = -not $MicOnly
$doMic = -not $CameraOnly

if ($State -eq "Enabled") {
    if ($doCam) {
        if (-not (Test-Path $appPriv)) { New-Item $appPriv -Force | Out-Null }
        Set-ItemProperty -Path $appPriv -Name "LetAppsAccessCamera" -Value 0 -Type DWord -Force
        Set-ItemProperty -Path $camStore -Name "Value" -Value "Allow" -Type String -Force
        Set-ItemProperty -Path (Join-Path $camStore "NonPackaged") -Name "Value" -Value "Allow" -Type String -Force
        Write-SecLog -Level WARN -Message "Camera TEMPORARILY ENABLED by Admin. Re-lock immediately after use!"
    }
    if ($doMic) {
        if (-not (Test-Path $appPriv)) { New-Item $appPriv -Force | Out-Null }
        Set-ItemProperty -Path $appPriv -Name "LetAppsAccessMicrophone" -Value 0 -Type DWord -Force
        Set-ItemProperty -Path $micStore -Name "Value" -Value "Allow" -Type String -Force
        Set-ItemProperty -Path (Join-Path $micStore "NonPackaged") -Name "Value" -Value "Allow" -Type String -Force
        Write-SecLog -Level WARN -Message "Microphone TEMPORARILY ENABLED by Admin. Re-lock immediately after use!"
    }
} else {
    if ($doCam) {
        if (-not (Test-Path $appPriv)) { New-Item $appPriv -Force | Out-Null }
        Set-ItemProperty -Path $appPriv -Name "LetAppsAccessCamera" -Value 2 -Type DWord -Force
        Set-ItemProperty -Path $camStore -Name "Value" -Value "Deny" -Type String -Force
        Set-ItemProperty -Path (Join-Path $camStore "NonPackaged") -Name "Value" -Value "Deny" -Type String -Force
        Write-SecLog -Level OK -Message "Camera LOCKED (Force Deny)."
    }
    if ($doMic) {
        if (-not (Test-Path $appPriv)) { New-Item $appPriv -Force | Out-Null }
        Set-ItemProperty -Path $appPriv -Name "LetAppsAccessMicrophone" -Value 2 -Type DWord -Force
        Set-ItemProperty -Path $micStore -Name "Value" -Value "Deny" -Type String -Force
        Set-ItemProperty -Path (Join-Path $micStore "NonPackaged") -Name "Value" -Value "Deny" -Type String -Force
        Write-SecLog -Level OK -Message "Microphone LOCKED (Force Deny)."
    }
}

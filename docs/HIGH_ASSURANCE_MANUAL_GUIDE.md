# AEGIS-WIN11 High-Assurance Manual Security Playbook

**Builder:** M M Taufiqur Rahman (Bangladesh)

Complete these manual firmware, cryptographic, and operational steps alongside running `Start-SecurityWizard.ps1` for true end-to-end physical and digital defense.

---

## 1. Firmware / BIOS / UEFI Lockdown (CRITICAL)

Enter UEFI Setup on reboot (`F2`, `F10`, `F12`, or `Del`):

| UEFI Setting | Recommended State | Defense Purpose |
| :--- | :--- | :--- |
| **UEFI Supervisor / Admin Password** | Strong 16+ char password | Stops physical attackers from disabling Secure Boot, clearing TPM, or booting rogue USB media |
| **Secure Boot** | **Enabled** | Blocks unsigned bootkits & malicious EFI drivers |
| **External Boot (USB / PXE / SD)** | **Disabled** (Internal NVMe only) | Stops Evil Maid live-USB attacks |
| **TPM 2.0 (PTT / fTPM)** | **Enabled & Active** (never clear with BitLocker active) | Hardware root of trust for BitLocker & Credential Guard |
| **VT-x / AMD-V & VT-d / IOMMU** | **Enabled** | Required for VBS, HVCI, Credential Guard, Kernel DMA Protection, and Hyper-V/Sandbox |
| **Thunderbolt / PCIe DMA** | **Kernel DMA Protection / Disabled** | Prevents physical PCIe memory scraping |
| **Wake-on-LAN / Wake-on-USB / Intel AMT** | **Disabled** (if unused) | Removes out-of-band remote management surface |
| **OEM BIOS & ME/PSP Firmware** | **Latest patched version** | Fixes SMM/UEFI/TPM vulnerabilities before locking BIOS |

---

## 2. Offline BitLocker Recovery Key Disposal

If you configured BitLocker TPM+PIN:
1. Write down the 48-digit Recovery Key on paper / metal backup and store it in a physical safe (NEVER cloud storage).
2. Permanently remove the temporary text export and wipe free space in `C:\SecOps\Backups`:
   ```powershell
   Remove-Item "C:\SecOps\Backups\*\BITLOCKER_RECOVERY_KEY_MOVE_OFFLINE.txt" -Force
   cipher /w:C:\SecOps\Backups
   ```

---

## 3. Offline Sysmon64 Forensic Sensor

1. Download official Sysmon from Microsoft Learn (`https://learn.microsoft.com/sysinternals/downloads/sysmon`).
2. Install with Microsoft Authenticode verification:
   ```powershell
   C:\SecOps\Aegis\tools\Install-Sysmon.ps1 -SysmonBinaryPath "C:\Path\To\Sysmon64.exe"
   ```
3. If WDAC is Enforced, allowlist `C:\SecOps\Sysmon`:
   ```powershell
   C:\SecOps\Aegis\tools\Add-TrustedApp.ps1 -Path "C:\SecOps\Sysmon" -Name "Sysmon64"
   ```

---

## 4. Strict OS-Level VPN Kill-Switch

1. Install an audited WireGuard VPN client (e.g., **Mullvad VPN** or **ProtonVPN**).
2. Approve it in WDAC + Firewall:
   ```powershell
   C:\SecOps\Aegis\tools\Add-TrustedApp.ps1 `
     -Path "C:\Program Files\Mullvad VPN" `
     -Name "MullvadVPN" `
     -ExecutableForFirewall "C:\Program Files\Mullvad VPN\resources\mullvad-daemon.exe" `
     -AllowOutboundPorts 443,51820,53 -AllowUdp
   ```
3. Connect the VPN, check its adapter name (`Get-NetAdapter`), and lock down all egress strictly to the VPN tunnel:
   ```powershell
   C:\SecOps\Aegis\tools\Enable-VpnKillSwitch.ps1 `
     -VpnInterfaceAlias "Mullvad" `
     -VpnExecutable "C:\Program Files\Mullvad VPN\resources\mullvad-daemon.exe"
   ```

---

## 5. Compartmentalization, FIDO2 Keys & VeraCrypt

- **Untrusted Files & Links**: Open ONLY inside **Windows Sandbox** (disposable VM wiped on close).
- **Unsigned Dev Code / Unknown Packages**: Run inside a **Hyper-V Generation 2 VM** (Secure Boot + vTPM, Guest Services/Drive Redirection disabled).
- **Hardware 2FA (FIDO2 / WebAuthn)**: Keep two physical **YubiKey 5** keys (one daily, one offline safe) protecting Bitwarden, email, and Git. Never rely on SMS 2FA.
- **Layered VeraCrypt Containers**: Store ultra-sensitive local documents inside an AES-256 / Serpent-Twofish-AES VeraCrypt container configured to auto-dismount on idle/lock.
- **Physical Privacy**: Use a mechanical webcam shutter, privacy screen filter, and always **Hibernate or Shut Down** before traveling.

---

## 6. Weekly Integrity Routine & Rollback

```powershell
# Full 30-point audit + drift check
C:\SecOps\Aegis\Invoke-SecurityAudit.ps1

# Review autonomous watchdog log
Get-Content C:\SecOps\Logs\watchdog.log -Tail 30

# Review recent WDAC blocks (Event ID 3077)
Get-WinEvent -LogName "Microsoft-Windows-CodeIntegrity/Operational" -MaxEvents 20 |
    Where-Object { $_.Id -in @(3076, 3077) } | Format-List TimeCreated, Id, Message

# Emergency full rollback (restores pre-hardening state cleanly)
C:\SecOps\Aegis\Restore-Rollback.ps1
```

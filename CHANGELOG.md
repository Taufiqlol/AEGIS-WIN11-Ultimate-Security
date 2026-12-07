# Changelog

All notable changes to **AEGIS-WIN11 (Ultimate Security: Agents Only)** are documented here.

**Builder:** M M Taufiqur Rahman (Bangladesh)

---

## [1.0.0] - 2026-12-07

### Added
- **Interactive 5-Tier + 12-Domain Custom Terminal Wizard** (`Start-SecurityWizard.ps1` + `Launch.bat`):
  - Scales smoothly from **Tier 1 (Essential Hygiene)** through **Tier 5 (Ultra Ultimate Extreme)** with interactive overrides for every security domain and reproducible JSON profile export.
- **Recursive Autonomous Self-Healing Remediation Engine** (`engine/RemediationEngine.ps1` + `engine/KnowledgeBase.ps1`):
  - Classifies 18 real Windows 11 failure classes (Tamper Protection, Defender service corruption, WMI/CIM corruption, Firewall/BFE locks, BitLocker TPM/WinRE/protector conflicts, WDAC VSS/template/CiTool errors, TrustedInstaller Registry ACL denials, protected service dependencies, DISM component store errors, VSS/System Restore errors, DoH DNS conflicts, localized group names, pending reboots, etc.).
  - Supports **nested recursive remediation** (solving a problem that occurs while fixing another problem) up to configurable depth with cycle detection and full JSON remediation traces.
- **10 Adaptive Tier-Aware Hardening Modules**:
  - `00-Backup-Baseline.ps1` (System Restore, Firewall `.wfw`, `secedit`, `auditpol`, WDAC snapshot, Registry ledger, Service/Network/Defender JSON baselines)
  - `01-Identity-And-Accounts.ps1` (Locale-independent SID-based account separation, dedicated Admin, Standard User demotion, UAC Secure Desktop, lockout, NTLMv2, zero cached logons, WDigest off)
  - `02-Kernel-VBS-BitLocker.ps1` (VBS, HVCI, Credential Guard UEFI Lock, LSA PPL, Kernel Shadow Stacks, Vulnerable Driver Blocklist, BitLocker XTS-AES-256 TPM / TPM+PIN / TPM+PIN+StartupKey, Hibernate-only)
  - `03-Hardware-And-Peripherals.ps1` (Tiered USB control from AutoPlay-off up to Anti-BadUSB Device Installation lock, WPD/MTP block, Kernel DMA lock, Bluetooth/Location/Wi-Fi Sense/Nearby off, Camera/Mic toggleable lockdown)
  - `04-Defender-ASR-Exploit.ps1` (Full-Cloud / Zero-Sample-Leak / Strictly Offline Defender modes, all 19 verified ASR rules in Audit or Block, Controlled Folder Access, Exploit Protection XML + cmdlet fallback, PSv2/WSH/MSHTA/Office macros/Spooler removal)
  - `05-Network-And-Firewall.ps1` (Standard Inbound Block, Default-Deny Outbound, or Air-Gapped Default; Quad9/Cloudflare/Mullvad strict DoH DNS; SMB/LLMNR/NetBIOS/mDNS/RDP/WinRM/Teredo/WPAD/IPv6 lockdown; optional telemetry/malware hosts sinkhole)
  - `06-Privacy-Browsers-RAM.ps1` (Windows Recall/Copilot/OneDrive/Telemetry/Cloud Clipboard cutoff, CrashDump=0, ClearPageFileAtShutdown=1, Enterprise hardening for Brave, Microsoft Edge, AND Mozilla Firefox `policies.json`)
  - `07-Auditing-And-Logging.ps1` (22 locale-independent Advanced Audit Policy subcategories, Process Command-Line logging, PowerShell ScriptBlock/Module/Transcription into Admin-ACL'd storage, expanded Event Logs, Hyper-V & Windows Sandbox features)
  - `08-Watchdog-And-Continuity.ps1` (SYSTEM-level Scheduled Tamper Watchdog with optional auto-heal + Post-Reboot Autonomous Resume task)
  - `09-WDAC-AppControl.ps1` (Runs LAST: Admin-ACL'd `C:\SecOps\Aegis\`, Enforced or Audit WDAC Base Policy with `BootAuditOnFailure` parachute + ApprovedApps Publisher Supplemental Policy + Tamper-Evident SHA-256 Hash Supplemental Policy for Admin tools)
- **Operational Tooling & Agent Integrations**:
  - `Restore-Rollback.ps1`, `Invoke-SecurityAudit.ps1`, `tools/Add-TrustedApp.ps1`, `tools/Enable-VpnKillSwitch.ps1`, `tools/Disable-VpnKillSwitch.ps1`, `tools/Toggle-CameraMic.ps1`, `tools/Install-Sysmon.ps1`, `tools/Invoke-IntegrityWatchdog.ps1`, `tools/Invoke-ForensicCleanup.ps1`, `tools/Invoke-AegisBridge.ps1`, and AI Agent Skill (`skills/aegis-win11/SKILL.md`).
- **Automated Verification & GitHub CI**:
  - `tests/Test-AegisSuite.ps1` (AST validation, XML/Exploit Protection validation, 5-tier JSON profile validation, and live 3-level nested recursive self-healing engine tests) + `.github/workflows/ci-validate.yml`.

## [Planned Roadmap]
- **v1.1.0**: Hardware-backed Signed WDAC Policies (YubiKey PIV / CNG Code Signing integration) & CIS-CAT / OpenSCAP JSON export.
- **v1.2.0**: Automated Hyper-V Hardened Isolation VM Provisioner (one-command Gen-2 Debian/Windows disposable dev/browsing VM with vTPM).
- **v2.0.0**: Full offline ISO/USB Air-Gapped Provisioning Kit & multi-endpoint fleet compliance dashboard.

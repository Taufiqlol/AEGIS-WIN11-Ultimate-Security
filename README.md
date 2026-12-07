<div align="center">

# AEGIS-WIN11 — Ultimate Security (Agents Only)

### Autonomous Adaptive Windows 11 Hardening & Recursive Self-Healing Defense Framework

[![Version](https://img.shields.io/badge/version-v1.0.0%20(2026)-00b4d8?style=for-the-badge)](CHANGELOG.md)
[![Platform](https://img.shields.io/badge/Windows%2011-22H2%20%E2%80%93%2026H2%20(Pro%2FEnt)-0078D4?style=for-the-badge&logo=windows11)](README.md)
[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B%20Zero--Dependency-5391FE?style=for-the-badge&logo=powershell)](README.md)
[![Standards](https://img.shields.io/badge/Aligned-CIS%20L1%2FL2%20%7C%20DISA%20STIG-2ecc71?style=for-the-badge)](docs/ARCHITECTURE.md)
[![Self-Healing](https://img.shields.io/badge/Engine-Recursive%20Auto--Heal%20(18%20Classes)-f39c12?style=for-the-badge)](docs/TROUBLESHOOTING_MATRIX.md)
[![License](https://img.shields.io/badge/License-MIT-blueviolet?style=for-the-badge)](LICENSE)

**Builder & Architect:** **M M Taufiqur Rahman (Bangladesh)**  
*Built for high-risk operators, journalists, researchers, defenders, and security agents who need uncompromising, verifiable, recoverable Windows 11 defense.*

</div>

---

## Why AEGIS-WIN11?

Modern Windows 11 endpoints face an unprecedented landscape of infostealers, BYOVD kernel exploits, AI screenshot/cloud telemetry exfiltration, BadUSB hardware implants, and living-off-the-land (LOLBin) attacks. Traditional static hardening scripts either:
1. **Break halfway through** when they hit Tamper Protection, WinRE disabled, VSS shadow-copy locks, TrustedInstaller ACLs, or localized Windows group names; or
2. **Force one rigid level** — either too weak for high-risk work or too brittle with no rollback.

**AEGIS-WIN11 v1.0.0 solves both:**
- **Interactive 12-Domain Terminal Wizard (`Start-SecurityWizard.ps1`)**: Scales cleanly from **Tier 1 (Lowest Friction)** up to **Tier 5 (Ultra Ultimate Extreme)** — or customize every single security branch individually.
- **100% Autonomous Recursive Self-Healing Engine**: After you answer the wizard questions, AEGIS deploys everything autonomously. If **Problem 1** occurs, it diagnoses and fixes it; if **Problem 2** occurs *while fixing Problem 1* (or **Problem 3** while fixing Problem 2), the engine recursively solves the nested dependency chain with cycle detection, verification gates, and domain fallbacks until every control is verified.
- **Tamper-Evident, Zero-Lockout Engineering**: Pre-change System Restore + Registry ledger + Firewall `.wfw` + WDAC snapshot, `BootAuditOnFailure` anti-brick parachute, SHA-256 allowlisted Admin scripts under `C:\SecOps\Aegis\`, locale-independent SID resolution (works on any Windows language worldwide), and one-command full rollback (`Restore-Rollback.ps1`).

---

## 5-Tier Security Matrix (Lowest → Ultra Ultimate Extreme)

| Security Capability | Tier 1: Essential Hygiene | Tier 2: Hardened Pro (CIS L1) | Tier 3: Fortress (DISA STIG / CIS L2) | Tier 4: Extreme Lockdown | Tier 5: ULTRA ULTIMATE EXTREME |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Account Separation (Dedicated Admin + Standard Daily)** | Keep Current | Keep Current | **Split + Lockout 5** | **Split + Lockout 5** | **Split + Lockout 3 / 20-char PW** |
| **UAC Level** | Hardened | High + Secure Desktop | **Max + Signed Only** | **Max + Signed Only** | **Max + Signed Only (3m Lock)** |
| **VBS / HVCI / Credential Guard (UEFI)** | VBS + HVCI | **+ Credential Guard** | **+ Shadow Stacks** | **+ Shadow Stacks** | **+ Shadow Stacks + BCD Lock** |
| **BitLocker XTS-AES-256 & Sleep** | Policy Only | TPM Auto | **TPM + 10-char PIN + Hibernate** | **TPM + 10-char PIN + Hibernate** | **TPM + 12-char PIN (+USB Key Opt) + Hibernate** |
| **USB & Physical Ports** | AutoPlay Off | BitLocker USB Only | BitLocker USB Only | **Block USBSTOR & Phone MTP** | **Anti-BadUSB Device Seal** |
| **Bluetooth / Camera / Microphone** | Open | Location Off | **Locked (Toggle Script)** | **Locked (Toggle Script)** | **Locked (Toggle Script)** |
| **Defender Cloud & 19 ASR Rules** | Full Cloud + Audit | Zero-Sample-Leak + Audit | Zero-Sample-Leak + BlockSafe | **Zero-Sample-Leak + All 19 Block** | **Zero-Sample-Leak + All 19 Block** |
| **Windows Firewall & DNS** | Inbound Block + Quad9 DoH | Inbound Block + Strict DoH | Inbound Block + Hosts Sinkhole | **Default-Deny Outbound + VPN KS Ready** | **Default-Deny Outbound / Air-Gap + VPN KS** |
| **WDAC (App Control for Business)** | Disabled | Audit Mode | Audit Mode + Hyper-V/Sandbox | **ENFORCED + Publisher Supp + Script Integrity** | **ENFORCED + Script Integrity + SHA-256 Admin** |
| **Privacy, Recall & Browsers (Brave/Edge/Firefox)** | Basic Cutoff + GPOs | + CrashDumps Off | **+ OneDrive Off + Pagefile Clear + Edge No-JIT** | **Full Cutoff + Hardened Browsers** | **Full Cutoff + Hardened Browsers** |
| **Forensics, Sysmon & Autonomous Watchdog** | Audit + PS ScriptBlock | + Watchdog (Alert) | + Transcription + Sysmon | **+ Auto-Heal Watchdog (60m)** | **+ Auto-Heal Watchdog (30m) + 512MB Logs** |

---

## Architecture & Recursive Self-Healing Flow

```mermaid
flowchart TD
    A["Launch.bat / Start-SecurityWizard.ps1<br/>(12-Domain Interactive Terminal Interview)"] --> B["profiles/active-profile.json<br/>(Tier 1..5 or Custom JSON Contract)"]
    B --> C["Invoke-AegisHardening.ps1<br/>(100% Autonomous Orchestrator)"]
    C --> D["Module 00: Backup & Restore Point<br/>(C:\\SecOps\\Backups\\timestamp)"]
    D --> E["Modules 01 -> 08<br/>(Identity, Kernel/BitLocker, Hardware, Defender/ASR,<br/>Firewall/DoH/Hosts, Privacy/Browsers, Audit, Watchdog)"]
    E --> F["Module 09 (LAST): WDAC App Control<br/>(Base + ApprovedApps + SHA-256 AdminScripts)"]
    E -. Fault Detected .-> R["engine/RemediationEngine.ps1<br/>(18-Class Knowledge Base)"]
    F -. Fault Detected .-> R
    R -->|"Nested Sub-Error (Depth+1)"| R
    R -->|"Verified Recovery / Fallback"| E
    F --> G["Invoke-SecurityAudit.ps1<br/>(30-Point Scorecard + Drift/Tamper Detection)"]
    G --> H["C:\\SecOps\\Aegis\\<br/>(Admin-ACL Watchdog + Tools + Restore-Rollback.ps1)"]
```

---

## Quick Start (3 Steps)

### 1. Clone or Download
```powershell
git clone https://github.com/<your-username>/AEGIS-WIN11-Ultimate-Security.git
cd AEGIS-WIN11-Ultimate-Security
```

### 2. Launch the Interactive Terminal Wizard
- **Easiest:** Double-click **`Launch.bat`** (automatically requests Administrator UAC elevation).
- **Or from elevated Administrator PowerShell:**
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Start-SecurityWizard.ps1
  ```
Answer the interactive terminal questions (from **Tier 1 Lowest** to **Tier 5 Ultra Ultimate Extreme**, or customize every single branch), type **`EXECUTE`**, and let AEGIS handle the entire installation, self-healing remediation, and verification autonomously.

### 3. Record Your Recovery Key & Reboot
- If BitLocker TPM+PIN was configured, **write down the 48-digit Recovery Key offline** and immediately delete `C:\SecOps\Backups\*\BITLOCKER_RECOVERY_KEY_MOVE_OFFLINE.txt`.
- **Reboot** so Credential Guard, Hyper-V/Sandbox, WDAC kernel enforcement, and Standard User separation activate cleanly.
- Complete the firmware/physical steps (BIOS/UEFI Supervisor Password, Boot Order lock, FIDO2 YubiKey, VPN Kill-Switch, Sysmon64) in [docs/HIGH_ASSURANCE_MANUAL_GUIDE.md](docs/HIGH_ASSURANCE_MANUAL_GUIDE.md).

---

## Day-to-Day Operations (From Secured `C:\SecOps\Aegis\`)

| Task | Elevated Admin Command |
| :--- | :--- |
| **Run 30-Point Audit & Tamper Drift Check** | `C:\SecOps\Aegis\Invoke-SecurityAudit.ps1` |
| **Approve a New Trusted App (WDAC + Firewall)** | `C:\SecOps\Aegis\tools\Add-TrustedApp.ps1 -Path "C:\Program Files\App" -Name "AppName" -AllowOutboundPorts 443` |
| **Activate Strict OS-Level VPN Kill-Switch** | `C:\SecOps\Aegis\tools\Enable-VpnKillSwitch.ps1 -VpnInterfaceAlias "Mullvad" -VpnExecutable "C:\Program Files\Mullvad VPN\resources\mullvad-daemon.exe"` |
| **Deactivate VPN Kill-Switch** | `C:\SecOps\Aegis\tools\Disable-VpnKillSwitch.ps1` |
| **Temporarily Unlock / Re-Lock Camera & Mic** | `C:\SecOps\Aegis\tools\Toggle-CameraMic.ps1 -State Enabled` / `-State Disabled` |
| **Install Verified Offline Sysmon64** | `C:\SecOps\Aegis\tools\Install-Sysmon.ps1 -SysmonBinaryPath "C:\Downloads\Sysmon64.exe"` |
| **Run Local Artifact & Cache Hygiene** | `C:\SecOps\Aegis\tools\Invoke-ForensicCleanup.ps1` |
| **Emergency Full System Rollback** | `C:\SecOps\Aegis\Restore-Rollback.ps1` |
| **Run Automated Verification & Self-Healing Tests** | `powershell.exe -File .\tests\Test-AegisSuite.ps1` |

---

## AI Agent Skill & Connector Bridge

AEGIS-WIN11 ships with native integration metadata for AI coding/security agents, MCP servers, and SIEM pipelines:
- **Agent Skill**: [skills/aegis-win11/SKILL.md](skills/aegis-win11/SKILL.md)
- **Connector Manifest**: [connectors/aegis-mcp-manifest.json](connectors/aegis-mcp-manifest.json)
- **JSON Bridge CLI**: `tools\Invoke-AegisBridge.ps1 -Command profiles | status | latest-audit | remediation-trace | validate-profile`

---

## Repository Structure

```text
AEGIS-WIN11/
├── Launch.bat                           # Auto-elevating entry point
├── Start-SecurityWizard.ps1             # 12-domain interactive terminal wizard (Tier 1 -> Tier 5)
├── Invoke-AegisHardening.ps1            # 100% autonomous orchestrator + post-reboot resume
├── Invoke-SecurityAudit.ps1             # Profile-aware 30-point auditor + tamper drift detector
├── Restore-Rollback.ps1                 # Full pre-hardening system rollback
├── engine/
│   ├── KnowledgeBase.ps1                # 18 Windows failure classes + multi-strategy fixes + ACL repair
│   └── RemediationEngine.ps1            # Recursive self-healing state machine with cycle detection
├── lib/
│   └── Common.ps1                       # Self-healing registry/service primitives & SID group resolution
├── profiles/
│   ├── tier1-essential-hygiene.json     # Tier 1: Lowest friction hygiene
│   ├── tier2-hardened-pro.json          # Tier 2: CIS Level 1 workstation
│   ├── tier3-fortress-stig.json         # Tier 3: DISA STIG / CIS Level 2 fortress
│   ├── tier4-extreme-lockdown.json      # Tier 4: Zero-trust workstation
│   └── tier5-ultra-ultimate-extreme.json# Tier 5: Top-1 Sovereign Air-Shield
├── modules/
│   ├── 00-Backup-Baseline.ps1           # System Restore, Firewall WFW, secedit, auditpol, ledger
│   ├── 01-Identity-And-Accounts.ps1     # Dedicated Admin, Standard User split, UAC, Lockout, NTLMv2
│   ├── 02-Kernel-VBS-BitLocker.ps1      # VBS/HVCI/Credential Guard, BitLocker TPM+PIN, Hibernate
│   ├── 03-Hardware-And-Peripherals.ps1  # USBSTOR/MTP/Anti-BadUSB, DMA, Bluetooth, Camera/Mic
│   ├── 04-Defender-ASR-Exploit.ps1      # Zero-Sample-Leak Defender, 19 ASR rules, CFA, Exploit XML
│   ├── 05-Network-And-Firewall.ps1      # Default-Deny Outbound/Air-Gap, DoH DNS, HOSTS Sinkhole
│   ├── 06-Privacy-Browsers-RAM.ps1      # Recall/OneDrive/Telemetry off, RAM hygiene, Brave/Edge/Firefox
│   ├── 07-Auditing-And-Logging.ps1      # 22 Audit subcategories, PS forensics, Hyper-V/Sandbox
│   ├── 08-Watchdog-And-Continuity.ps1   # SYSTEM Tamper Watchdog (auto-heal) & post-reboot resume
│   └── 09-WDAC-AppControl.ps1           # Enforced WDAC Base + ApprovedApps + SHA-256 AdminScripts
├── tools/                               # Add-TrustedApp, VPN Kill-Switch, Watchdog, Sysmon, Bridge, Cleanup
├── config/                              # Validated Exploit Protection XML & Sysmon v4.90 XML
├── skills/aegis-win11/SKILL.md          # AI Agent Skill specification
├── connectors/aegis-mcp-manifest.json   # JSON Connector / Plugin manifest
├── tests/Test-AegisSuite.ps1            # Automated AST, XML, Schema & 3-deep recursive self-heal tests
└── docs/                                # ARCHITECTURE.md, TROUBLESHOOTING_MATRIX.md, HIGH_ASSURANCE_MANUAL_GUIDE.md
```

---

## Credits, Roadmap & License

- **Builder & Creator:** **M M Taufiqur Rahman (Bangladesh)**
- **Current Release:** `v1.0.0` (2026) — Initial full release with 5 Tiers, 18-Class Recursive Self-Healing Engine, Watchdog, and Automated Test Suite.
- **Upcoming Releases:** `v1.1` (Hardware YubiKey-signed WDAC policies & CIS-CAT export), `v1.2` (One-click Hyper-V Gen-2 hardened isolation VM builder), `v2.0` (Offline air-gapped USB provisioning kit).
- **License:** [MIT License](LICENSE)

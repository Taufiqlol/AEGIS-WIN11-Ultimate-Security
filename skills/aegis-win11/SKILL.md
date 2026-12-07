---
name: aegis-win11
description: Orchestrate, audit, and troubleshoot the AEGIS-WIN11 (Ultimate Security: Agents Only) adaptive Windows 11 hardening and self-healing framework by M M Taufiqur Rahman (Bangladesh).
---

# AEGIS-WIN11 Agent Skill

Use this skill whenever an operator asks to audit, configure, customize, deploy, troubleshoot, or roll back **AEGIS-WIN11** on a Windows 11 Pro/Enterprise workstation.

## Capabilities & Safe Workflow

1. **Inspect Available Tiers & System Baseline (Read-Only)**:
   ```powershell
   powershell.exe -NoProfile -File ".\tools\Invoke-AegisBridge.ps1" -Command profiles
   powershell.exe -NoProfile -File ".\tools\Invoke-AegisBridge.ps1" -Command status
   ```
2. **Guide the Operator Through Tier Selection (1 Lowest → 5 Ultra Ultimate Extreme)**:
   - Launch `Start-SecurityWizard.ps1` (or `Launch.bat`) so the operator interactively answers all 12 security domains and writes `profiles\active-profile.json`.
   - Validate any custom profile JSON before execution:
     ```powershell
     powershell.exe -NoProfile -File ".\tools\Invoke-AegisBridge.ps1" -Command validate-profile -ProfilePath ".\profiles\active-profile.json"
     ```
3. **Autonomous Execution & Recursive Self-Healing**:
   - Execute `Invoke-AegisHardening.ps1 -ProfilePath ".\profiles\active-profile.json"` from an elevated Administrator PowerShell.
   - All failures trigger `engine\RemediationEngine.ps1` automatically across 18 failure classes with nested recursive repair and full JSON logging to `C:\SecOps\Logs\remediation_trace.json`.
4. **Post-Deployment Audit, App Approval & Rollback**:
   - Inspect latest posture audit JSON: `Invoke-AegisBridge.ps1 -Command latest-audit`
   - Inspect remediation trace JSON: `Invoke-AegisBridge.ps1 -Command remediation-trace`
   - Approve new trusted software post-lockdown: `C:\SecOps\Aegis\tools\Add-TrustedApp.ps1`
   - Activate/deactivate OS-level VPN Kill-Switch: `Enable-VpnKillSwitch.ps1` / `Disable-VpnKillSwitch.ps1`
   - Emergency full rollback: `C:\SecOps\Aegis\Restore-Rollback.ps1`

## Safety Boundaries
- Never bypass UAC or OS access controls; system modifications must run in a legitimately elevated Administrator shell approved by the operator.
- Always remind the operator to record their 48-digit BitLocker Recovery Key offline and delete any temporary key file before rebooting.

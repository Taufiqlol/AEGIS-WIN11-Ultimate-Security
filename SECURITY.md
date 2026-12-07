# Security Policy & Threat Model — AEGIS-WIN11

**Builder:** M M Taufiqur Rahman (Bangladesh)  
**Version:** v1.0.0

## Threat Model Boundaries (Honest Engineering)

AEGIS-WIN11 pushes Windows 11 Pro/Enterprise defensive posture as far as the operating system architecture permits. However, **real security requires knowing both what software hardening stops and where hardware/operational security must take over**:

### What AEGIS-WIN11 Strongly Mitigates
- Unauthorized executable, DLL, and script execution (Enforced WDAC + Script Integrity + 19 ASR rules)
- Credential dumping & pass-the-hash (Credential Guard UEFI Lock, LSA RunAsPPL, WDigest off, NTLMv2-only, zero cached logons)
- Silent data exfiltration & C2 beaconing (Default-Deny Outbound Firewall, OS-level VPN Kill-Switch, strict DoH DNS, Defender `NeverSend` sample policy, Recall/OneDrive/Telemetry cutoff)
- Physical theft / cold-boot / sleep memory attacks (BitLocker XTS-AES-256 + TPM+Enhanced PIN, forced Hibernate, Kernel DMA Protection, disabled Crash Dumps, `ClearPageFileAtShutdown`)
- Rogue USB implants & phone data siphoning (`USBSTOR`/WPD/MTP blocking + Tier 5 Anti-BadUSB `DenyUnspecified`)
- Browser & document exploits (Brave/Edge/Firefox strict GPOs, Edge JIT-off mode, Exploit Protection ROP/EAF/ASLR/CFG, Windows Sandbox/Hyper-V isolation)
- Silent policy tampering or drift (SYSTEM Tamper Watchdog with optional auto-heal + 30-point audit diffing + Sysmon v4.90)

### What OS Hardening Alone CANNOT Replace
- **Firmware / Supply-Chain Implants**: Lock your BIOS/UEFI with a Supervisor Password, disable external USB/PXE boot, and apply OEM BIOS/ME/PSP firmware updates (see `docs/HIGH_ASSURANCE_MANUAL_GUIDE.md`).
- **Classified / Sovereign Workloads**: Organizations handling classified material require officially provisioned, hardware-evaluated, physically air-gapped endpoints governed by organizational InfoSec authorities.
- **Zero-Day Kernel/Hardware Flaws & Compromised Operator Credentials**: Always pair AEGIS-WIN11 with FIDO2 hardware keys (YubiKey), layered VeraCrypt containers, and VM compartmentalization for untrusted files.

## Reporting a Vulnerability or Hardening Bypass
If you discover a WDAC bypass, Firewall leak, Watchdog evasion, or rollback bug in AEGIS-WIN11:
1. Do **not** publish exploit details publicly before a fix is released.
2. Open a private security advisory on GitHub (or contact the maintainer directly) with reproduction steps, Windows build number, and sanitized logs.

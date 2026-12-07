# AEGIS-WIN11 Autonomous Troubleshooting & Remediation Matrix

**Builder:** M M Taufiqur Rahman (Bangladesh)

All 18 Windows 11 failure classes handled autonomously by `engine/KnowledgeBase.ps1` and `engine/RemediationEngine.ps1`:

| # | Failure Class | Typical Symptom / Error | Automated Progressive Remediation Chain |
| :-: | :--- | :--- | :--- |
| 1 | `DEFENDER_TAMPER_PROTECTED` | `Set-MpPreference` denied (`0x80070005`) | 1) Persist equivalent Group Policy Registry keys (`Spynet`/`ASR`) → 2) Verify `WinDefend` & `gpupdate /force` |
| 2 | `DEFENDER_SERVICE_UNHEALTHY` | `WinDefend`/`WdNisSvc` stopped or WMI error | 1) Start `RpcSs`, `BFE`, `WinDefend`, `WdNisSvc`, `SecurityHealthService` → 2) Recompile `ProtectionManagement.mof` & trigger `MpCmdRun` update |
| 3 | `WMI_CIM_CORRUPTED` | `0x80041002` / `InvalidNamespace` / CIM failure | 1) `winmgmt /verifyrepository` + `/salvagerepository` + restart `Winmgmt` → 2) Recompile `NetSecurity.mof`, `dnsclientcim.mof`, Defender MOF |
| 4 | `FIREWALL_SERVICE_LOCKED` | `MpsSvc` / `BFE` stopped or corrupted store | 1) Set Automatic & start `BFE` + `MpsSvc` → 2) Reset corrupted store cleanly (`netsh advfirewall reset`, post-backup) & restart `MpsSvc` |
| 5 | `BITLOCKER_TPM_OR_WINRE` | WinRE disabled, TPM unready, or TPM-only protector conflict | 1) Enable WinRE (`reagentc /enable`) → 2) Non-destructive `Initialize-Tpm -AllowClear:$false` → 3) Ensure `RecoveryPassword` exists & remove conflicting TPM-only protector before adding `TpmPin` |
| 6 | `WDAC_SCAN_OR_POLICY_ERROR` | VSS shadow copy lock, locked DLL, or `CiTool` error | 1) Switch `New-CIPolicy` to `-NoShadowCopy` → 2) Resilient per-file `New-CIPolicyRule` fallback → 3) `CiTool --refresh` + direct CIM `PS_UpdateAndCompareCIPolicy` |
| 7 | `REGISTRY_ACL_DENIED` | TrustedInstaller owns key (`USBSTOR`, `Services`, `Lsa`) | 1) Elevate `SeTakeOwnershipPrivilege` + `SeRestorePrivilege` & grant `BUILTIN\Administrators` FullControl via .NET `RegistrySecurity` → 2) `reg.exe add` fallback |
| 8 | `SERVICE_PROTECTED_OR_DEPENDENCY` | Protected service or active dependents block stop | 1) Stop dependent services topologically → 2) `sc.exe config <svc> start= disabled` → 3) Direct `Services\<svc>\Start = 4` Registry write (recursively triggers #7 if ACL-locked!) |
| 9 | `DISM_FEATURE_FAILED` | `0x800f081f` / CBS servicing failure on Hyper-V/Sandbox/PSv2 | 1) Start `TrustedInstaller`, `wuauserv`, `BITS` → 2) `dism /CheckHealth` + `/RestoreHealth` + `dism.exe` direct CLI fallback |
| 10 | `SYSTEM_RESTORE_VSS_FAILED` | `Checkpoint-Computer` throttle or VSS shadow storage 0% | 1) Start `VSS` + `swprv`, resize shadowstorage to 10%, clear 24h frequency cap, enable restore & retry |
| 11 | `DOH_DNS_CONFIG_FAILED` | Existing DoH record or `Dnscache` stopped | 1) Start `Dnscache` → 2) Switch to `Set-DnsClientDohServerAddress` → 3) Native `netsh dns add encryption` fallback |
| 12 | `POWERSHELL_MODULE_OR_POLICY` | Inbox cmdlet not auto-loaded | 1) Explicitly `Import-Module` all 8 core Windows security modules |
| 13 | `AUDITPOL_LOCALE_OR_CORRUPT` | Locale mismatch or stale GPO `audit.csv` | 1) Enforce `SCENoApplyLegacyAuditPolicy = 1`, clear stale audit state, apply via invariant Subcategory GUIDs |
| 14 | `EXPLOIT_PROTECTION_XML_ERROR` | Build-specific XML attribute mismatch | 1) Fall back to direct `Set-ProcessMitigation -System -Enable DEP,BottomUp,HighEntropy,CFG,SEHOP,TerminateOnError` |
| 15 | `EVENT_LOG_SERVICE_ERROR` | `wevtutil` channel locked / `EventLog` stopped | 1) Set `EventLog` Automatic & start service |
| 16 | `NETWORK_ADAPTER_ERROR` | Disconnected/virtual NIC error | 1) Filter strictly to active `Up` adapters and retry |
| 17 | `ACCOUNT_GROUP_LOCALE_ERROR` | Non-English Windows `Administrators` group name | 1) Resolve `S-1-5-32-544` & `S-1-5-32-545` dynamically via `SecurityIdentifier.Translate` |
| 18 | `PENDING_REBOOT_LOCK` | `0x80070bc2` / `3010` servicing lock | 1) Flag `RequiresPostRebootResume` & schedule one-shot `AEGIS-PostRebootResume` verification task |

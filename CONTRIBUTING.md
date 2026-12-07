# Contributing to AEGIS-WIN11

**Builder:** M M Taufiqur Rahman (Bangladesh)

Contributions that make Windows 11 defense stronger, cleaner, more resilient, or safer to roll back are warmly welcomed.

## How to Contribute
1. Fork the repository and create a topic branch (`feat/new-remediation-strategy` or `fix/wdac-edge-case`).
2. Follow our engineering invariants:
   - **PowerShell 5.1 compatible** (`#Requires -Version 5.1`, `Set-StrictMode -Version Latest`, zero third-party module dependencies).
   - **Rollback-first**: Every Registry or Service mutation MUST go through `Set-HardenedRegistryValue` or `Set-ServiceStateSafe` so it is logged in `registry_ledger.jsonl`.
   - **Locale-independent**: Never hardcode English local group names or auditpol subcategory names — resolve groups by SID (`Get-LocalGroupNameBySid`) and auditpol categories by GUID.
   - **Self-healing**: Wrap fallible OS calls in `Invoke-ResilientAction` and add concrete recovery strategies in `engine/KnowledgeBase.ps1`.
3. Run the automated verification suite locally before opening a PR:
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-AegisSuite.ps1
   ```
   All AST, XML, Profile Schema, Bridge, and 3-deep Recursive Self-Healing tests must pass with `FAILED = 0`.
4. Open a Pull Request describing the threat mitigated, target Tier(s), and rollback behavior.

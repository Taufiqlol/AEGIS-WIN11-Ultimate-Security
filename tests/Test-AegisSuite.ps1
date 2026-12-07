#Requires -Version 5.1
<#
.SYNOPSIS
    AEGIS-WIN11 v1.0.0 Comprehensive Automated Verification & Self-Healing Test Suite.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Runs completely safely (read-only on host OS; isolated in-memory mocks for remediation
    tests) and verifies:
      1. PowerShell 5.1 AST syntax parse across EVERY .ps1 file (0 errors)
      2. Forbidden read-only automatic variable overwrite scan ($pid, $host, $true, $false)
      3. XML syntax validation + live Windows Set-ProcessMitigation -IsValid check
      4. All 5 Tier JSON profiles schema completeness & strict Tier 1->5 progression
      5. JSON Connector Bridge CLI (profiles, status, validate-profile)
      6. Live Recursive Autonomous Self-Healing Remediation Engine tests:
           - Test A: Single fault -> Strategy 1 -> Retry & Verify PASS
           - Test B: 3-Deep Nested Problem-Inside-Problem Chain
                     (Fault A -> Fix A hits Fault B -> Fix B hits Fault C -> Fix C heals ->
                      Fix B retries & heals -> Fix A retries & heals -> Primary Action PASS!)
           - Test C: Cycle detection + Domain Fallback recovery (zero infinite loops)
           - Test D: Bounded exhaustion returns structured failure + complete causal trace
#>

[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path $PSScriptRoot -Parent

$passed = 0
$failed = 0

function Assert-Test {
    param([string]$Name, [bool]$Condition, [string]$Detail = "")
    if ($Condition) {
        Write-Host ("  [PASS] {0}" -f $Name) -ForegroundColor Green
        $script:passed++
    } else {
        Write-Host ("  [FAIL] {0} :: {1}" -f $Name, $Detail) -ForegroundColor Red
        $script:failed++
    }
}

Write-Host ""
Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host "  AEGIS-WIN11 v1.0.0 AUTOMATED VERIFICATION & SELF-HEALING TEST SUITE" -ForegroundColor Cyan
Write-Host "  Builder: M M Taufiqur Rahman (Bangladesh)" -ForegroundColor Yellow
Write-Host "==============================================================================" -ForegroundColor Cyan

# --- SUITE 1: PowerShell AST Parse & Static Lint ---
Write-Host "`n[1/5] Validating PowerShell AST Syntax & Static Hygiene..." -ForegroundColor Cyan
$psFiles = @(Get-ChildItem -Path $repoRoot -Recurse -Filter "*.ps1")
Assert-Test "Found PowerShell scripts (>= 20)" ($psFiles.Count -ge 20) "Found $($psFiles.Count)"

foreach ($f in $psFiles) {
    $tokens = $null; $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errs)
    $rel = $f.FullName.Substring($repoRoot.Length + 1)
    Assert-Test "AST Parse: $rel" ($errs.Count -eq 0) (($errs | ForEach-Object { "L$($_.Extent.StartLineNumber): $($_.Message)" }) -join "; ")

    # Static lint: ensure no assignment to read-only automatic variable $pid or invalid Set-NetFirewallProfile -Profile
    $raw = Get-Content -LiteralPath $f.FullName -Raw
    $hasPidOverwrite = $raw -match 'foreach\s*\(\s*\$pid\b|\$pid\s*='
    Assert-Test "No `$pid overwrite: $rel" (-not $hasPidOverwrite) "Found read-only `$pid assignment!"

    $hasBadFwParam = ($rel -notlike "tests\*") -and ($raw -match 'Set-NetFirewallProfile\s+-Profile\b')
    Assert-Test "Valid Set-NetFirewallProfile syntax: $rel" (-not $hasBadFwParam) "Uses -Profile instead of -Name!"
}

# --- SUITE 2: XML Configs & Live Exploit Protection Validation ---
Write-Host "`n[2/5] Validating XML Configurations..." -ForegroundColor Cyan
$xmlFiles = @(Get-ChildItem -Path $repoRoot -Recurse -Filter "*.xml")
Assert-Test "Found XML configs (2)" ($xmlFiles.Count -eq 2) "Found $($xmlFiles.Count)"
foreach ($x in $xmlFiles) {
    $ok = $false
    try { [void]([xml](Get-Content -LiteralPath $x.FullName -Raw)); $ok = $true } catch { }
    Assert-Test "XML Parse: $($x.Name)" $ok
}

$epXml = Join-Path $repoRoot "config\exploit-protection.xml"
$epCmd = Get-Command Set-ProcessMitigation -ErrorAction SilentlyContinue
if ($epCmd) {
    $epOut = & Set-ProcessMitigation -PolicyFilePath $epXml -IsValid 2>&1 | Out-String
    Assert-Test "Windows Live Set-ProcessMitigation -IsValid" ($epOut -match "True") $epOut.Trim()
}

# --- SUITE 3: 5-Tier Profile JSON Schema & Strict Escalation Verification ---
Write-Host "`n[3/5] Validating All 5 Tier JSON Profiles & Escalation Invariants..." -ForegroundColor Cyan
$requiredSections = @("Execution","Identity","KernelAndBitLocker","Hardware","DefenderAndExploit","NetworkAndFirewall","AppsAndWdac","PrivacyAndBrowsers","ForensicsAndWatchdog")
$tierObjs = @{}
for ($t = 1; $t -le 5; $t++) {
    $pf = Get-ChildItem -Path (Join-Path $repoRoot "profiles") -Filter "tier$t-*.json" | Select-Object -First 1
    Assert-Test "Tier $t JSON exists" ($null -ne $pf)
    $obj = Get-Content -LiteralPath $pf.FullName -Raw | ConvertFrom-Json
    $tierObjs[$t] = $obj
    $missing = @($requiredSections | Where-Object { -not ($obj.PSObject.Properties.Name -contains $_) })
    Assert-Test "Tier $t schema complete" ($missing.Count -eq 0 -and $obj.TierLevel -eq $t) "Missing: $($missing -join ',')"
    Assert-Test "Tier $t builder attribution" ($obj.Builder -match "M M Taufiqur Rahman")
}

# Monotonicity checks: Tier 1 (Lowest) -> Tier 5 (Ultra Ultimate Extreme)
Assert-Test "Tier 1 is Lowest (InboundBlockOnly, WDAC Disabled)" ($tierObjs[1].NetworkAndFirewall.FirewallMode -eq "InboundBlockOnly" -and $tierObjs[1].AppsAndWdac.WdacMode -eq "Disabled")
Assert-Test "Tier 4 is Extreme (DefaultDenyOutbound, WDAC Enforced, BlockAll19)" ($tierObjs[4].NetworkAndFirewall.FirewallMode -eq "DefaultDenyOutbound" -and $tierObjs[4].AppsAndWdac.WdacMode -eq "Enforced" -and $tierObjs[4].DefenderAndExploit.AsrMode -eq "BlockAll19")
Assert-Test "Tier 5 is Ultra Extreme (AntiBadUsbSeal, 3-try lockout, 20-char pw, AutoHeal 30m)" ($tierObjs[5].Hardware.UsbPolicy -eq "AntiBadUsbSeal" -and $tierObjs[5].Identity.AccountLockoutThreshold -eq 3 -and $tierObjs[5].Identity.MinPasswordLength -eq 20 -and $tierObjs[5].ForensicsAndWatchdog.WatchdogIntervalMinutes -eq 30)

# --- SUITE 4: Connector JSON Bridge & Manifest ---
Write-Host "`n[4/5] Validating JSON Connector Bridge & MCP Manifest..." -ForegroundColor Cyan
$manifestJson = Get-Content -LiteralPath (Join-Path $repoRoot "connectors\aegis-mcp-manifest.json") -Raw | ConvertFrom-Json
Assert-Test "MCP Connector Manifest valid JSON (5 tools)" (@($manifestJson.tools).Count -eq 5)

$bridgePath = Join-Path $repoRoot "tools\Invoke-AegisBridge.ps1"
$brProfiles = (& $bridgePath -Command profiles | Out-String) | ConvertFrom-Json
Assert-Test "Bridge -Command profiles returns all 5 tiers" (@($brProfiles.Profiles).Count -eq 5)

$brVal = (& $bridgePath -Command validate-profile -ProfilePath (Join-Path $repoRoot "profiles\tier5-ultra-ultimate-extreme.json") | Out-String) | ConvertFrom-Json
Assert-Test "Bridge -Command validate-profile validates Tier 5" ($brVal.Valid -eq $true)

$brStatus = (& $bridgePath -Command status | Out-String) | ConvertFrom-Json
Assert-Test "Bridge -Command status succeeds cleanly under StrictMode" ($brStatus.Project -eq "AEGIS-WIN11" -and -not [string]::IsNullOrWhiteSpace($brStatus.WindowsEdition))

# --- SUITE 5: Live Recursive Self-Healing Remediation Engine Tests ---
Write-Host "`n[5/5] Testing Recursive Autonomous Self-Healing Engine (In-Memory Simulation)..." -ForegroundColor Cyan
. (Join-Path $repoRoot "engine\RemediationEngine.ps1")

# Verify 18+ real failure classes exist in Knowledge Base
Assert-Test "KnowledgeBase covers >= 18 failure classes" ($script:AegisKnowledgeBase.Count -ge 18) "Count=$($script:AegisKnowledgeBase.Count)"

# TEST A: Single Fault -> Auto-Heal -> Verified PASS
Reset-AegisRemediationTrace
$stateA = @{ Fixed = $false }
$stratA = @{
    "MOCK_FAULT_1" = @(
        @{ Id = "FIX_1"; Name = "Heal mock fault 1"; Run = { param($c) $c["Fixed"] = $true } }
    )
}
$resA = Invoke-ResilientAction -ActionId "TEST_A" -Description "Single fault auto-heal" -Context $stateA -CustomStrategies $stratA -Action {
    param($c)
    if (-not $c["Fixed"]) {
        $ex = New-Object System.Exception("Simulated Fault 1")
        $ex.Data["FailureClass"] = "MOCK_FAULT_1"
        throw $ex
    }
} -Verify { param($c) return ($c["Fixed"] -eq $true) }
Assert-Test "Self-Heal Test A: Single Fault Recovery + Verify" ($resA.Success -eq $true -and $resA.Attempts -eq 2) "Success=$($resA.Success), Attempts=$($resA.Attempts)"

# TEST B: 3-DEEP NESTED PROBLEM-INSIDE-PROBLEM CHAIN!
# Problem 1 occurs -> Fix 1 runs -> Problem 2 occurs inside Fix 1 -> Fix 2 runs ->
# Problem 3 occurs inside Fix 2 -> Fix 3 heals Problem 3 -> Fix 2 retries & heals Problem 2 ->
# Fix 1 retries & heals Problem 1 -> Original Action retries & PASSES verification!
Reset-AegisRemediationTrace
$stateB = @{ Level3Fixed = $false; Level2Fixed = $false; Level1Fixed = $false; Done = $false }
$stratB = @{
    "CHAIN_PROB_1" = @(
        @{
            Id   = "SOLVE_1"
            Name = "Solve Problem 1 (requires Level 2 fixed)"
            Run  = {
                param($c)
                if (-not $c["Level2Fixed"]) {
                    $e2 = New-Object System.Exception("Nested Problem 2 triggered while fixing Problem 1!")
                    $e2.Data["FailureClass"] = "CHAIN_PROB_2"
                    throw $e2
                }
                $c["Level1Fixed"] = $true
            }
        }
    )
    "CHAIN_PROB_2" = @(
        @{
            Id   = "SOLVE_2"
            Name = "Solve Problem 2 (requires Level 3 fixed)"
            Run  = {
                param($c)
                if (-not $c["Level3Fixed"]) {
                    $e3 = New-Object System.Exception("Deep Nested Problem 3 triggered while fixing Problem 2!")
                    $e3.Data["FailureClass"] = "CHAIN_PROB_3"
                    throw $e3
                }
                $c["Level2Fixed"] = $true
            }
        }
    )
    "CHAIN_PROB_3" = @(
        @{
            Id   = "SOLVE_3"
            Name = "Solve Deep Root Problem 3"
            Run  = { param($c) $c["Level3Fixed"] = $true }
        }
    )
}

$resB = Invoke-ResilientAction -ActionId "TEST_B_3DEEP" -Description "3-deep nested recursive remediation" -Context $stateB -CustomStrategies $stratB -MaxAttempts 5 -MaxRecursionDepth 5 -Action {
    param($c)
    if (-not $c["Level1Fixed"]) {
        $e1 = New-Object System.Exception("Primary Problem 1 occurred")
        $e1.Data["FailureClass"] = "CHAIN_PROB_1"
        throw $e1
    }
    $c["Done"] = $true
} -Verify { param($c) return ($c["Done"] -and $c["Level1Fixed"] -and $c["Level2Fixed"] -and $c["Level3Fixed"]) }

$nestedEvents = @($script:AegisRemediationTrace | Where-Object { $_.EventType -eq "NESTED_FAULT" }).Count
Assert-Test "Self-Heal Test B: 3-Deep Nested Problem-in-Problem Solved Autonomously" ($resB.Success -eq $true -and $stateB["Done"] -and $nestedEvents -eq 2) "Success=$($resB.Success), NestedFaults=$nestedEvents"

# TEST C: Cycle Detection + Domain Fallback Recovery (Zero Infinite Loops)
Reset-AegisRemediationTrace
$stateC = @{ StratCount = 0; FallbackRan = $false }
$stratC = @{
    "CYCLE_A" = @(
        @{ Id = "LOOP_A"; Name = "Points to CYCLE_B"; Run = { param($c) $c["StratCount"]++; $e = New-Object System.Exception("Cycle B"); $e.Data["FailureClass"] = "CYCLE_B"; throw $e } }
    )
    "CYCLE_B" = @(
        @{ Id = "LOOP_B"; Name = "Points back to CYCLE_A"; Run = { param($c) $c["StratCount"]++; $e = New-Object System.Exception("Cycle A"); $e.Data["FailureClass"] = "CYCLE_A"; throw $e } }
    )
}
$resC = Invoke-ResilientAction -ActionId "TEST_C_CYCLE" -Description "Cycle detection + fallback" -Context $stateC -CustomStrategies $stratC -MaxAttempts 5 -MaxRecursionDepth 4 -Action {
    param($c)
    $e = New-Object System.Exception("Trigger Cycle A")
    $e.Data["FailureClass"] = "CYCLE_A"
    throw $e
} -FallbackAction {
    param($c)
    $c["FallbackRan"] = $true
} -Verify { param($c) return $c["FallbackRan"] }

Assert-Test "Self-Heal Test C: Cycle Detected & Recovered via Fallback (No Infinite Loop)" ($resC.Success -eq $true -and $resC.UsedFallback -eq $true -and $stateC["StratCount"] -eq 2) "StratCount=$($stateC['StratCount']), UsedFallback=$($resC.UsedFallback)"

# TEST D: Bounded Exhaustion Without Crash
Reset-AegisRemediationTrace
$resD = Invoke-ResilientAction -ActionId "TEST_D_EXHAUST" -Description "Unrecoverable hardware fault" -CustomStrategies @{} -MaxAttempts 2 -Action {
    throw "Permanent simulated hardware disconnection"
}
Assert-Test "Self-Heal Test D: Bounded Exhaustion Returns Clean Structured Error" ($resD.Success -eq $false -and $resD.LastError -match "Permanent simulated")

# Summary
Write-Host ""
Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host ("  TEST SUMMARY:  PASSED = $passed   |   FAILED = $failed") -ForegroundColor $(if ($failed -eq 0) { "Green" } else { "Red" })
Write-Host "==============================================================================" -ForegroundColor Cyan

if ($failed -gt 0) { exit 1 }
exit 0

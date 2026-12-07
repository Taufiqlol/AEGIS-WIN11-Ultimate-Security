#Requires -Version 5.1
<#
.SYNOPSIS
    AEGIS-WIN11 Recursive Autonomous Self-Healing Remediation Engine.
.DESCRIPTION
    Builder: M M Taufiqur Rahman (Bangladesh)
    Executes every hardening step inside a resilient, verified, recursive self-healing loop:
      - If Action throws OR fails its post-action Verify check:
          1. Classifies the failure via the 18-class Knowledge Base.
          2. Executes the next untried progressive Remediation Strategy.
          3. If THAT Remediation Strategy itself hits a nested failure (Problem 2 while solving Problem 1,
             or Problem 3 while solving Problem 2), recursively resolves the nested failure up to
             MaxRecursionDepth with cycle detection (VisitedStrategies) so it NEVER infinite-loops!
          4. Retries the remediated parent strategy, then retries the original Action and Verify check.
          5. If all strategies for the primary Action exhaust, executes optional FallbackAction.
          6. Records the complete structured causal tree into C:\SecOps\Logs\remediation_trace.json.
#>

Set-StrictMode -Version Latest

. (Join-Path $PSScriptRoot "KnowledgeBase.ps1")

if (-not (Get-Variable -Name "AegisRemediationTrace" -Scope Script -ErrorAction SilentlyContinue)) {
    $script:AegisRemediationTrace = New-Object System.Collections.Generic.List[hashtable]
}
if (-not (Get-Variable -Name "AegisNeedsPostRebootResume" -Scope Script -ErrorAction SilentlyContinue)) {
    $script:AegisNeedsPostRebootResume = $false
}

function Reset-AegisRemediationTrace {
    $script:AegisRemediationTrace = New-Object System.Collections.Generic.List[hashtable]
    $script:AegisNeedsPostRebootResume = $false
}

function Add-RemediationEvent {
    param(
        [string]$ActionId,
        [int]$Depth,
        [string]$EventType,
        [string]$FailureClass,
        [string]$StrategyId,
        [string]$Message
    )

    $entry = [ordered]@{
        Timestamp    = (Get-Date).ToString("o")
        ActionId     = $ActionId
        Depth        = $Depth
        EventType    = $EventType
        FailureClass = $FailureClass
        StrategyId   = $StrategyId
        Message      = $Message
    }
    $script:AegisRemediationTrace.Add($entry)
}

function Invoke-RemediationChain {
    <#
    .SYNOPSIS
        Recursively resolves a classified failure, handling nested failures that occur
        inside remediation strategies themselves, with cycle detection and depth bounds.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$ActionId,
        [Parameter(Mandatory = $true)] [string]$FailureClass,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$ErrorMessage,
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Generic.HashSet[string]]$VisitedStrategies,
        [int]$Depth = 1,
        [int]$MaxDepth = 4,
        [AllowNull()] [System.Collections.IDictionary]$StrategySource = $null
    )

    $kb = if ($null -ne $StrategySource) { $StrategySource } else { $script:AegisKnowledgeBase }

    if ($Depth -gt $MaxDepth) {
        Add-RemediationEvent -ActionId $ActionId -Depth $Depth -EventType "MAX_DEPTH_REACHED" `
            -FailureClass $FailureClass -StrategyId "NONE" `
            -Message "Max recursion depth ($MaxDepth) reached while resolving '$FailureClass': $ErrorMessage"
        return $false
    }

    $strategies = @()
    if ($kb.ContainsKey($FailureClass)) {
        $strategies = @($kb[$FailureClass])
    } elseif ($kb.ContainsKey("GENERIC_TRANSIENT_OR_UNKNOWN")) {
        $strategies = @($kb["GENERIC_TRANSIENT_OR_UNKNOWN"])
    }

    foreach ($strat in $strategies) {
        $visitKey = "$FailureClass::$($strat.Id)"
        if ($VisitedStrategies.Contains($visitKey)) {
            continue
        }
        [void]$VisitedStrategies.Add($visitKey)

        $indent = "  " * $Depth
        Write-Host ("{0}[AUTO-HEAL D{1}] Trying strategy [{2}]: {3}" -f $indent, $Depth, $strat.Id, $strat.Name) -ForegroundColor Yellow
        Add-RemediationEvent -ActionId $ActionId -Depth $Depth -EventType "STRATEGY_START" `
            -FailureClass $FailureClass -StrategyId $strat.Id -Message $strat.Name

        try {
            & $strat.Run $Context
            if ($Context.ContainsKey("RequiresPostRebootResume") -and $Context["RequiresPostRebootResume"] -eq $true) {
                $script:AegisNeedsPostRebootResume = $true
            }
            Write-Host ("{0}[AUTO-HEAL D{1}] Strategy [{2}] succeeded." -f $indent, $Depth, $strat.Id) -ForegroundColor Green
            Add-RemediationEvent -ActionId $ActionId -Depth $Depth -EventType "STRATEGY_SUCCEEDED" `
                -FailureClass $FailureClass -StrategyId $strat.Id -Message "Completed cleanly."
            return $true
        } catch {
            $nestedErr   = $_.Exception.Message
            $nestedClass = if ($_.Exception.Data -and $_.Exception.Data.Contains("FailureClass")) {
                $_.Exception.Data["FailureClass"].ToString()
            } else {
                Get-AegisFailureClass -ErrorMessage $nestedErr
            }

            Write-Host ("{0}[NESTED FAULT D{1}] Strategy [{2}] hit sub-error [{3}]: {4}" -f $indent, $Depth, $strat.Id, $nestedClass, $nestedErr) -ForegroundColor Magenta
            Add-RemediationEvent -ActionId $ActionId -Depth $Depth -EventType "NESTED_FAULT" `
                -FailureClass $nestedClass -StrategyId $strat.Id -Message $nestedErr

            # Recursively heal the nested problem first!
            $nestedFixed = Invoke-RemediationChain `
                -ActionId $ActionId `
                -FailureClass $nestedClass `
                -ErrorMessage $nestedErr `
                -Context $Context `
                -VisitedStrategies $VisitedStrategies `
                -Depth ($Depth + 1) `
                -MaxDepth $MaxDepth `
                -StrategySource $kb

            if ($nestedFixed) {
                Write-Host ("{0}[AUTO-HEAL D{1}] Nested issue [{2}] resolved; re-running strategy [{3}]..." -f $indent, $Depth, $nestedClass, $strat.Id) -ForegroundColor Cyan
                try {
                    & $strat.Run $Context
                    Write-Host ("{0}[AUTO-HEAL D{1}] Strategy [{2}] SUCCEEDED after nested remediation!" -f $indent, $Depth, $strat.Id) -ForegroundColor Green
                    Add-RemediationEvent -ActionId $ActionId -Depth $Depth -EventType "STRATEGY_SUCCEEDED_AFTER_NESTED_HEAL" `
                        -FailureClass $FailureClass -StrategyId $strat.Id -Message "Recovered after resolving nested '$nestedClass'."
                    return $true
                } catch {
                    $retryErr = $_.Exception.Message
                    Add-RemediationEvent -ActionId $ActionId -Depth $Depth -EventType "STRATEGY_RETRY_FAILED" `
                        -FailureClass $FailureClass -StrategyId $strat.Id -Message $retryErr
                }
            }
        }
    }

    return $false
}

function Invoke-ResilientAction {
    <#
    .SYNOPSIS
        Executes a hardening Action with automatic post-verification and recursive multi-strategy
        self-healing until verified success or strategy exhaustion.
    .OUTPUTS
        Hashtable: @{ Success = [bool]; Attempts = [int]; UsedFallback = [bool]; LastError = [string]; ActionId = [string] }
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$ActionId,
        [Parameter(Mandatory = $true)] [string]$Description,
        [Parameter(Mandatory = $true)] [scriptblock]$Action,
        [scriptblock]$Verify = $null,
        [scriptblock]$FallbackAction = $null,
        [System.Collections.IDictionary]$Context = @{},
        [string]$HintClass = "",
        [int]$MaxAttempts = 6,
        [int]$MaxRecursionDepth = 4,
        [AllowNull()] [System.Collections.IDictionary]$CustomStrategies = $null,
        [switch]$ThrowOnExhausted
    )

    if ($null -eq $Context) { $Context = @{} }
    $visited  = New-Object "System.Collections.Generic.HashSet[string]"
    $attempt  = 0
    $lastErr  = ""
    $fallbackUsed = $false

    while ($attempt -lt $MaxAttempts) {
        $attempt++
        try {
            & $Action $Context

            # Run optional verification gate
            $verified = $true
            if ($null -ne $Verify) {
                $verified = [bool](& $Verify $Context)
            }

            if ($verified) {
                if ($attempt -gt 1) {
                    Add-RemediationEvent -ActionId $ActionId -Depth 0 -EventType "ACTION_RECOVERED" `
                        -FailureClass "NONE" -StrategyId "RETRY_$attempt" -Message "$Description verified after $attempt attempt(s)."
                }
                return @{
                    Success      = $true
                    Attempts     = $attempt
                    UsedFallback = $false
                    LastError    = ""
                    ActionId     = $ActionId
                }
            } else {
                throw "Verification failed for '$Description' after attempt $attempt."
            }
        } catch {
            $lastErr = $_.Exception.Message
            $failClass = if ($_.Exception.Data -and $_.Exception.Data.Contains("FailureClass")) {
                $_.Exception.Data["FailureClass"].ToString()
            } else {
                Get-AegisFailureClass -ErrorMessage $lastErr -HintClass $HintClass
            }

            Add-RemediationEvent -ActionId $ActionId -Depth 0 -EventType "PRIMARY_FAULT" `
                -FailureClass $failClass -StrategyId "ATTEMPT_$attempt" -Message $lastErr

            Write-Host ("  [FAULT] [$ActionId] Attempt $attempt/$MaxAttempts failed [$failClass]: $lastErr") -ForegroundColor DarkYellow

            $healed = Invoke-RemediationChain `
                -ActionId $ActionId `
                -FailureClass $failClass `
                -ErrorMessage $lastErr `
                -Context $Context `
                -VisitedStrategies $visited `
                -Depth 1 `
                -MaxDepth $MaxRecursionDepth `
                -StrategySource $CustomStrategies

            if (-not $healed) {
                # No more primary strategies left -> break to fallback
                break
            }
        }
    }

    # Try domain-specific FallbackAction if provided
    if ($null -ne $FallbackAction) {
        Write-Host ("  [FALLBACK] [$ActionId] Executing resilient fallback strategy for: $Description") -ForegroundColor Cyan
        Add-RemediationEvent -ActionId $ActionId -Depth 0 -EventType "FALLBACK_START" `
            -FailureClass "FALLBACK" -StrategyId "DOMAIN_FALLBACK" -Message $Description
        try {
            & $FallbackAction $Context
            $fallbackUsed = $true
            $fbVerified = $true
            if ($null -ne $Verify) {
                $fbVerified = [bool](& $Verify $Context)
            }
            if ($fbVerified) {
                Add-RemediationEvent -ActionId $ActionId -Depth 0 -EventType "FALLBACK_SUCCEEDED" `
                    -FailureClass "NONE" -StrategyId "DOMAIN_FALLBACK" -Message "Fallback succeeded and passed verification."
                Write-Host ("  [FALLBACK OK] [$ActionId] Recovered via fallback.") -ForegroundColor Green
                return @{
                    Success      = $true
                    Attempts     = $attempt
                    UsedFallback = $true
                    LastError    = ""
                    ActionId     = $ActionId
                }
            }
        } catch {
            $lastErr = "Fallback failed: $($_.Exception.Message)"
            Add-RemediationEvent -ActionId $ActionId -Depth 0 -EventType "FALLBACK_FAILED" `
                -FailureClass "FALLBACK" -StrategyId "DOMAIN_FALLBACK" -Message $lastErr
        }
    }

    Add-RemediationEvent -ActionId $ActionId -Depth 0 -EventType "EXHAUSTED" `
        -FailureClass "EXHAUSTED" -StrategyId "NONE" -Message $lastErr

    if ($ThrowOnExhausted) {
        throw "[$ActionId] Exhausted all autonomous remediation strategies ($attempt attempts): $lastErr"
    }

    return @{
        Success      = $false
        Attempts     = $attempt
        UsedFallback = $fallbackUsed
        LastError    = $lastErr
        ActionId     = $ActionId
    }
}

function Export-AegisRemediationTrace {
    [CmdletBinding()]
    param(
        [string]$OutputPath = "C:\SecOps\Logs\remediation_trace.json"
    )
    $parent = Split-Path -Path $OutputPath -Parent
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -Path $parent -ItemType Directory -Force | Out-Null
    }
    $payload = [ordered]@{
        GeneratedAt              = (Get-Date).ToString("o")
        TotalEvents              = $script:AegisRemediationTrace.Count
        RequiresPostRebootResume = $script:AegisNeedsPostRebootResume
        Events                   = @($script:AegisRemediationTrace)
    }
    $payload | ConvertTo-Json -Depth 6 | Set-Content -Path $OutputPath -Encoding UTF8
    return $OutputPath
}

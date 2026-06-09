# Run-Tests.ps1
# Comprehensive verification script for the upgraded ITAutoSec module featuring AST de-obfuscation tests.

param(
    [string]$OutputRoot = $(Join-Path $env:TEMP "ITAutoSecTests")
)

$ErrorActionPreference = "Stop"

# Ensure information stream messages from the module are visible in this runner
$InformationPreference = 'Continue'

# Define test environment paths
$scriptDir = $PSScriptRoot
$testDir = $OutputRoot
$logPath = Join-Path $testDir "audit-test-log.json"
$sarifPath = Join-Path $testDir "report.sarif"

Write-Information -MessageData "=== Loading Upgraded ITAutoSec Module ===" -Tags 'ITAutoSec'
Import-Module (Join-Path $scriptDir "ITAutoSec") -Force
Write-Information -MessageData "Module loaded successfully.`n" -Tags 'ITAutoSec'

# Optional: run PSScriptAnalyzer linting (install if missing)
Write-Host "=== Optional: Running PSScriptAnalyzer lint (if available) ===" -ForegroundColor Cyan
try {
    if (-not (Get-Command Invoke-ScriptAnalyzer -ErrorAction SilentlyContinue)) {
        Write-Host "PSScriptAnalyzer not found. Attempting to install to CurrentUser scope..." -ForegroundColor Yellow
        try {
            Install-Module -Name PSScriptAnalyzer -Scope CurrentUser -Force -Confirm:$false -ErrorAction Stop
            Write-Host "PSScriptAnalyzer installed." -ForegroundColor Green
        }
        catch {
            Write-Host "Could not install PSScriptAnalyzer: $_" -ForegroundColor Yellow
        }
    }

    if (Get-Command Invoke-ScriptAnalyzer -ErrorAction SilentlyContinue) {
        Write-Host "Invoking ScriptAnalyzer on module files..." -ForegroundColor Cyan
        $lintResults = Invoke-ScriptAnalyzer -Path (Join-Path $scriptDir 'ITAutoSec') -Recurse -Severity @('Error','Warning') -ErrorAction SilentlyContinue
        if ($lintResults -and $lintResults.Count -gt 0) {
            Write-Host "PSScriptAnalyzer issues found:" -ForegroundColor Yellow
            $lintResults | ForEach-Object { Write-Host "[$($_.Severity)] $($_.RuleName): $($_.Message) (File: $($_.ScriptPath):$($_.Line))" }
        }
        else {
            Write-Host "No PSScriptAnalyzer issues found." -ForegroundColor Green
        }
    }
}
catch {
    Write-Host "PSScriptAnalyzer lint step failed: $_" -ForegroundColor Yellow
}

# 1. Setup Test Environment
if (Test-Path $testDir) {
    Remove-Item $testDir -Recurse -Force -ErrorAction SilentlyContinue
}
$null = New-Item -ItemType Directory -Path $testDir -Force
Write-Information -MessageData "Created test workspace: $testDir" -Tags 'ITAutoSec'

# 2. Write Test Scripts (including Obfuscated/Dynamic execution)
Write-Information -MessageData "`n=== Creating Obfuscated/Dynamic Mock Test Scripts ===" -Tags 'ITAutoSec'

# Safe Script
$safeScript = Join-Path $testDir "SafeScript.ps1"
@'
# Safe script
$Service = Get-Service -Name "wuauserv"
Write-Host "Service Status: $($Service.Status)"
'@ | Out-File -FilePath $safeScript -Encoding utf8 -Force

# Vulnerable Secret
$vulnSecret = Join-Path $testDir "VulnerableSecret.ps1"
@'
$BackupPassword = "x9!jH2_#kPzL81sQ" # High entropy string
'@ | Out-File -FilePath $vulnSecret -Encoding utf8 -Force

# Concatenated Execution Obfuscation
$concatenatedIex = Join-Path $testDir "ConcatenatedIEX.ps1"
@'
# Attackers often hide commands from string matching via concatenation
&("Invo" + "ke-E" + "xpression") "Write-Host 'Payload executed!'"
'@ | Out-File -FilePath $concatenatedIex -Encoding utf8 -Force

# Format Operator Obfuscation
$formatOperatorIex = Join-Path $testDir "FormatOperatorIEX.ps1"
@'
# Attackers reconstruct commands dynamically via format operator
&("{1}{0}" -f "Expression", "Invoke-") "Write-Host 'Payload executed!'"
'@ | Out-File -FilePath $formatOperatorIex -Encoding utf8 -Force

# Base64 Dynamic Execution payload (contains Invoke-Expression in Base64)
# "Invoke-Expression 'Write-Host Base64Payload'" in UTF8 Base64 is:
# SW52b2tlLUV4cHJlc3Npb24gJ1dyaXRlLUhvc3QgQmFzZTY0UGF5bG9hZCc=
$base64Iex = Join-Path $testDir "Base64IEX.ps1"
@'
$bytes = [System.Convert]::FromBase64String("SW52b2tlLUV4cHJlc3Npb24gJ1dyaXRlLUhvc3QgQmFzZTY0UGF5bG9hZCc=")
$code = [System.Text.Encoding]::UTF8.GetString($bytes)
$code | iex
'@ | Out-File -FilePath $base64Iex -Encoding utf8 -Force

# Hex Dynamic Execution payload (contains Invoke-Expression in hex)
# "Invoke-Expression 'Write-Host HexPayload'" in UTF8 hex is:
# 496e766f6b652d45787072657373696f6e202757726974652d486f7374204865785061796c6f616427
$hexIex = Join-Path $testDir "HexIEX.ps1"
@'
$bytes = [System.Convert]::FromHexString("496e766f6b652d45787072657373696f6e202757726974652d486f7374204865785061796c6f616427")
$code = [System.Text.Encoding]::UTF8.GetString($bytes)
$code | iex
'@ | Out-File -FilePath $hexIex -Encoding utf8 -Force

# Hex array and join obfuscation
$hexArrayIex = Join-Path $testDir "HexArrayIEX.ps1"
@'
& (([char[]](0x49,0x65,0x78,0x70,0x72,0x65,0x73,0x73,0x69,0x6f,0x6e) -join '')) "Write-Host 'Payload executed via hex array!'"
'@ | Out-File -FilePath $hexArrayIex -Encoding utf8 -Force

# Char cast and method transform obfuscation
$charCastIex = Join-Path $testDir "CharCastIEX.ps1"
@'
& (([char]73 + [char]101 + [char]120 + [char]112 + [char]114 + [char]101 + [char]115 + [char]115 + [char]105 + [char]111 + [char]110).ToUpper()) "Write-Host 'Payload executed via char cast and ToUpper!'"
'@ | Out-File -FilePath $charCastIex -Encoding utf8 -Force

# Safe transform obfuscation using Trim and ToLower
$transformIex = Join-Path $testDir "TransformIEX.ps1"
@'
& ((" Invoke-" + "Expression ").Trim().ToLower()) "Write-Host 'Payload executed via transform!'"
'@ | Out-File -FilePath $transformIex -Encoding utf8 -Force

# Canonicalized command name obfuscation using underscore separator
$canonicalizedIex = Join-Path $testDir "CanonicalizedIEX.ps1"
@'
&("Invoke_Expression") "Write-Host 'Payload executed via canonicalized command!'"
'@ | Out-File -FilePath $canonicalizedIex -Encoding utf8 -Force

# Suspicious pattern detection test
$suspiciousPattern = Join-Path $testDir "SuspiciousPattern.ps1"
@'
# Suspicious command pattern that should be flagged by rule-based pattern scanning
$tool = "certutil.exe"
Write-Host $tool
'@ | Out-File -FilePath $suspiciousPattern -Encoding utf8 -Force

# Secret pattern variable naming test
$secretPattern = Join-Path $testDir "SecretPatternName.ps1"
@'
$api_key = "x9!jH2_#kPzL81sQ"
'@ | Out-File -FilePath $secretPattern -Encoding utf8 -Force

# PEM False Positive Suppression Test
# Contains high-entropy string but inside certificate blocks, should NOT trigger.
$pemSecret = Join-Path $testDir "PemSecret.ps1"
@'
$CertificateBlock = @"
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0Y3Pz7nQ9XzPjHwL1sQx
9!jH2_#kPzL81sQx9!jH2_#kPzL81sQx9!jH2_#kPzL81sQx9!jH2_#kPzL81sQ
-----END PUBLIC KEY-----
"@
$ClientToken = "x9!jH2_#kPzL81sQ" # Risk Variable + High Entropy (Should trigger!)
'@ | Out-File -FilePath $pemSecret -Encoding utf8 -Force

Write-Information -MessageData "Mock scripts written successfully." -Tags 'ITAutoSec'

# 3. Execute Auditing Tests (AST & Multi-threading)
Write-Information -MessageData "`n=== Testing Advanced AST De-Obfuscation Audit ===" -Tags 'ITAutoSec'
$findings = Audit-ITAutomationScript -Path $testDir -Recurse -LogPath $logPath -SarifPath $sarifPath

Write-Information -MessageData "`n--- Findings Summary ---" -Tags 'ITAutoSec'
$findings | ForEach-Object {
    Write-Information -MessageData ("File   : {0}" -f (Split-Path $_.File -Leaf)) -Tags 'ITAutoSec'
    Write-Information -MessageData ("Line   : {0}" -f $_.Line) -Tags 'ITAutoSec'
    Write-Information -MessageData ("Type   : {0}" -f $_.Type) -Tags 'ITAutoSec'
    Write-Information -MessageData ("Risk   : {0}" -f $_.Risk) -Tags 'ITAutoSec'
    Write-Information -MessageData ("Snippet: {0}" -f $_.Snippet.Trim()) -Tags 'ITAutoSec'
    Write-Information -MessageData ("Details: {0}" -f $_.Details) -Tags 'ITAutoSec'
    Write-Information -MessageData "------------------------" -Tags 'ITAutoSec'
}

# Assertions for Auditing Detections
$findingTypes = @($findings | ForEach-Object { $_.Type })
$failed = $false

# 1. Check if concatenated IEX was caught
$concatFinding = $findings | Where-Object { $_.File -like "*ConcatenatedIEX.ps1*" -and $_.Type -eq "UnsafeExecution" }
if ($concatFinding) {
    Write-Host "PASS: Successfully caught concatenated Invoke-Expression!" -ForegroundColor Green
} else {
    Write-Host "FAIL: Concatenated Invoke-Expression bypass went undetected!" -ForegroundColor Red
    $failed = $true
}

# 2. Check if format-operator IEX was caught
$formatFinding = $findings | Where-Object { $_.File -like "*FormatOperatorIEX.ps1*" -and $_.Type -eq "UnsafeExecution" }
if ($formatFinding) {
    Write-Host "PASS: Successfully caught format-operator Invoke-Expression!" -ForegroundColor Green
} else {
    Write-Host "FAIL: Format-operator Invoke-Expression bypass went undetected!" -ForegroundColor Red
    $failed = $true
}

# 3. Check if recursive Base64 payload scan caught nested Invoke-Expression
$base64Finding = $findings | Where-Object { $_.File -like "*Base64IEX.ps1*Decoded Base64*" -and $_.Type -eq "UnsafeExecution" }
if ($base64Finding) {
    Write-Host "PASS: Successfully unpacked and scanned nested Base64 script execution!" -ForegroundColor Green
} else {
    Write-Host "FAIL: Nested Base64 Invoke-Expression bypass went undetected!" -ForegroundColor Red
    $failed = $true
}

# 4. Check if recursive hex payload scan caught nested Invoke-Expression
$hexFinding = $findings | Where-Object { $_.File -like "*HexIEX.ps1*Decoded Hex*" -and $_.Type -eq "UnsafeExecution" }
if ($hexFinding) {
    Write-Host "PASS: Successfully unpacked and scanned nested hex script execution!" -ForegroundColor Green
} else {
    Write-Host "FAIL: Nested hex Invoke-Expression bypass went undetected!" -ForegroundColor Red
    $failed = $true
}

# 5. Check if hex array and join obfuscation were caught
$hexArrayFinding = $findings | Where-Object { $_.File -like "*HexArrayIEX.ps1*" -and $_.Type -eq "UnsafeExecution" }
if ($hexArrayFinding) {
    Write-Host "PASS: Successfully caught hex array + join Invoke-Expression!" -ForegroundColor Green
} else {
    Write-Host "FAIL: Hex array + join Invoke-Expression bypass went undetected!" -ForegroundColor Red
    $failed = $true
}

# 6. Check if char cast and method transform obfuscation were caught
$charCastFinding = $findings | Where-Object { $_.File -like "*CharCastIEX.ps1*" -and $_.Type -eq "UnsafeExecution" }
if ($charCastFinding) {
    Write-Host "PASS: Successfully caught char cast + string transform Invoke-Expression!" -ForegroundColor Green
} else {
    Write-Host "FAIL: Char cast + string transform Invoke-Expression bypass went undetected!" -ForegroundColor Red
    $failed = $true
}

# 7. Check if generic transform-based command folding was caught
$transformFinding = $findings | Where-Object { $_.File -like "*TransformIEX.ps1*" -and $_.Type -eq "UnsafeExecution" }
if ($transformFinding) {
    Write-Host "PASS: Successfully caught transform-based Invoke-Expression!" -ForegroundColor Green
} else {
    Write-Host "FAIL: Transform-based Invoke-Expression bypass went undetected!" -ForegroundColor Red
    $failed = $true
}

# 8. Check if canonicalized command name obfuscation was caught
$canonicalizedFinding = $findings | Where-Object { $_.File -like "*CanonicalizedIEX.ps1*" -and $_.Type -eq "UnsafeExecution" }
if ($canonicalizedFinding) {
    Write-Host "PASS: Successfully caught canonicalized command name Invoke-Expression!" -ForegroundColor Green
} else {
    Write-Host "FAIL: Canonicalized command name Invoke-Expression bypass went undetected!" -ForegroundColor Red
    $failed = $true
}

# 9. Check suspicious pattern scanning
$suspiciousFinding = $findings | Where-Object { $_.File -like "*SuspiciousPattern.ps1*" -and $_.Type -eq "SuspiciousPattern" }
if ($suspiciousFinding) {
    Write-Host "PASS: Successfully caught suspicious pattern from rule-based scanning!" -ForegroundColor Green
} else {
    Write-Host "FAIL: Suspicious pattern rule bypass went undetected!" -ForegroundColor Red
    $failed = $true
}

# 10. Check secret-pattern variable detection
$secretPatternFinding = $findings | Where-Object { $_.File -like "*SecretPatternName.ps1*" -and $_.Type -eq "HardcodedSecret" }
if ($secretPatternFinding) {
    Write-Host "PASS: Successfully caught secret pattern variable assignment!" -ForegroundColor Green
} else {
    Write-Host "FAIL: Secret pattern variable assignment went undetected!" -ForegroundColor Red
    $failed = $true
}

# 11. Check PEM false positive suppression
# The variable $CertificateBlock should not trigger, but $ClientToken must trigger
$certificateFinding = $findings | Where-Object { $_.File -like "*PemSecret.ps1*" -and $_.Snippet -like "*CertificateBlock*" }
$tokenFinding = $findings | Where-Object { $_.File -like "*PemSecret.ps1*" -and ($_.Snippet -like "*ClientToken*" -or $_.Details -like "*ClientToken*") }

if ($certificateFinding) {
    Write-Host "FAIL: False positive triggered on PEM certificate block!" -ForegroundColor Red
    $failed = $true
} else {
    Write-Host "PASS: PEM certificate block successfully bypassed (no false positive)." -ForegroundColor Green
}

if ($tokenFinding) {
    Write-Host "PASS: Hardcoded secret variables inside PEM test file were correctly caught." -ForegroundColor Green
} else {
    Write-Host "FAIL: High-entropy token inside PEM test file was missed! (Finding: $tokenFinding)" -ForegroundColor Red
    $failed = $true
}

# 5. Verify SARIF Export
Write-Host "`n=== Verifying SARIF JSON Export ===" -ForegroundColor Cyan
if (Test-Path $sarifPath) {
    try {
        $sarifContent = Get-Content -Path $sarifPath -Raw | ConvertFrom-Json
        $resultsCount = $sarifContent.runs[0].results.Count
        if ($resultsCount -eq $findings.Count) {
            Write-Host "PASS: SARIF file generated successfully at $sarifPath. Findings count matches ($resultsCount results)." -ForegroundColor Green
        } else {
            Write-Host "FAIL: SARIF file findings count ($resultsCount) does not match total findings ($($findings.Count))!" -ForegroundColor Red
            $failed = $true
        }
    }
    catch {
        Write-Host "FAIL: SARIF file exists but failed to parse as JSON: $_" -ForegroundColor Red
        $failed = $true
    }
} else {
    Write-Host "FAIL: SARIF report was not created!" -ForegroundColor Red
    $failed = $true
}

# 6. Execute Simulation Tests
Write-Host "`n=== Testing Threat Simulations ===" -ForegroundColor Cyan
Start-AutomationScriptSimulation -SimulationType LotLAbuse -TargetDirectory "$testDir\LotLSim" -LogPath $logPath

# 7. Clean up Workspace and Simulations
Write-Host "`n=== Running Simulation Cleanup ===" -ForegroundColor Cyan
Start-AutomationScriptSimulation -CleanupOnly -TargetDirectory "$testDir\LotLSim" -LogPath $logPath

# Cleanup Main Test Dir
if (Test-Path $testDir) {
    Remove-Item $testDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "`n=========================================="
if ($failed) {
    Write-Host "TESTING FAILED. Check console output for details." -ForegroundColor Red
    exit 1
} else {
    Write-Host "ALL ADVANCED DE-OBFUSCATION TESTS PASSED SUCCESSFULLY!" -ForegroundColor Green
    exit 0
}

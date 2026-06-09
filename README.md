# ITAutoSec

ITAutoSec is a PowerShell security module for auditing automation scripts and safely simulating adversary behavior in IT automation workflows.

## Overview

The repository contains a defensive PowerShell module that performs:

- `Audit-ITAutomationScript` - AST-driven static analysis with advanced de-obfuscation and rule-based detection.
- `Start-AutomationScriptSimulation` - safe simulation of attack techniques, with cleanup support to restore the environment.

The module reads detection signatures from `rules.json` and emits structured audit logs via the PowerShell information stream. Optional SARIF export enables integration with security reporting tools.

## Repository Structure

- `ITAutoSec/`
  - `ITAutoSec.psd1` - module manifest.
  - `ITAutoSec.psm1` - module bootstrap logic.
  - `rules.json` - configurable detection signatures and patterns.
  - `Public/` - exported cmdlet script files.
  - `Private/` - internal helper files.
- `Run-Tests.ps1` - verification harness for module functionality and detection scenarios.
- `Invoke-ITAutoSecLint.ps1` - helper script to run `PSScriptAnalyzer` against the module.

## Installation

### Import from repository

```powershell
Import-Module .\ITAutoSec\ITAutoSec.psd1
```

### Install into a module path

```powershell
Copy-Item -Path .\ITAutoSec -Destination "$env:ProgramFiles\WindowsPowerShell\Modules\ITAutoSec" -Recurse
Import-Module ITAutoSec
```

## Usage

### Audit a file or directory

```powershell
Audit-ITAutomationScript -Path C:\Scripts -Recurse -LogPath C:\Logs\ITAutoSec.log -SarifPath C:\Logs\ITAutoSec.sarif
```

### Approved-verb audit wrapper

```powershell
Invoke-ITAutoSecAudit -Path C:\Scripts -Recurse -LogPath C:\Logs\ITAutoSec.log -SarifPath C:\Logs\ITAutoSec.sarif
```

### Run a simulation

```powershell
Start-AutomationScriptSimulation -SimulationType AmsiBypass -TargetDirectory C:\Temp\ITAutoSecSim -LogPath C:\Logs\Simulation.json
```

### Cleanup a simulation workspace

```powershell
Start-AutomationScriptSimulation -CleanupOnly -TargetDirectory C:\Temp\ITAutoSecSim -LogPath C:\Logs\SimulationCleanup.json
```

## Logging

ITAutoSec emits structured logs via `Write-Information` so audit output can be captured without disrupting normal pipeline behavior. The runner script sets `$InformationPreference = 'Continue'` so log messages appear during tests and interactive use.

## Custom rules

`rules.json` contains pluggable signatures for:

- `UnsafeCommands` - command names and aliases to flag.
- `SuspiciousPatterns` - script patterns that may indicate risky or malicious behavior.
- `SecretPatterns` - variable names and high-entropy detection rules for hardcoded secrets.

Edit `rules.json` to add organization-specific detections or to tune the module for your environment.

## Linting

Run `PSScriptAnalyzer` against the module using the helper script:

```powershell
.
Invoke-ITAutoSecLint.ps1 -InstallIfMissing
```

This will install `PSScriptAnalyzer` if needed and analyze the module files.

## Testing

Run the full test harness from the repository root:

```powershell
.\Run-Tests.ps1
```

For CI or reproducible test artifacts, you can also specify an output directory:

```powershell
.\Run-Tests.ps1 -OutputRoot .\TestResults
```

The test script covers:

- AST de-obfuscation detection for obfuscated payloads.
- Base64 payload scanning.
- Secret detection and false-positive handling.
- Simulation execution and cleanup.
- SARIF report generation.

## Requirements

- PowerShell 5.1 or later.

## Notes

- This project is intended for defensive use in controlled test environments.
- Keep `rules.json` up to date as new attacker techniques are discovered.
- The module currently emits warnings for unapproved cmdlet verbs; those names are preserved for compatibility.

## Implemented de-obfuscation features

The tool now supports:

- Hex-encoded payload decoding via `FromHexString` and recursive scanning of nested scripts.
- `0x` and `[char[]]` array folding for command reconstruction.
- `[char]` casting and `-join` operator folding.
- Safe string transform evaluation for `.Replace()`, `.Substring()`, `.ToUpper()`, `.ToLower()`, `.Trim()`, and `.Split()`.
- Rule-based suspicious pattern detection from `rules.json` for additional telemetry and early warning patterns.
- GitHub Actions CI workflow for test execution, linting, artifact upload, and SARIF publication.

## License

No license file is included in this repository. Use according to your organization's policies.

param(
    [string]$TargetPath = "$PSScriptRoot\ITAutoSec",
    [switch]$InstallIfMissing
)

Write-Information -MessageData "Running Invoke-ITAutoSecLint on: $TargetPath" -Tags 'ITAutoSec'

if (-not (Get-Command Invoke-ScriptAnalyzer -ErrorAction SilentlyContinue)) {
    if ($InstallIfMissing) {
        try {
            Install-Module -Name PSScriptAnalyzer -Scope CurrentUser -Force -Confirm:$false -ErrorAction Stop
            Write-Information -MessageData "PSScriptAnalyzer installed." -Tags 'ITAutoSec'
        }
        catch {
            Write-Information -MessageData ("Failed to install PSScriptAnalyzer: {0}" -f $_) -Tags 'ITAutoSec'
            return 1
        }
    }
    else {
        Write-Information -MessageData "PSScriptAnalyzer is not available. Run with -InstallIfMissing to attempt installation." -Tags 'ITAutoSec'
        return 2
    }
}

$results = Invoke-ScriptAnalyzer -Path $TargetPath -Recurse -Severity @('Error','Warning') -ErrorAction SilentlyContinue
if ($results -and $results.Count -gt 0) {
    Write-Information -MessageData ("Found $($results.Count) issues:") -Tags 'ITAutoSec'
    $results | ForEach-Object { Write-Information -MessageData ("[$($_.Severity)] $($_.RuleName): $($_.Message) (File: $($_.ScriptPath):$($_.Line))") -Tags 'ITAutoSec' }
    return 3
}
else {
    Write-Information -MessageData "No lint issues found." -Tags 'ITAutoSec'
    return 0
}

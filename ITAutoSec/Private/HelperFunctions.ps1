# HelperFunctions.ps1
# Part of the ITAutoSec Module. Implements helper routines.

$script:ITAutoSecEventSourceInitialized = $false
$script:ITAutoSecEventSourceName = "ITAutoSec"
$script:ITAutoSecEventLogName = "Application"
# Control whether console colored output is emitted in addition to information stream
$script:ITAutoSecConsoleOutput = $true

function Get-ITAutoSecStringEntropy {
    <#
    .SYNOPSIS
        Calculates the Shannon Entropy of a string to identify high-entropy secrets.
    .DESCRIPTION
        Computes the entropy value H(X) = -sum(P(x) * log2(P(x))) for a given string.
        A higher value (typically > 4.5 for short strings, or > 5.0 for longer strings)
        suggests random-looking data like API keys, hashes, or passwords.
    .PARAMETER InputString
        The string to analyze.
    .OUTPUTS
        [double] Entropy value.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [string]$InputString
    )

    begin {
    }

    process {
        if ([string]::IsNullOrEmpty($InputString) -or $InputString.Length -lt 2) {
            Write-Output 0.0
            return
        }

        $len = $InputString.Length
        $charCounts = @{}

        # Count frequencies of each character
        foreach ($char in $InputString.ToCharArray()) {
            if (-not $charCounts.ContainsKey($char)) {
                $charCounts[$char] = 0
            }
            $charCounts[$char] = $charCounts[$char] + 1
        }

        $entropy = 0.0
        foreach ($count in $charCounts.Values) {
            $p = $count / $len
            $entropy -= $p * [Math]::Log($p, 2)
        }

        Write-Output ([Math]::Round($entropy, 4))
    }

    end {
    }
}

function Write-ITAutoSecLog {
    <#
    .SYNOPSIS
        Writes a structured log entry to the console, an optional file, and the Windows Event Log.
    .DESCRIPTION
        Ensures all actions taken by the auditing or simulation suite are traceable
        and auditable. Logs contain timestamps, severity levels, action types, and unique Event IDs.
        Integrates with Windows Event Log (Source: "ITAutoSec", Log: "Application").
    .PARAMETER Message
        The detailed log message.
    .PARAMETER Level
        Severity level: Info, Warning, Error, Audit.
    .PARAMETER EventId
        A numeric ID for the specific event type (e.g., 1001 for scan start, 3001 for hijack start).
    .PARAMETER LogPath
        Optional file path to write JSON/text audit logs to.
    #>
    param (
        [Parameter(Mandatory = $true)]
        [string]$Message,

        [Parameter(Mandatory = $false)]
        [ValidateSet("Info", "Warning", "Error", "Audit")]
        [string]$Level = "Info",

        [Parameter(Mandatory = $false)]
        [int]$EventId = 1000,

        [Parameter(Mandatory = $false)]
        [string]$LogPath
    )

    $timestamp = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss.fff")
    $logObject = [PSCustomObject]@{
        Timestamp = $timestamp
        Level     = $Level
        EventId   = $EventId
        Message   = $Message
        User      = $env:USERNAME
        Machine   = $env:COMPUTERNAME
    }

    # (Color mapping removed; prefer information stream for structured logging)

    # Emit information stream for consumers and optionally colored console output
    try {
        Write-Information -MessageData $logObject -Tags 'ITAutoSec'
    } catch {
        Write-Verbose "Failed to emit information stream: $_"
    }

    # 1. Attempt Windows Event Log write
    try {
            if (-not $script:ITAutoSecEventSourceInitialized) {
                if (-not [System.Diagnostics.EventLog]::SourceExists($script:ITAutoSecEventSourceName)) {
                    [System.Diagnostics.EventLog]::CreateEventSource($script:ITAutoSecEventSourceName, $script:ITAutoSecEventLogName)
                }
                $script:ITAutoSecEventSourceInitialized = $true
            }

            # Translate Severity
            $entryType = switch ($Level) {
                "Warning" { "Warning" }
                "Error"   { "Error" }
                default   { "Information" }
            }

            Write-EventLog -LogName $script:ITAutoSecEventLogName -Source $script:ITAutoSecEventSourceName -EventID $EventId -EntryType $entryType -Message $Message -ErrorAction Stop
        }
        catch {
            # Silent fallback for permission issues, we can write verbose message and avoid repeated registration attempts.
            $script:ITAutoSecEventSourceInitialized = $true
            Write-Verbose "Could not write to Windows Event Log (Source '$script:ITAutoSecEventSourceName' registration might require administrative rights): $_"
        }
    # 2. Append to file if path is specified
    if ($LogPath) {
        try {
            $logDir = [System.IO.Path]::GetDirectoryName($LogPath)
            if ($logDir -and -not (Test-Path -Path $logDir)) {
                $null = New-Item -ItemType Directory -Path $logDir -Force
            }
            $jsonEntry = $logObject | ConvertTo-Json -Compress
            $jsonEntry | Out-File -FilePath $LogPath -Append -Encoding utf8
        }
        catch {
            Write-Warning "Failed to write audit log to file: $_"
        }
    }
}

function Test-ITAutoSecPathSafety {
    <#
    .SYNOPSIS
        Verifies if a path is safe to execute on (not System32 or sensitive root locations unless forced).
    .DESCRIPTION
        A safety rail to protect the system from accidental writes during simulation.
    #>
    param (
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $resolvedPath = Resolve-Path -Path $Path -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Path
    if (-not $resolvedPath) {
        # Path doesn't exist yet, get absolute path manually
        $resolvedPath = [System.IO.Path]::GetFullPath($Path)
    }

    # Prohibit root C:\ and Windows folders for simulation target locations
    $forbiddenPatterns = @(
        "^C:\\$",
        "^C:\\Windows",
        "^C:\\Program Files",
        "^C:\\ProgramData"
    )

    foreach ($pattern in $forbiddenPatterns) {
        if ($resolvedPath -match $pattern) {
            return $false
        }
    }

    return $true
}

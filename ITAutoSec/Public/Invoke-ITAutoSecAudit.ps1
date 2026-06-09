function Invoke-ITAutoSecAudit {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [ValidateScript({ Test-Path $_ })]
        [string]$Path,

        [Parameter()]
        [double]$SecretEntropyThreshold = 3.0,

        [Parameter()]
        [switch]$Recurse,

        [Parameter()]
        [switch]$IncludeUnsignedCheck,

        [Parameter()]
        [string]$LogPath,

        [Parameter()]
        [string]$SarifPath
    )

    process {
        Audit-ITAutomationScript -Path $Path -SecretEntropyThreshold $SecretEntropyThreshold -Recurse:$Recurse.IsPresent -IncludeUnsignedCheck:$IncludeUnsignedCheck.IsPresent -LogPath $LogPath -SarifPath $SarifPath
    }
}

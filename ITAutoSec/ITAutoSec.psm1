# ITAutoSec.psm1
# Module loader for the ITAutoSec security suite.

$moduleRoot = $PSScriptRoot

# 1. Load Private dependencies
$privatePath = Join-Path $moduleRoot "Private"
if (Test-Path -Path $privatePath) {
    $privateFiles = Get-ChildItem -Path $privatePath -Filter "*.ps1" -File
    foreach ($file in $privateFiles) {
        try {
            . $file.FullName
        }
        catch {
            Write-Warning "Failed to load private helper '$($file.Name)': $_"
        }
    }
}

# 2. Load and export Public cmdlets
$publicPath = Join-Path $moduleRoot "Public"
if (Test-Path -Path $publicPath) {
    $publicFiles = Get-ChildItem -Path $publicPath -Filter "*.ps1" -File
    foreach ($file in $publicFiles) {
        try {
            . $file.FullName
            $funcName = [System.IO.Path]::GetFileNameWithoutExtension($file.Name)
            if (Get-Command -Name $funcName -ErrorAction SilentlyContinue) {
                Export-ModuleMember -Function $funcName
            }
        }
        catch {
            Write-Warning "Failed to load public cmdlet '$($file.Name)': $_"
        }
    }
}

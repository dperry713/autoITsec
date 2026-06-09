$code = '[char]73'
$errors = $null
$tokens = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($code, [ref]$tokens, [ref]$errors)
$nodes = $ast.FindAll({ param($n) $true }, $true)
foreach ($node in $nodes) {
    Write-Host "$($node.GetType().FullName) => $($node.Extent.Text)"
}

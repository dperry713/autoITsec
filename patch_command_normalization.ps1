$path = 'ITAutoSec\Public\Audit-ITAutomationScript.ps1'
$text = [IO.File]::ReadAllText($path)
$old = @'
                if ($value -is [System.Array]) {
                    return ($value -join '')
                }
                return [string]$value
            }
'@
$new = @'
                if ($value -is [System.Array]) {
                    return ($value -join '')
                }
                return [string]$value
            }

            function Get-CanonicalCommandName {
                param([string]$name)
                if ([string]::IsNullOrWhiteSpace($name)) { return $null }
                $raw = [string]$name.Trim()
                $normalized = ($raw -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
                switch ($normalized) {
                    'iex' { return 'iex' }
                    'iexpression' { return 'Invoke-Expression' }
                    'invokeexpression' { return 'Invoke-Expression' }
                    default { return $raw }
                }
            }
'@
$text = $text.Replace($old, $new)
$old2 = @'
                    $foldedCmdName = Get-FoldedString $firstElement
                    if ($null -ne $foldedCmdName) {
                        if ($foldedCmdName -in $RuleMap.UnsafeCommands) {
                            $localFindings.Add([PSCustomObject]@{
                                File    = $sourceFile
                                Line    = $cmd.Extent.StartLineNumber
                                Type    = "UnsafeExecution"
                                Risk    = "High" # Higher risk since obfuscation is used
                                Snippet = $cmd.Extent.Text
                                Details = "Obfuscated call to unsafe command '$foldedCmdName' resolved via constant folding."
                            })
                        }
                    }
'@
$new2 = @'
                    $foldedCmdName = Get-FoldedString $firstElement
                    if ($null -ne $foldedCmdName) {
                        $canonicalCmdName = Get-CanonicalCommandName $foldedCmdName
                        if ($canonicalCmdName -in $RuleMap.UnsafeCommands) {
                            $localFindings.Add([PSCustomObject]@{
                                File    = $sourceFile
                                Line    = $cmd.Extent.StartLineNumber
                                Type    = "UnsafeExecution"
                                Risk    = "High" # Higher risk since obfuscation is used
                                Snippet = $cmd.Extent.Text
                                Details = "Obfuscated call to unsafe command '$canonicalCmdName' resolved via constant folding."
                            })
                        }
                    }
'@
$text = $text.Replace($old2, $new2)
[IO.File]::WriteAllText($path, $text)
Write-Host 'Patched'

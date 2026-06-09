# Audit-ITAutomationScript.ps1
# Part of the ITAutoSec Module. Implements advanced AST-based static code security analysis with de-obfuscation.

function Audit-ITAutomationScript {
    <#
    .SYNOPSIS
        Audits PowerShell scripts for common security vulnerabilities and anti-patterns using AST parsing and de-obfuscation.
    .DESCRIPTION
        Analyzes scripts using the Abstract Syntax Tree (AST) to detect hardcoded secrets,
        unsafe execution commands, disabled certificate checks, and plaintext secure string conversions.
        Resolves string concatenation, format operator obfuscation, and recursively scans Base64 decoded payloads.
    .PARAMETER Path
        Path to a directory or a specific file to audit.
    .PARAMETER SecretEntropyThreshold
        Minimum Shannon Entropy threshold for marking a string assignment as a secret. Defaults to 3.0.
    .PARAMETER Recurse
        Recursively scan subdirectories if Path is a folder.
    .PARAMETER IncludeUnsignedCheck
        Perform Authenticode signature checks on scripts (adds minor overhead).
    .PARAMETER LogPath
        Optional file path to output structured JSON logs of the scan.
    .PARAMETER SarifPath
        Optional file path to save static analysis results in SARIF v2.1.0 format.
    .OUTPUTS
        [PSCustomObject] containing File, Line, Type, Risk, Snippet, and Details.
    .EXAMPLE
        Audit-ITAutomationScript -Path C:\Scripts -Recurse -SarifPath C:\Reports\results.sarif
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [ValidateScript({ Test-Path $_ })]
        [string]$Path,

        [Parameter(Mandatory = $false)]
        [double]$SecretEntropyThreshold = 3.0,

        [Parameter(Mandatory = $false)]
        [switch]$Recurse,

        [Parameter(Mandatory = $false)]
        [switch]$IncludeUnsignedCheck,

        [Parameter(Mandatory = $false)]
        [string]$LogPath,

        [Parameter(Mandatory = $false)]
        [string]$SarifPath
    )

    begin {
        Write-ITAutoSecLog -Message "Starting de-obfuscating IT Automation Script Audit on path: $Path" -Level "Info" -EventId 1001 -LogPath $LogPath
        $findings = [System.Collections.Generic.List[PSCustomObject]]::new()

        # Load signatures from rules.json
        $moduleRoot = Split-Path $PSScriptRoot -Parent
        $rulesPath = Join-Path $moduleRoot "rules.json"
        if (-not (Test-Path $rulesPath)) {
            $rulesPath = Join-Path $PSScriptRoot "rules.json"
        }

        $rules = $null
        if (Test-Path $rulesPath) {
            try {
                $rules = Get-Content -Path $rulesPath -Raw | ConvertFrom-Json
                Write-ITAutoSecLog -Message "Loaded pluggable signatures config from: $rulesPath" -Level "Info" -EventId 1005 -LogPath $LogPath
            }
            catch {
                Write-ITAutoSecLog -Message "Failed to parse rules.json, falling back to default rules: $_" -Level "Warning" -EventId 1098 -LogPath $LogPath
            }
        }

        # Fallback hardcoded defaults if JSON fails to load
        if ($null -eq $rules) {
            $rules = [PSCustomObject]@{
                Rules = [PSCustomObject]@{
                    SecretKeywords = @("password", "passwd", "secret", "token", "apikey", "key", "connectionstring", "pwd", "credential", "auth")
                    UnsafeCommands = @("Invoke-Expression", "iex")
                    SslBypassStrings = @("ServerCertificateValidationCallback", "ServicePointManager")
                    CleartextSecureStringRegex = "ConvertTo-SecureString\s+.*-AsPlainText\s+-Force"
                    ExecutionPolicyBypassRegex = "-ExecutionPolicy\s+Bypass|-ep\s+bypass|-ExecutionPolicy\s+Unrestricted"
                }
            }
        }
    }

    process {
        # Determine target files
        $files = @()
        if (Test-Path -Path $Path -PathType Leaf) {
            $files += Get-Item -Path $Path
        }
        else {
            $files += Get-ChildItem -Path $Path -Filter "*.ps*" -Recurse:$Recurse -File
        }

        if ($files.Count -eq 0) {
            Write-ITAutoSecLog -Message "No files found to audit." -Level "Warning" -EventId 1006 -LogPath $LogPath
            return
        }

        # Runspace Pool for Multi-threaded parallel processing
        Write-ITAutoSecLog -Message "Initializing parallel runspace pool for $($files.Count) files..." -Level "Info" -EventId 1007 -LogPath $LogPath
        
        $sessionState = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
        $maxThreads = [System.Environment]::ProcessorCount
        if ($maxThreads -lt 1) { $maxThreads = 2 }
        
        $pool = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(1, $maxThreads, $sessionState, $Host)
        $pool.Open()

        $jobs = [System.Collections.Generic.List[PSCustomObject]]::new()

        # The multi-threaded worker block with de-obfuscation logic
        $workerScriptBlock = {
            param(
                [string]$FilePath,
                [PSCustomObject]$RuleMap,
                [double]$Threshold
            )

            # Mark Threshold as used to satisfy static analysis tools
            [void]$Threshold

            $localFindings = [System.Collections.Generic.List[PSCustomObject]]::new()

            # 1. Pure function for entropy calculation inside runspace
            function Get-LocalEntropy {
                param ([string]$InputString)
                if ([string]::IsNullOrEmpty($InputString) -or $InputString.Length -lt 2) { return 0.0 }
                $len = $InputString.Length
                $charCounts = @{}
                foreach ($char in $InputString.ToCharArray()) {
                    if (-not $charCounts.ContainsKey($char)) { $charCounts[$char] = 0 }
                    $charCounts[$char] = $charCounts[$char] + 1
                }
                $entropy = 0.0
                foreach ($count in $charCounts.Values) {
                    $p = $count / $len
                    $entropy -= $p * [Math]::Log($p, 2)
                }
                return [Math]::Round($entropy, 4)
            }

            # 2. Helper to fold concatenated string expressions, format operators, and common transforms
            function Get-FoldedValue {
                param($node)
                if ($null -eq $node) { return $null }

                if ($node -is [System.Management.Automation.Language.ConstantExpressionAst]) {
                    return $node.Value
                }

                if ($node -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                    return $node.Value
                }

                if ($node -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
                    return $node.Extent.Text.Trim('"')
                }

                if ($node -is [System.Management.Automation.Language.ArrayLiteralAst]) {
                    $items = @()
                    foreach ($el in $node.Elements) {
                        $value = Get-FoldedValue $el
                        if ($null -eq $value) { return $null }
                        $items += $value
                    }
                    return ,$items
                }

                if ($node -is [System.Management.Automation.Language.ConvertExpressionAst]) {
                    $inner = Get-FoldedValue $node.Child
                    $typeName = $null
                    if ($node.Type -and $node.Type.TypeName) {
                        $typeName = $node.Type.TypeName.FullName
                    }
                    if ($typeName -match '^(System\.Char|char)$') {
                        if ($inner -is [int]) { return [char]$inner }
                        if ($inner -is [string]) {
                            if ($inner.Length -eq 1) { return $inner }
                            if ($inner -match '^\d+$') { return [char][int]$inner }
                            if ($inner -match '^0x[0-9A-Fa-f]+$') { return [char][int]$inner }
                        }
                    }
                    if ($typeName -match '^(System\.Char\[\]|char\[\])$') {
                        if ($inner -is [System.Array]) {
                            return ($inner | ForEach-Object { [char][int]$_ })
                        }
                        if ($inner -is [string]) {
                            return $inner.ToCharArray()
                        }
                    }
                    return $null
                }

                if ($node -is [System.Management.Automation.Language.TypeExpressionAst]) {
                    $typeName = $node.TypeName.FullName
                    $inner = $null
                    foreach ($child in $node.Children) {
                        if ($child -isnot [System.Management.Automation.Language.TypeNameAst]) {
                            $inner = Get-FoldedValue $child
                            break
                        }
                    }
                    if ($typeName -match '^(System\.Char|char)$') {
                        if ($inner -is [int]) { return [char]$inner }
                        if ($inner -is [string]) {
                            if ($inner.Length -eq 1) { return $inner }
                            if ($inner -match '^\d+$') { return [char][int]$inner }
                            if ($inner -match '^0x[0-9A-Fa-f]+$') { return [char][int]$inner }
                        }
                    }
                    if ($typeName -match '^(System\.Char\[\]|char\[\])$') {
                        if ($inner -is [System.Array]) {
                            return ($inner | ForEach-Object { [char][int]$_ })
                        }
                        if ($inner -is [string]) {
                            return $inner.ToCharArray()
                        }
                    }
                    return $null
                }

                if ($node -is [System.Management.Automation.Language.CommandExpressionAst]) {
                    return Get-FoldedValue $node.Expression
                }

                if ($node -is [System.Management.Automation.Language.ParenExpressionAst]) {
                    if ($node.Pipeline -and $node.Pipeline.PipelineElements.Count -gt 0) {
                        return Get-FoldedValue $node.Pipeline.PipelineElements[0]
                    }
                    return $null
                }

                if ($node -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) {
                    $target = Get-FoldedValue $node.Expression
                    if ($null -eq $target) { return $null }

                    $memberName = $node.Member.Extent.Text.Trim()
                    $argList = @()
                    foreach ($a in $node.Arguments) {
                        $argList += Get-FoldedValue $a
                    }

                    try {
                        switch ($memberName) {
                            'Replace' {
                                if ($argList.Count -ge 2) {
                                    return ($target -replace [regex]::Escape([string]$argList[0]), [string]$argList[1])
                                }
                            }
                            'Substring' {
                                if ($argList.Count -eq 1) { return [string]$target.Substring([int]$argList[0]) }
                                if ($argList.Count -ge 2) { return [string]$target.Substring([int]$argList[0], [int]$argList[1]) }
                            }
                            'ToUpper' {
                                return [string]$target.ToUpperInvariant()
                            }
                            'ToLower' {
                                return [string]$target.ToLowerInvariant()
                            }
                            'Trim' {
                                if ($argList.Count -eq 0) { return [string]$target.Trim() }
                                return [string]$target.Trim([char[]][string]$argList[0])
                            }
                            'TrimStart' {
                                if ($argList.Count -eq 0) { return [string]$target.TrimStart() }
                                return [string]$target.TrimStart([char[]][string]$argList[0])
                            }
                            'TrimEnd' {
                                if ($argList.Count -eq 0) { return [string]$target.TrimEnd() }
                                return [string]$target.TrimEnd([char[]][string]$argList[0])
                            }
                            'Split' {
                                if ($argList.Count -ge 1) {
                                    return [string[]]$target.Split([string]$argList[0])
                                }
                            }
                            default { return $null }
                        }
                    } catch { return $null }
                }

                if ($node -is [System.Management.Automation.Language.BinaryExpressionAst]) {
                    if ($node.Operator -eq 'Plus') {
                        $leftVal = Get-FoldedValue $node.Left
                        $rightVal = Get-FoldedValue $node.Right
                        if ($null -ne $leftVal -and $null -ne $rightVal) {
                            return [string]$leftVal + [string]$rightVal
                        }
                    }
                    elseif ($node.Operator -eq 'Format') {
                        $formatStr = Get-FoldedValue $node.Left
                        if ($null -ne $formatStr) {
                            $argsList = @()
                            if ($node.Right -is [System.Management.Automation.Language.ArrayLiteralAst]) {
                                foreach ($el in $node.Right.Elements) {
                                    $argsList += Get-FoldedValue $el
                                }
                            } else {
                                $argsList += Get-FoldedValue $node.Right
                            }
                            if ($argsList -contains $null) { return $null }
                            try {
                                return [string]$formatStr -f $argsList
                            } catch { return $null }
                        }
                    }
                    elseif ($node.Operator -eq 'Join') {
                        $leftVal = Get-FoldedValue $node.Left
                        $rightVal = Get-FoldedValue $node.Right
                        if ($leftVal -is [System.Array] -and $null -ne $rightVal) {
                            return ($leftVal -join [string]$rightVal)
                        }
                    }
                }

                return $null
            }

            function Get-FoldedString {
                param($node)
                $value = Get-FoldedValue $node
                if ($null -eq $value) { return $null }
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

            function Get-RulePatternMatch {
                param(
                    [string]$text,
                    [string[]]$patterns
                )
                if ([string]::IsNullOrWhiteSpace($text) -or -not $patterns) { return @() }

                $hits = @()
                foreach ($pattern in $patterns) {
                    if ([string]::IsNullOrWhiteSpace($pattern)) { continue }
                    if ($text -match [regex]::Escape($pattern)) {
                        $hits += $pattern
                    }
                }

                return $hits | Select-Object -Unique
            }

            function Add-SuspiciousPatternFinding {
                param(
                    [System.Management.Automation.Language.Ast]$node,
                    [string]$sourceFile
                )
                $text = $node.Extent.Text
                $matchedPatterns = Get-RulePatternMatch -text $text -patterns $RuleMap.SuspiciousPatterns
                foreach ($pattern in $matchedPatterns) {
                    $localFindings.Add([PSCustomObject]@{
                        File    = $sourceFile
                        Line    = $node.Extent.StartLineNumber
                        Type    = "SuspiciousPattern"
                        Risk    = "Medium"
                        Snippet = $text
                        Details = "Suspicious script pattern '$pattern' found in AST node."
                    })
                }
            }

            function Convert-HexStringToByteArray {
                param([string]$hexString)
                if ([string]::IsNullOrWhiteSpace($hexString)) { return $null }
                $clean = ($hexString -replace '\s+', '')
                if ($clean.Length -eq 0 -or ($clean.Length % 2) -ne 0) { return $null }
                try {
                    $bytes = New-Object byte[] ($clean.Length / 2)
                    for ($i = 0; $i -lt $bytes.Length; $i++) {
                        $bytes[$i] = [Convert]::ToByte($clean.Substring($i * 2, 2), 16)
                    }
                    return $bytes
                }
                catch {
                    return $null
                }
            }

            # 3. Recursive AST scanner function
            function Scan-AstNode {
                param(
                    [System.Management.Automation.Language.Ast]$astNode,
                    [string]$sourceFile,
                    [int]$depth = 0
                )

                if ($depth -gt 5) { return } # Prevent infinite loops

                # A. Find hardcoded variables matching secret rules
                $assignments = $astNode.FindAll({
                    param($node) $node -is [System.Management.Automation.Language.AssignmentStatementAst]
                }, $true)

                foreach ($assign in $assignments) {
                    if ($assign.Left -is [System.Management.Automation.Language.VariableExpressionAst]) {
                        $varName = $assign.Left.VariablePath.UserPath
                        
                        # Variable context validation
                        $secretIndicators = @($RuleMap.SecretKeywords + $RuleMap.SecretPatterns | Select-Object -Unique)
                        $isRiskVariable = $false
                        foreach ($keyword in $secretIndicators) {
                            if ($varName -like "*$keyword*") {
                                $isRiskVariable = $true
                                break
                            }
                        }

                        if ($isRiskVariable) {
                            $strings = $assign.Right.FindAll({
                                param($node) $node -is [System.Management.Automation.Language.StringConstantExpressionAst]
                            }, $true)

                            foreach ($str in $strings) {
                                $val = $str.Value
                                # Suppress false positives on certificate blocks
                                if ($val -match "----BEGIN" -or $val -match "----END") { continue }
                                
                                $entropy = Get-LocalEntropy -InputString $val
                                if ($entropy -ge $Threshold) {
                                    $localFindings.Add([PSCustomObject]@{
                                        File    = $sourceFile
                                        Line    = $str.Extent.StartLineNumber
                                        Type    = "HardcodedSecret"
                                        Risk    = "High"
                                        Snippet = $assign.Extent.Text
                                        Details = "Variable `$$varName` assigned high-entropy value ($entropy) matching secret rules."
                                    })
                                }
                            }
                        }
                    }
                }

                # B. Find command calls (CommandAst)
                $commands = $astNode.FindAll({
                    param($node) $node -is [System.Management.Automation.Language.CommandAst]
                }, $true)

                foreach ($cmd in $commands) {
                    $firstElement = $cmd.CommandElements[0]

                    # Check constant folding bypass attempts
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
                    # Flag dynamic invocation expression if it couldn't be folded
                    elseif ($firstElement -and $firstElement -isnot [System.Management.Automation.Language.StringConstantExpressionAst]) {
                        $localFindings.Add([PSCustomObject]@{
                            File    = $sourceFile
                            Line    = $cmd.Extent.StartLineNumber
                            Type    = "UnsafeExecution"
                            Risk    = "Medium"
                            Snippet = $cmd.Extent.Text
                            Details = "Dynamic command name expression '$($firstElement.Extent.Text)' detected. Bypasses standard static checks."
                        })
                    }
                    else {
                        # Standard command string check
                        $cmdName = $cmd.GetCommandName()
                        $cmdName = Get-CanonicalCommandName $cmdName
                        if ($cmdName -and ($cmdName -in $RuleMap.UnsafeCommands)) {
                            $localFindings.Add([PSCustomObject]@{
                                File    = $sourceFile
                                Line    = $cmd.Extent.StartLineNumber
                                Type    = "UnsafeExecution"
                                Risk    = "Medium"
                                Snippet = $cmd.Extent.Text
                                Details = "Use of unsafe command '$cmdName' detected in AST traversal."
                            })
                        }

                        # ConvertTo-SecureString check
                        if ($cmdName -eq "ConvertTo-SecureString") {
                            $cmdText = $cmd.Extent.Text
                            $secureStringWarning = $false

                            if ($RuleMap.CleartextSecureStringRegex -and $cmdText -match $RuleMap.CleartextSecureStringRegex) {
                                $secureStringWarning = $true
                            }
                            elseif ($cmdText -match "-AsPlainText" -and $cmdText -match "-Force") {
                                $secureStringWarning = $true
                            }

                            if ($secureStringWarning) {
                                $localFindings.Add([PSCustomObject]@{
                                    File    = $sourceFile
                                    Line    = $cmd.Extent.StartLineNumber
                                    Type    = "CleartextSecureString"
                                    Risk    = "Medium"
                                    Snippet = $cmdText
                                    Details = "Converting password to SecureString using cleartext -AsPlainText -Force."
                                })
                            }
                        }
                    }
                }

                # C. Find command expression invocations (CommandExpressionAst - e.g. & $var)
                $cmdExprs = $astNode.FindAll({
                    param($node) $node -is [System.Management.Automation.Language.CommandExpressionAst]
                }, $true)

                foreach ($ce in $cmdExprs) {
                    if ($ce.InvocationOperator -eq "Ampersand" -or $ce.InvocationOperator -eq "Dot") {
                        $foldedCeName = Get-FoldedString $ce.Expression
                        if ($foldedCeName -and ($foldedCeName -in $RuleMap.UnsafeCommands)) {
                            $localFindings.Add([PSCustomObject]@{
                                File    = $sourceFile
                                Line    = $ce.Extent.StartLineNumber
                                Type    = "UnsafeExecution"
                                Risk    = "High"
                                Snippet = $ce.Extent.Text
                                Details = "Obfuscated call to unsafe command '$foldedCeName' resolved via constant folding."
                            })
                        } else {
                            $localFindings.Add([PSCustomObject]@{
                                File    = $sourceFile
                                Line    = $ce.Extent.StartLineNumber
                                Type    = "UnsafeExecution"
                                Risk    = "Medium"
                                Snippet = $ce.Extent.Text
                                Details = "Dynamic execution operator '$($ce.InvocationOperator)' invoking an expression."
                            })
                        }
                    }
                }

                # D. SSL/TLS validation bypasses
                $sslNodes = $astNode.FindAll({
                    param($node)
                    $node -is [System.Management.Automation.Language.MemberExpressionAst] -or
                    $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -or
                    $node -is [System.Management.Automation.Language.CommandAst]
                }, $true)

                foreach ($node in $sslNodes) {
                    $text = $node.Extent.Text
                    foreach ($pattern in $RuleMap.SslBypassStrings) {
                        if ($text -like "*$pattern*") {
                            $localFindings.Add([PSCustomObject]@{
                                File    = $sourceFile
                                Line    = $node.Extent.StartLineNumber
                                Type    = "DisabledSSLValidation"
                                Risk    = "High"
                                Snippet = $text
                                Details = "SSL/TLS validation override pattern '$pattern' found in AST node."
                            })
                            break
                        }
                    }
                }

                # E. Suspicious pattern detection
                $suspiciousNodes = $astNode.FindAll({
                    param($node)
                    $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -or
                    $node -is [System.Management.Automation.Language.CommandAst] -or
                    $node -is [System.Management.Automation.Language.MemberExpressionAst] -or
                    $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst]
                }, $true)

                foreach ($node in $suspiciousNodes) {
                    Add-SuspiciousPatternFinding -node $node -sourceFile $sourceFile
                }

                # F. Encoded payload unpacking (Base64 and hex recursive AST scan)
                $encodedInvocations = $astNode.FindAll({
                    param($node)
                    $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
                    ($node.Member.Extent.Text -eq "FromBase64String" -or $node.Member.Extent.Text -eq "FromHexString")
                }, $true)

                foreach ($invoke in $encodedInvocations) {
                    if ($invoke.Arguments.Count -gt 0) {
                        $encodedText = Get-FoldedString -node $invoke.Arguments[0]
                        if ($encodedText) {
                            try {
                                if ($invoke.Member.Extent.Text -eq "FromBase64String") {
                                    $bytes = [System.Convert]::FromBase64String($encodedText)
                                }
                                else {
                                    $bytes = Convert-HexStringToByteArray -hexString $encodedText
                                    if ($null -eq $bytes) { throw "Invalid hex payload" }
                                }

                                $decodedCode = [System.Text.Encoding]::UTF8.GetString($bytes)
                                
                                # Parse nested payload
                                $nestedErrors = $null
                                $nestedTokens = $null
                                $nestedAst = [System.Management.Automation.Language.Parser]::ParseInput($decodedCode, [ref]$nestedTokens, [ref]$nestedErrors)
                                
                                # Scan recursively
                                $tag = if ($invoke.Member.Extent.Text -eq "FromBase64String") { "Decoded Base64" } else { "Decoded Hex" }
                                Scan-AstNode -astNode $nestedAst -sourceFile "$sourceFile [$tag]" -depth ($depth + 1)
                            }
                            catch {
                                Write-Verbose ("Failed to decode/parse nested encoded payload in {0}: {1}" -f $sourceFile, $_)
                            }
                        }
                    }
                }
            }

            try {
                $errors = $null
                $tokens = $null
                $ast = [System.Management.Automation.Language.Parser]::ParseFile($FilePath, [ref]$tokens, [ref]$errors)

                # Initialize recursive scanning
                Scan-AstNode -astNode $ast -sourceFile $FilePath -depth 0

                # Fallback: Text-based Execution Policy check on raw content
                $content = Get-Content -Path $FilePath -Raw
                if ($content -match $RuleMap.ExecutionPolicyBypassRegex) {
                    $localFindings.Add([PSCustomObject]@{
                        File    = $FilePath
                        Line    = 0
                        Type    = "ExecutionPolicyBypass"
                        Risk    = "Low"
                        Snippet = $Matches[0]
                        Details = "PowerShell Execution Policy bypass parameter detected."
                    })
                }
            }
            catch {
                Write-Verbose ("Failed to parse or scan file {0}: {1}" -f $FilePath, $_)
            }

            return $localFindings
        }

        # Queue files into runspaces
        foreach ($file in $files) {
            # Check signatures if requested
            if ($IncludeUnsignedCheck) {
                try {
                    $sig = Get-AuthenticodeSignature -FilePath $file.FullName
                    if ($sig.Status -ne "Valid") {
                        $findings.Add([PSCustomObject]@{
                            File    = $file.FullName
                            Line    = 0
                            Type    = "UnsignedScript"
                            Risk    = "Low"
                            Snippet = "N/A"
                            Details = "Script status is '$($sig.Status)'. Running unsigned administrative scripts is a risk."
                        })
                    }
                }
                catch {
                    Write-Verbose ("Authenticode signature check failed for {0}: {1}" -f $($file.FullName), $_)
                }
            }

            $powershell = [PowerShell]::Create()
            $null = $powershell.AddScript($workerScriptBlock).AddArgument($file.FullName).AddArgument($rules.Rules).AddArgument($SecretEntropyThreshold)
            $powershell.RunspacePool = $pool
            $asyncResult = $powershell.BeginInvoke()
            
            $jobs.Add([PSCustomObject]@{
                PowerShell = $powershell
                Async      = $asyncResult
                File       = $file.FullName
            })
        }

        # Gather runspace results
        foreach ($job in $jobs) {
            try {
                $jobResults = $job.PowerShell.EndInvoke($job.Async)
                if ($jobResults) {
                    foreach ($res in $jobResults) {
                        # Remove duplicates on the same Line, File, and Type
                        $dup = $findings | Where-Object { $_.File -eq $res.File -and $_.Line -eq $res.Line -and $_.Type -eq $res.Type }
                        if (-not $dup) {
                            $findings.Add($res)
                        }
                    }
                }
            }
            catch {
                Write-Warning "Error harvesting findings for file $($job.File): $_"
            }
            finally {
                $job.PowerShell.Dispose()
            }
        }

        # Cleanup Runspace Pool
        $pool.Close()
        $pool.Dispose()
    }

    end {
        $count = $findings.Count
        Write-ITAutoSecLog -Message "Audit complete. Found $count security findings." -Level "Audit" -EventId 1003 -LogPath $LogPath
        
        # Output Reporting: Export to SARIF if parameter is provided
        if ($SarifPath) {
            try {
                Write-ITAutoSecLog -Message "Exporting static analysis results in SARIF format to: $SarifPath" -Level "Info" -EventId 1008 -LogPath $LogPath
                
                $resultsArray = [System.Collections.Generic.List[Object]]::new()
                foreach ($f in $findings) {
                    $level = switch ($f.Risk) {
                        "High"   { "error" }
                        "Medium" { "warning" }
                        "Low"    { "note" }
                        default  { "note" }
                    }
                    
                    # Normalize file paths for cross-platform SARIF compatibility
                    $normalUri = "file:///" + ($f.File -replace '\\', '/')
                    
                    $resultsArray.Add(@{
                        ruleId = $f.Type
                        level = $level
                        message = @{
                            text = $f.Details
                        }
                        locations = @(
                            @{
                                physicalLocation = @{
                                    artifactLocation = @{
                                        uri = $normalUri
                                    }
                                    region = @{
                                        startLine = $f.Line
                                        snippet = @{
                                            text = $f.Snippet
                                        }
                                    }
                                }
                            }
                        )
                    })
                }

                $sarifReport = @{
                    '$schema' = "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0-rtm.5.json"
                    version   = "2.1.0"
                    runs      = @(
                        @{
                            tool = @{
                                driver = @{
                                    name    = "ITAutoSec Static Analyzer"
                                    version = "2.1.0"
                                    rules   = @(
                                        @{ id = "HardcodedSecret"; shortDescription = @{ text = "Hardcoded Secret" } },
                                        @{ id = "UnsafeExecution"; shortDescription = @{ text = "Unsafe Command Execution (IEX)" } },
                                        @{ id = "DisabledSSLValidation"; shortDescription = @{ text = "Disabled TLS/SSL Validation" } },
                                        @{ id = "CleartextSecureString"; shortDescription = @{ text = "Plaintext SecureString Conversion" } },
                                        @{ id = "ExecutionPolicyBypass"; shortDescription = @{ text = "Execution Policy Override" } },
                                        @{ id = "SuspiciousPattern"; shortDescription = @{ text = "Suspicious Script Pattern" } },
                                        @{ id = "UnsignedScript"; shortDescription = @{ text = "Unsigned Script" } }
                                    )
                                }
                            }
                            results = $resultsArray
                        }
                    )
                }

                # Ensure output directory exists
                $sarifDir = Split-Path $SarifPath -Parent
                if ($sarifDir -and -not (Test-Path $sarifDir)) {
                    $null = New-Item -ItemType Directory -Path $sarifDir -Force
                }

                $sarifReport | ConvertTo-Json -Depth 10 | Out-File -FilePath $SarifPath -Encoding utf8 -Force
                Write-ITAutoSecLog -Message "SARIF report successfully written." -Level "Info" -EventId 1009 -LogPath $LogPath
            }
            catch {
                Write-ITAutoSecLog -Message "Failed to export SARIF report: $_" -Level "Error" -EventId 1097 -LogPath $LogPath
            }
        }

        return $findings
    }
}

 = '& (([char]73 + [char]101 + [char]120).ToUpper())  Write-Host \Test\'
=; =
=[System.Management.Automation.Language.Parser]::ParseInput(,[ref],[ref])
=.FindAll({param()  -is [System.Management.Automation.Language.CommandExpressionAst]}, True)
[0].Expression.GetType().FullName
[0].Expression | gm

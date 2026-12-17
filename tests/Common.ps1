# Shared helpers for the static and pattern tests. Dot-source from a Pester BeforeAll block.
# Windows PowerShell 5.1 compatible. Plain ASCII.

$script:RepoRoot = Split-Path -Parent $PSScriptRoot
$script:CollectorPath = Join-Path $script:RepoRoot 'src/Invoke-NemesIISAssessment.ps1'
$script:IocFeedPath = Join-Path $script:RepoRoot 'ioc/NemesIIS-IOCs.csv'

function Get-BuiltCollector([string]$ConfigName = 'example') {
    # v2.0: the joined collector as tools/Build-Release.ps1 would write it (detection + scan config + every reporting adapter).
    . (Join-Path $script:RepoRoot 'tools/CollectorBuild.ps1')
    return Get-NemesIISBuild -RepoRoot $script:RepoRoot -ConfigPath (Join-Path $script:RepoRoot "config/ScanConfig.$ConfigName.psd1")
}

function Get-ScriptAst([string]$Path) {
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    return [pscustomobject]@{ Ast = $ast; Tokens = $tokens; Errors = $errors }
}

function Get-RepoScript {
    # Every .ps1 and .psd1 that must parse and follow the encoding rules: src/, tools/, tests/ and config/.
    $dirs = @('src', 'tools', 'tests', 'config') | ForEach-Object { Join-Path $script:RepoRoot $_ } | Where-Object { Test-Path -LiteralPath $_ }
    return @($dirs | ForEach-Object { Get-ChildItem -LiteralPath $_ -File -Recurse | Where-Object { $_.Extension -in @('.ps1', '.psd1') } } | Where-Object { $_.FullName -notmatch '[\\/]fixtures[\\/]' })
}

function Get-VariableAssignmentValue($Ast, [string]$Name) {
    # Value of the first top-level-style assignment "$Name = <constant>" in the script. Evaluates only constants.
    $a = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
            $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
            $n.Left.VariablePath.UserPath -eq $Name }, $true)
    if (-not $a) { throw "Assignment `$$Name not found" }
    $expr = $a.Right.Expression
    if (-not $expr) { throw "Assignment `$$Name is not a simple expression" }
    return $expr.SafeGetValue()
}

function Get-FunctionDefinitionText($Ast, [string]$Name) {
    $f = $Ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
    if (-not $f) { throw "function $Name not found" }
    return $f.Extent.Text
}

function Get-NormalizedSha256([string]$Text) {
    # Same normalization as the collector: CRLF to LF, trimmed, UTF-8 bytes.
    $norm = ($Text -replace "`r`n", "`n").Trim()
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($norm)) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
}

function Get-CommandArgument([System.Management.Automation.Language.CommandAst]$Cmd) {
    # Splits a command into named parameters (name -> argument AST or $true) and positional arguments.
    $named = @{}; $positional = [System.Collections.Generic.List[object]]::new()
    $els = $Cmd.CommandElements
    for ($i = 1; $i -lt $els.Count; $i++) {
        $e = $els[$i]
        if ($e -is [System.Management.Automation.Language.CommandParameterAst]) {
            if ($e.Argument) { $named[$e.ParameterName.ToLowerInvariant()] = $e.Argument }
            elseif (($i + 1) -lt $els.Count -and $els[$i + 1] -isnot [System.Management.Automation.Language.CommandParameterAst] -and
                -not (Test-IsSwitchParameter $Cmd.GetCommandName() $e.ParameterName)) { $named[$e.ParameterName.ToLowerInvariant()] = $els[$i + 1]; $i++ }
            else { $named[$e.ParameterName.ToLowerInvariant()] = $true }
        } else { $positional.Add($e) }
    }
    return [pscustomobject]@{ Named = $named; Positional = $positional }
}

function Test-IsSwitchParameter([string]$Command, [string]$Parameter) {
    # Switches used with the write commands in this repository; they never take the next element as their value.
    $switches = @('force', 'notypeinformation', 'append', 'noclobber', 'passthru', 'recurse', 'whatif', 'confirm', 'includeinvocationheader', 'noprofile')
    return $switches -contains $Parameter.ToLowerInvariant()
}

function Get-ElementText($Element) {
    # Literal text of a bare word or string argument; '' for expressions.
    if ($Element -is [System.Management.Automation.Language.StringConstantExpressionAst]) { return $Element.Value }
    if ($Element -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) { return $Element.Value }
    return ''
}

function Get-ReferencedVariable($Element) {
    if ($null -eq $Element -or $Element -is [bool]) { return @() }
    return @($Element.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true) |
            ForEach-Object { $_.VariablePath.UserPath.ToLowerInvariant() } | Sort-Object -Unique)
}

function Get-EnclosingFunctionName($Node) {
    $p = $Node.Parent
    while ($p) { if ($p -is [System.Management.Automation.Language.FunctionDefinitionAst]) { return $p.Name }; $p = $p.Parent }
    return ''
}

# Read-only guard. Works on the PowerShell AST, so comments and regex strings that mention
# a command do not count. Returns a list of violations; an empty list is a pass.
# Windows PowerShell 5.1 compatible. Plain ASCII. Dot-source tests/Common.ps1 first.

$script:ForbiddenCommands = @(
    'Set-ItemProperty', 'New-ItemProperty', 'Remove-ItemProperty', 'Rename-ItemProperty', 'Clear-ItemProperty',
    'Set-Service', 'Stop-Service', 'Start-Service', 'Restart-Service', 'Suspend-Service', 'New-Service', 'Remove-Service',
    'Restart-Computer', 'Stop-Computer', 'Stop-WebSite', 'Start-WebSite', 'Stop-WebAppPool', 'Start-WebAppPool', 'Restart-WebAppPool',
    'Set-MpPreference', 'Add-MpPreference', 'Remove-MpPreference', 'Clear-EventLog', 'Limit-EventLog', 'Remove-EventLog', 'New-EventLog',
    'Unregister-ScheduledTask', 'Register-ScheduledTask', 'Set-ScheduledTask', 'Start-ScheduledTask', 'Stop-ScheduledTask',
    'Remove-Item', 'Move-Item', 'Rename-Item', 'Clear-Content', 'Clear-Item', 'Set-Acl', 'Set-ExecutionPolicy',
    'Invoke-Expression', 'Invoke-Command', 'Invoke-WmiMethod', 'Invoke-CimMethod', 'Set-WmiInstance', 'Set-CimInstance',
    'Remove-WmiObject', 'Remove-CimInstance', 'Start-Process', 'Stop-Process', 'Start-Job', 'Start-BitsTransfer',
    'Set-WebConfiguration', 'Set-WebConfigurationProperty', 'Add-WebConfiguration', 'Add-WebConfigurationProperty',
    'Clear-WebConfiguration', 'Remove-WebConfigurationProperty',
    'Install-WindowsFeature', 'Uninstall-WindowsFeature', 'Add-WindowsFeature', 'Remove-WindowsFeature',
    'Install-Module', 'Install-Package', 'Save-Module', 'Uninstall-Module', 'iex', 'icm', 'saps', 'start', 'kill', 'spps',
    'rm', 'del', 'erase', 'rd', 'rmdir', 'ri', 'mv', 'move', 'mi', 'ren', 'rni', 'sp', 'clc', 'cli'
)
$script:ChangingVerbs = @('Set', 'New', 'Add', 'Remove', 'Clear', 'Disable', 'Enable', 'Stop', 'Restart', 'Start', 'Install',
    'Uninstall', 'Register', 'Unregister', 'Reset', 'Update', 'Suspend', 'Resume', 'Rename', 'Move', 'Copy', 'Mount', 'Dismount',
    'Invoke', 'Grant', 'Revoke', 'Block', 'Unblock', 'Publish', 'Unpublish', 'Export', 'Out', 'Write', 'Send', 'Protect', 'Unprotect',
    'Lock', 'Unlock', 'Initialize', 'Format', 'Repair', 'Restore', 'Backup', 'Checkpoint', 'Approve', 'Deny', 'Edit', 'Merge',
    'Push', 'Pop', 'Save', 'Sync', 'Submit', 'Undo', 'Use', 'Close', 'Open', 'Connect', 'Disconnect', 'Limit', 'Optimize')
# Output and pipeline helpers with a changing verb that never write outside the console.
$script:HarmlessVerbCommands = @('Out-Null', 'Out-String', 'Out-Host', 'Write-Host', 'Write-Output', 'Write-Warning', 'Write-Verbose',
    'Write-Debug', 'Write-Error', 'Write-Information', 'Write-Progress', 'Select-Object', 'Sort-Object')
$script:KnownNative = @('wevtutil', 'auditpol', 'reg', 'sc', 'net', 'net1', 'netsh', 'schtasks', 'bcdedit', 'iisreset', 'appcmd',
    'certutil', 'curl', 'wget', 'bitsadmin', 'wmic', 'cmd', 'powershell', 'pwsh', 'takeown', 'icacls', 'cacls', 'fsutil', 'vssadmin',
    'wbadmin', 'shutdown', 'taskkill', 'msiexec', 'wusa', 'dism', 'sfc', 'mshta', 'rundll32', 'regsvr32', 'cscript', 'wscript',
    'robocopy', 'xcopy', 'copy', 'attrib', 'setx', 'w32tm', 'diskpart', 'format', 'cipher', 'sdelete')
$script:WriteCommands = @{
    # command = named parameters that carry the destination, and the positional index used when none is named
    'New-Item'         = @{ Named = @('path', 'literalpath'); Position = 0 }
    'Out-File'         = @{ Named = @('filepath', 'literalpath', 'path'); Position = 0 }
    'Set-Content'      = @{ Named = @('path', 'literalpath'); Position = 0 }
    'Add-Content'      = @{ Named = @('path', 'literalpath'); Position = 0 }
    'Export-Csv'       = @{ Named = @('path', 'literalpath'); Position = 0 }
    'Export-Clixml'    = @{ Named = @('path', 'literalpath'); Position = 0 }
    'Copy-Item'        = @{ Named = @('destination'); Position = 1 }
    'Start-Transcript' = @{ Named = @('path', 'literalpath', 'outputdirectory'); Position = 0 }
    'Compress-Archive' = @{ Named = @('destinationpath'); Position = 1 }
    'Tee-Object'       = @{ Named = @('filepath', 'literalpath'); Position = -1 }
}

function Get-ScopeName($Node) {
    $f = Get-EnclosingFunctionName $Node
    if ($f) { return $f.ToLowerInvariant() }
    return 'toplevel'
}

function Get-DestinationScope($Allow) {
    # (variable, scope) pairs where a variable holds an output-folder path: DestinationVariables plus FunctionSinks parameters.
    $pairs = [System.Collections.Generic.List[object]]::new()
    foreach ($k in $Allow.DestinationVariables.Keys) { $pairs.Add([pscustomobject]@{ Var = $k.ToLowerInvariant(); Scope = ([string]$Allow.DestinationVariables[$k]).ToLowerInvariant() }) }
    foreach ($k in $Allow.FunctionSinks.Keys) { $pairs.Add([pscustomobject]@{ Var = ([string]$Allow.FunctionSinks[$k].Parameter).ToLowerInvariant(); Scope = $k.ToLowerInvariant() }) }
    return , $pairs
}

function Test-VarAllowedIn([string]$Var, [string]$Scope, $Pairs) {
    foreach ($x in $Pairs) { if ($x.Var -eq $Var -and ($x.Scope -eq '*' -or $x.Scope -eq $Scope)) { return $true } }
    return $false
}

function Test-DestinationAllowed($Element, $Allow, $Pairs, [string]$Scope) {
    if ($null -eq $Element -or $Element -is [bool]) { return $false }
    foreach ($v in (Get-ReferencedVariable $Element)) { if (Test-VarAllowedIn $v $Scope $Pairs) { return $true } }
    $text = Get-ElementText $Element
    if ($text -and $Allow.RootLiteral -and $text.StartsWith($Allow.RootLiteral, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    return $false
}

function Get-NativeName([string]$Name) {
    if (!$Name) { return '' }
    $leaf = ($Name -split '[\\/]')[-1].ToLowerInvariant() -replace '\.(exe|com|bat|cmd)$', ''
    if ($script:KnownNative -contains $leaf -or $Name -match '(?i)\.(exe|com|bat|cmd)$') { return $leaf }
    return ''
}

function Invoke-ReadOnlyGuard {
    param([Parameter(Mandatory)]$Ast, [Parameter(Mandatory)]$Allow, [Parameter(Mandatory)]$Common)
    $violations = [System.Collections.Generic.List[string]]::new()
    $pairs = Get-DestinationScope $Allow
    $defined = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
    $allowedChanging = @($Common.AllowedChangingCommands)
    $dotNetFns = @($Allow.DotNetWriteFunctions)
    $commands = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))

    foreach ($c in $commands) {
        $name = $c.GetCommandName()
        $line = $c.Extent.StartLineNumber
        $scope = Get-ScopeName $c
        if (!$name) { $violations.Add("line ${line}: command name is not a literal ($($c.Extent.Text.Substring(0, [Math]::Min(80, $c.Extent.Text.Length))))"); continue }
        if ($defined -contains $name) { continue }

        # Native programs
        $native = Get-NativeName $name
        if ($native) {
            $first = ''; if ($c.CommandElements.Count -gt 1) { $first = (Get-ElementText $c.CommandElements[1]).ToLowerInvariant() }
            if (-not $Allow.AllowedNative.ContainsKey($native)) { $violations.Add("line ${line}: native program '$name' is not allow-listed"); continue }
            if (@($Allow.AllowedNative[$native]) -notcontains $first) { $violations.Add("line ${line}: '$name $first' is not an allowed read-only use"); continue }
            if ($native -eq 'wevtutil' -and @('epl', 'export-log') -contains $first) {
                $dest = $null; if ($c.CommandElements.Count -gt 3) { $dest = $c.CommandElements[3] }
                if (-not (Test-DestinationAllowed $dest $Allow $pairs $scope)) { $violations.Add("line ${line}: wevtutil export destination is not under the output folder") }
            }
            continue
        }

        if ($script:ForbiddenCommands -contains $name) { $violations.Add("line ${line}: forbidden command '$name'"); continue }

        # Network calls
        if (@('Invoke-RestMethod', 'Invoke-WebRequest', 'irm', 'iwr') -contains $name) {
            $a = Get-CommandArgument $c
            $uri = $null; if ($a.Named.ContainsKey('uri')) { $uri = $a.Named['uri'] } elseif ($a.Positional.Count) { $uri = $a.Positional[0] }
            if (-not (Test-UriAllowed $uri $c $Allow)) { $violations.Add("line ${line}: network call to a URI that is not allow-listed") }
            continue
        }

        $verb = ''; if ($name -match '^([A-Za-z]+)-') { $verb = $Matches[1] }
        if ($verb -and ($script:ChangingVerbs -contains $verb) -and ($allowedChanging -notcontains $name) -and ($script:HarmlessVerbCommands -notcontains $name)) {
            $violations.Add("line ${line}: command '$name' can change the system and is not allow-listed"); continue
        }

        if ($name -eq 'New-Object') {
            $t = $c.Extent.Text
            $netOk = $false; foreach ($o in @($Allow.AllowedNetworkObjects)) { if ($t -match ('(?i)\b' + [regex]::Escape($o) + '\b')) { $netOk = $true } }
            if (-not $netOk -and $t -match '(?i)Net\.WebClient|Net\.Http|Net\.Sockets\.|Net\.WebRequest|IO\.StreamWriter') {
                if ((Get-EnclosingFunctionName $c) -notin $dotNetFns) { $violations.Add("line ${line}: New-Object of a network or writer type that is not allow-listed") }
            }
            if ($t -match '(?i)IO\.FileStream' -and $t -match '(?i)FileAccess\]::(Write|ReadWrite)|FileMode\]::(Create|CreateNew|Append|Truncate|OpenOrCreate)') {
                if ((Get-EnclosingFunctionName $c) -notin $dotNetFns) { $violations.Add("line ${line}: file stream opened for writing outside an allow-listed function") }
            }
        }

        if ($script:WriteCommands.ContainsKey($name)) {
            $spec = $script:WriteCommands[$name]; $a = Get-CommandArgument $c; $dest = $null
            foreach ($n in $spec.Named) { if ($a.Named.ContainsKey($n)) { $dest = $a.Named[$n]; break } }
            if ($null -eq $dest -and $spec.Position -ge 0 -and $a.Positional.Count -gt $spec.Position) { $dest = $a.Positional[$spec.Position] }
            if (-not (Test-DestinationAllowed $dest $Allow $pairs $scope)) { $violations.Add("line ${line}: '$name' writes to a destination that is not under the output folder") }
        }
    }

    # Calls to the script's own writing functions must pass an output-folder path.
    foreach ($c in $commands) {
        $name = $c.GetCommandName()
        if ($name -and $Allow.FunctionSinks.ContainsKey($name)) {
            $a = Get-CommandArgument $c; $sink = $Allow.FunctionSinks[$name]; $idx = [int]$sink.Position
            $dest = $null
            if ($a.Named.ContainsKey(([string]$sink.Parameter).ToLowerInvariant())) { $dest = $a.Named[([string]$sink.Parameter).ToLowerInvariant()] }
            elseif ($a.Positional.Count -gt $idx) { $dest = $a.Positional[$idx] }
            if (-not (Test-DestinationAllowed $dest $Allow $pairs (Get-ScopeName $c))) { $violations.Add("line $($c.Extent.StartLineNumber): '$name' is called with a destination that is not under the output folder") }
        }
    }

    # Destination variables must be built from other destination variables (or be the root literal).
    $assigns = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true))
    foreach ($as in $assigns) {
        if ($as.Left -isnot [System.Management.Automation.Language.VariableExpressionAst]) { continue }
        $v = $as.Left.VariablePath.UserPath.ToLowerInvariant(); $scope = Get-ScopeName $as
        if (-not (Test-VarAllowedIn $v $scope $pairs)) { continue }
        $line = $as.Extent.StartLineNumber
        if ($v -eq 'root') {
            if ($Allow.RootExpression) {
                if ($as.Right.Extent.Text -ne $Allow.RootExpression) { $violations.Add("line ${line}: `$root must be assigned exactly $($Allow.RootExpression)") }
                continue
            }
            $val = $null; try { $val = $as.Right.Expression.SafeGetValue() } catch { $val = $null }
            if ($val -ne $Allow.RootLiteral) { $violations.Add("line ${line}: `$root must be the literal '$($Allow.RootLiteral)'") }
            continue
        }
        if (@($Allow.TrustedExpressions) -contains $as.Right.Extent.Text) { continue }
        $ok = $false
        foreach ($r in (Get-ReferencedVariable $as.Right)) { if (Test-VarAllowedIn $r $scope $pairs) { $ok = $true } }
        if (-not $ok) { $violations.Add("line ${line}: destination variable `$$v is assigned from something other than an output-folder path") }
    }
    # A loop variable with a destination name would bypass the assignment check.
    foreach ($fe in @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ForEachStatementAst] }, $true))) {
        if (Test-VarAllowedIn $fe.Variable.VariablePath.UserPath.ToLowerInvariant() (Get-ScopeName $fe) $pairs) {
            $head = ($fe.Extent.Text -split "`n")[0]; if ($head.Length -gt 60) { $head = $head.Substring(0, 60) }
            $violations.Add("line $($fe.Extent.StartLineNumber): destination variable `$$($fe.Variable.VariablePath.UserPath) used as a loop variable: $head")
        }
    }

    # .NET APIs that write, delete, start processes or reach the network.
    $members = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and
                $n.Expression -is [System.Management.Automation.Language.TypeExpressionAst] }, $true))
    foreach ($m in $members) {
        $type = $m.Expression.TypeName.FullName; $member = [string]$m.Member.Value; $line = $m.Extent.StartLineNumber
        $bad = $false
        if ($type -match '(?i)^(System\.)?IO\.(File|Directory)$' -and $member -match '(?i)^(Write|Append|Delete|Copy|Move|Replace|Create|Set|Encrypt|Decrypt)') { $bad = $true }
        if ($type -match '(?i)Compression\.(ZipFile|ZipFileExtensions)$' -and $member -match '(?i)^(Open|CreateFromDirectory|ExtractToDirectory|CreateEntryFromFile|ExtractToFile)$') { $bad = $true }
        if ($type -match '(?i)Microsoft\.Win32\.Registry') { $bad = $true }
        if ($type -match '(?i)Diagnostics\.Process$' -and $member -eq 'Start') { $bad = $true }
        if ($type -match '(?i)^(System\.)?Net\.' -and $type -notmatch '(?i)^(System\.)?Net\.(IPAddress|Sockets\.AddressFamily|Sockets\.SocketError)$' -and @($Allow.AllowedNetworkObjects) -notcontains ($type -replace '^System\.', '')) { $bad = $true }
        if ($member -eq 'new' -and $type -match '(?i)IO\.StreamWriter|IO\.FileStream') { $bad = $true }
        if ($bad -and ((Get-EnclosingFunctionName $m) -notin $dotNetFns)) { $violations.Add("line ${line}: [$type]::$member outside an allow-listed function") }
    }
    foreach ($as in $assigns) {
        if ($as.Left -isnot [System.Management.Automation.Language.MemberExpressionAst]) { continue }
        $member = [string]$as.Left.Member.Value
        if ($member -match '(?i)^(LastWriteTime|LastWriteTimeUtc|CreationTime|CreationTimeUtc|LastAccessTime|LastAccessTimeUtc|Attributes|IsReadOnly)$' -and
            ((Get-EnclosingFunctionName $as) -notin $dotNetFns)) {
            $violations.Add("line $($as.Extent.StartLineNumber): file property '$member' is set outside an allow-listed function")
        }
    }
    return , $violations
}

function Test-UriAllowed($UriElement, $Command, $Allow) {
    if ($null -eq $UriElement -or $UriElement -is [bool]) { return $false }
    $text = Get-ElementText $UriElement
    if ($UriElement -is [System.Management.Automation.Language.StringConstantExpressionAst]) { return ($Allow.NetworkUris -contains $text) }
    if ($UriElement -is [System.Management.Automation.Language.VariableExpressionAst]) {
        $vn = $UriElement.VariablePath.UserPath
        $p = $Command.Parent
        while ($p) {
            if ($p -is [System.Management.Automation.Language.ForEachStatementAst] -and $p.Variable.VariablePath.UserPath -eq $vn) {
                $consts = @($p.Condition.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true))
                $nonConst = @($p.Condition.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] -or $n -is [System.Management.Automation.Language.CommandAst] }, $true))
                if ($nonConst.Count -or -not $consts.Count) { return $false }
                foreach ($k in $consts) { if ($Allow.NetworkUris -notcontains $k.Value) { return $false } }
                return $true
            }
            $p = $p.Parent
        }
    }
    return $false
}

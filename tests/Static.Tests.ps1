# Static checks. Run under Windows PowerShell 5.1 in CI:
#   Invoke-Pester -Path tests -Output Detailed
# Pester 5. Plain ASCII, LF.

BeforeDiscovery {
    . (Join-Path $PSScriptRoot 'Common.ps1')
    $script:ScriptCases = @(Get-RepoScript | ForEach-Object { @{ Name = $_.FullName.Substring($script:RepoRoot.Length + 1); Path = $_.FullName } })
    $script:SrcCases = @(Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'src') -Filter '*.ps1' -File | ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } })
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'Common.ps1')
    . (Join-Path $PSScriptRoot 'ReadOnlyGuard.ps1')
    $script:Collector = Get-ScriptAst $script:CollectorPath
    $script:CollectorText = [IO.File]::ReadAllText($script:CollectorPath)
    $script:Allow = Import-PowerShellDataFile (Join-Path $PSScriptRoot 'readonly-allowlist.psd1')
}

Describe '1. Parse' {
    It '<Name> parses with zero errors' -TestCases $script:ScriptCases {
        $p = Get-ScriptAst $Path
        $msgs = @($p.Errors | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" })
        $msgs | Should -BeNullOrEmpty
    }
}

Describe '2. Encoding' {
    It '<Name> is ASCII only, LF only, no BOM' -TestCases $script:ScriptCases {
        $bytes = [IO.File]::ReadAllBytes($Path)
        if ($bytes.Length -ge 3) { ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeFalse -Because 'a BOM is not allowed' }
        $nonAscii = 0; $cr = 0
        foreach ($b in $bytes) { if ($b -gt 0x7E -or ($b -lt 0x20 -and $b -ne 0x09 -and $b -ne 0x0A -and $b -ne 0x0D)) { $nonAscii++ }; if ($b -eq 0x0D) { $cr++ } }
        $nonAscii | Should -Be 0 -Because 'only printable ASCII, tab and LF are allowed'
        $cr | Should -Be 0 -Because 'line endings must be LF'
    }
}

Describe '3. Version consistency' {
    BeforeAll {
        $script:Ver = Get-VariableAssignmentValue $script:Collector.Ast 'ScriptVersion'
        $script:Lines = $script:CollectorText -split "`n"
    }
    It 'ScriptVersion has the form major.minor' { $script:Ver | Should -Match '^\d+\.\d+$' }
    It 'ScriptName matches ScriptVersion' { Get-VariableAssignmentValue $script:Collector.Ast 'ScriptName' | Should -BeExactly "Invoke-NemesIISAssessment-v$($script:Ver).ps1" }
    It 'JSON Schema matches ScriptVersion' {
        $schemas = @([regex]::Matches($script:CollectorText, "Schema = '(NemesIIS-Assessment-v[0-9.]+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        $schemas | Should -Be @("NemesIIS-Assessment-v$($script:Ver)")
    }
    It 'Header first line names the collector version' { $script:Lines[1] | Should -Match ("collector v" + [regex]::Escape($script:Ver) + '\s*$') }
    It 'All three usage example lines use the current file name' {
        $examples = @($script:Lines | Where-Object { $_ -match '^\s*powershell\.exe .*Invoke-NemesIISAssessment-v' })
        $examples.Count | Should -Be 3
        foreach ($e in $examples) { $e | Should -Match ([regex]::Escape("Invoke-NemesIISAssessment-v$($script:Ver).ps1")) }
    }
    It 'Every Assessment file name in the script is the current one' {
        $names = @([regex]::Matches($script:CollectorText, 'Invoke-NemesIISAssessment-v[0-9.]+\.ps1') | ForEach-Object { $_.Value } | Sort-Object -Unique)
        $names | Should -Be @("Invoke-NemesIISAssessment-v$($script:Ver).ps1")
    }
    It 'IOC FeedVersion text names the current version' {
        $script:CollectorText | Should -Match ("FeedVersion = '[^']*to v" + [regex]::Escape($script:Ver) + '[;)\s]')
    }
    It 'Header has a notes block for the current version, after all earlier ones' {
        $blocks = @($script:Lines | Where-Object { $_ -match '^v(\d+\.\d+) \(' } | ForEach-Object { [version]([regex]::Match($_, '^v(\d+\.\d+)').Groups[1].Value) })
        $blocks.Count | Should -BeGreaterThan 0
        $blocks[-1] | Should -Be ([version]$script:Ver)
        ($blocks | Sort-Object) -join ',' | Should -Be ($blocks -join ',') -Because 'notes blocks are appended in version order'
    }
}

Describe '4. Stage count' {
    It 'stageCount equals the number of Step calls' {
        $steps = @($script:Collector.Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Step' }, $true))
        $script:CollectorText | Should -Match '\$stageCount = (\d+)'
        [int]([regex]::Match($script:CollectorText, '\$stageCount = (\d+)').Groups[1].Value) | Should -Be $steps.Count
    }
}

Describe '5. IOC feed integrity' {
    BeforeAll {
        $script:Embedded = Get-VariableAssignmentValue $script:Collector.Ast 'EmbeddedIocCsv'
        $script:Expected = Get-VariableAssignmentValue $script:Collector.Ast 'ExpectedEmbeddedIocSha256'
    }
    It 'Embedded feed hash equals ExpectedEmbeddedIocSha256' { Get-NormalizedSha256 $script:Embedded | Should -BeExactly $script:Expected }
    It 'ioc/NemesIIS-IOCs.csv equals the embedded feed' {
        Get-NormalizedSha256 ([IO.File]::ReadAllText($script:IocFeedPath)) | Should -BeExactly $script:Expected
    }
    It 'Every IOC row is a valid sha256, ip or domain' {
        $rows = @(($script:Embedded -replace "`r`n", "`n").Trim() -split "`n" | ConvertFrom-Csv)
        foreach ($r in $rows) {
            $t = ([string]$r.Type).Trim().ToLowerInvariant(); $v = ([string]$r.Value).Trim()
            $ok = switch ($t) { 'sha256' { $v -match '^[0-9a-fA-F]{64}$' } 'ip' { $tmp = $null; [Net.IPAddress]::TryParse($v, [ref]$tmp) } 'domain' { $v -match '^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$' } default { $false } }
            $ok | Should -BeTrue -Because "row '$($r.Type),$($r.Value)' must be valid"
        }
    }
}

Describe '6. Read-only guard' {
    It '<Name> makes no change outside its output folder' -TestCases $script:SrcCases {
        $Allow.ContainsKey($Name) | Should -BeTrue -Because "every script in src/ needs an entry in tests/readonly-allowlist.psd1"
        $entry = $Allow[$Name]
        # v2.0: the collector is checked as built (detection + example scan config + every reporting adapter), which is what runs.
        if ($Name -eq 'Invoke-NemesIISAssessment.ps1') { $ast = [System.Management.Automation.Language.Parser]::ParseInput((Get-BuiltCollector 'example'), [ref]$null, [ref]$null) }
        else { $ast = (Get-ScriptAst $Path).Ast }
        $v = Invoke-ReadOnlyGuard -Ast $ast -Allow $entry -Common $Allow.Common
        $known = @($entry.KnownExceptions)
        $new = @($v | Where-Object { $msg = $_; -not @($known | Where-Object { $msg.Contains($_) }).Count })
        $new | Should -BeNullOrEmpty
        foreach ($k in $known) { @($v | Where-Object { $_.Contains($k) }).Count | Should -Be 1 -Because "known exception '$k' must still match exactly once; remove it when fixed" }
    }
    It 'catches forbidden commands and writes outside the output folder (guard self-test)' {
        $bad = @'
$root = [string]$ScanConfig.OutputRoot
Set-ItemProperty -Path 'HKLM:\SOFTWARE\X' -Name Y -Value 1
Remove-Item -LiteralPath 'C:\inetpub\x.txt'
Stop-Service W3SVC
& wevtutil.exe cl Security
& auditpol.exe /set /subcategory:"Process Creation" /success:disable
& reg.exe add HKLM\SOFTWARE\X
Set-Content -LiteralPath 'C:\Windows\Temp\x.txt' -Value 1
Out-File -FilePath 'C:\inetpub\wwwroot\a.aspx'
Invoke-WebRequest -Uri 'https://example.invalid/x'
$targetDir = 'C:\Windows\Temp'
[IO.File]::WriteAllText('C:\x.txt', 'x')
Disable-ScheduledTask -TaskName X
Add-MpPreference -ExclusionPath C:\x
'@
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($bad, [ref]$null, [ref]$null)
        $v = Invoke-ReadOnlyGuard -Ast $ast -Allow $Allow['Invoke-NemesIISAssessment.ps1'] -Common $Allow.Common
        foreach ($line in 2..14) { @($v | Where-Object { $_ -like "line ${line}:*" }).Count | Should -BeGreaterThan 0 -Because "line $line of the self-test must be caught" }
    }
    It 'does not flag comments or strings that mention forbidden commands (guard self-test)' {
        $good = @'
$root = [string]$ScanConfig.OutputRoot
# Stop-Service and Remove-Item in a comment
$rx = 'Set-MpPreference|reg add|wevtutil cl'
Set-Content -LiteralPath (Join-Path $root 'a.txt') -Value $rx
'@
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($good, [ref]$null, [ref]$null)
        Invoke-ReadOnlyGuard -Ast $ast -Allow $Allow['Invoke-NemesIISAssessment.ps1'] -Common $Allow.Common | Should -BeNullOrEmpty
    }
}

Describe '6b. Build: detection + scan config + reporting adapters (v2.0)' {
    BeforeAll { . (Join-Path $script:RepoRoot 'tools/CollectorBuild.ps1') }
    It 'config/<Name> is a valid scan config and builds a script that parses, ASCII and LF only' -TestCases @(Get-ChildItem -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'config') -Filter '*.psd1' -File | ForEach-Object { @{ Name = $_.Name } }) {
        $cfg = Join-Path $script:RepoRoot "config/$Name"
        $adapters = @(Get-ReportingAdapterFile $script:RepoRoot | ForEach-Object { $_.BaseName })
        (Test-NemesIISScanConfig -Path $cfg -AdapterNames $adapters) -join "; " | Should -BeNullOrEmpty
        $built = Get-NemesIISBuild -RepoRoot $script:RepoRoot -ConfigPath $cfg
        $errs = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($built, [ref]$null, [ref]$errs)
        @($errs) | Should -BeNullOrEmpty
        $built | Should -Not -Match '[^\x09\x0A\x20-\x7E]'
        $built | Should -Match '(?m)^\$ScanConfig = @\{$'
        foreach ($a in $adapters) { $built | Should -Match ([regex]::Escape("`$ReportingAdapters['$a'] =")) }
    }
    It 'the example scan config uses no reporting adapter and has every known item commented out' {
        $c = Import-PowerShellDataFile (Join-Path $script:RepoRoot 'config/ScanConfig.example.psd1')
        $c.Reporting.Adapter | Should -Be 'None'
        @($c.KnownScheduledTasks).Count + @($c.KnownTransportAgents).Count + @($c.KnownScriptBlocks).Count | Should -Be 0
    }
    It 'Parameters accepted by the build match the collector param block' {
        $params = @($script:Collector.Ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath } | Where-Object { $_ -notin @('NoReporting', 'ConfigPath', 'Mode') })
        ($params | Sort-Object) -join ',' | Should -Be ((@($script:CollectorParameters) | Sort-Object) -join ',')
    }
    It 'a scan config with a bad output folder, adapter or parameter is refused' {
        $bad = Join-Path $TestDrive 'bad.psd1'
        [IO.File]::WriteAllText($bad, "@{`n Name = 'X'`n OutputRoot = 'C:\'`n Parameters = @{ Foo = 1 }`n Reporting = @{ Adapter = 'Nope' }`n}`n")
        $p = Test-NemesIISScanConfig -Path $bad -AdapterNames @('Syncro')
        $p.Count | Should -Be 3
    }
}

Describe '7. Secrets' {
    BeforeAll {
        $script:SecretPatterns = @(
            '-----BEGIN [A-Z ]*PRIVATE KEY-----',
            '(?i)(validation|decryption)Key\s*=\s*"[0-9A-F]{16,}',
            '(?i)\bpassword\s*[=:]\s*["''][^"''\s$]{4,}["'']',
            '(?i)\bapi_?key\s*[=:]\s*["''][A-Za-z0-9_\-]{12,}["'']',
            '(?i)\b(access_?)?token\s*[=:]\s*["''][A-Za-z0-9_\-\.]{12,}["'']',
            '\bgh[pousr]_[A-Za-z0-9]{36}\b',
            '\bAKIA[0-9A-Z]{16}\b',
            '\bxox[baprs]-[A-Za-z0-9-]{10,}'
        )
    }
    It 'no tracked text file contains a secret-shaped value' {
        $skip = '[\\/](\.git|dist|[^\\/]*Repo-Baseline)[\\/]'
        $files = @(Get-ChildItem -LiteralPath $script:RepoRoot -File -Recurse -Force | Where-Object { $_.FullName -notmatch $skip -and $_.Extension -match '^\.(ps1|psd1|psm1|md|csv|yml|yaml|json|txt|xml|config)$' })
        $hits = foreach ($f in $files) {
            $text = [IO.File]::ReadAllText($f.FullName)
            foreach ($p in $script:SecretPatterns) { foreach ($m in [regex]::Matches($text, $p)) { "$($f.FullName.Substring($script:RepoRoot.Length + 1)): pattern $p" } }
        }
        @($hits) | Should -BeNullOrEmpty
    }
}

Describe '8. PSScriptAnalyzer (only new warnings fail)' -Tag 'Analyzer' {
    BeforeAll {
        $script:Baseline = @{}
        $bp = Join-Path $PSScriptRoot 'PSScriptAnalyzer.baseline.csv'
        if (Test-Path -LiteralPath $bp) { foreach ($r in (Import-Csv -LiteralPath $bp)) { $script:Baseline["$($r.File)|$($r.Rule)"] = [int]$r.Count } }
    }
    It '<Name> has no analyzer findings beyond the committed baseline' -TestCases $script:ScriptCases {
        if (-not (Get-Module -ListAvailable PSScriptAnalyzer)) { Set-ItResult -Skipped -Because 'PSScriptAnalyzer is not installed'; return }
        $settings = Join-Path $script:RepoRoot 'PSScriptAnalyzerSettings.psd1'
        $rel = $Name -replace '\\', '/'
        $found = @(Invoke-ScriptAnalyzer -Path $Path -Settings $settings) | Group-Object RuleName
        $over = foreach ($g in $found) {
            $allowed = 0; if ($script:Baseline.ContainsKey("$rel|$($g.Name)")) { $allowed = $script:Baseline["$rel|$($g.Name)"] }
            if ($g.Count -gt $allowed) { "$($g.Name): $($g.Count) found, baseline $allowed (first: line $($g.Group[0].Line) $($g.Group[0].Message))" }
        }
        @($over) | Should -BeNullOrEmpty
    }
}

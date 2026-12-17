# Writes tests/PSScriptAnalyzer.baseline.csv: the count of existing PSScriptAnalyzer findings per file and rule.
# Run it under Windows PowerShell 5.1 with the pinned PSScriptAnalyzer version (see .github/workflows/ci.yml).
# Updating the baseline accepts the current findings, so only do it in a pull request that the maintainer approves, and say why.
# Plain ASCII, LF.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$settings = Join-Path $repo 'PSScriptAnalyzerSettings.psd1'
$rows = [System.Collections.Generic.List[object]]::new()
foreach ($dir in @('src', 'tools', 'tests')) {
    $full = Join-Path $repo $dir
    if (!(Test-Path -LiteralPath $full)) { continue }
    foreach ($f in @(Get-ChildItem -LiteralPath $full -Filter '*.ps1' -File -Recurse | Where-Object { $_.FullName -notmatch '[\\/]fixtures[\\/]' } | Sort-Object FullName)) {
        $rel = $f.FullName.Substring($repo.Length + 1) -replace '\\', '/'
        foreach ($g in @(Invoke-ScriptAnalyzer -Path $f.FullName -Settings $settings | Group-Object RuleName | Sort-Object Name)) {
            $rows.Add([pscustomobject]@{ File = $rel; Rule = $g.Name; Count = $g.Count })
        }
    }
}
$out = Join-Path $repo 'tests/PSScriptAnalyzer.baseline.csv'
$lines = @('"File","Rule","Count"') + @($rows | ForEach-Object { '"{0}","{1}","{2}"' -f $_.File, $_.Rule, $_.Count })
[IO.File]::WriteAllText($out, (($lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Write-Output "Wrote $out ($($rows.Count) file and rule pairs)"

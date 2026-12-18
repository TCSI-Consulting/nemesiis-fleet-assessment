# Builds the collector release file. It does not tag, publish or deploy anything.
#   powershell.exe -ExecutionPolicy Bypass -File tools\Build-Release.ps1 -ConfigPath config\ScanConfig.<Name>.psd1
# v2.0: joins src\Invoke-NemesIISAssessment.ps1 (detection), the scan config named by -ConfigPath and every reporting adapter in
# src\reporting\ into one file (tools\CollectorBuild.ps1).
# Output: dist\<config name>\Invoke-NemesIISAssessment-v<version>.ps1 and dist\<config name>\SHA256SUMS.txt. The maintainer then creates
# the tag collector-v<version> and the GitHub Release, after approval.
# Windows PowerShell 5.1 compatible. Plain ASCII, LF.
[CmdletBinding()]
param(
    # Scan config to embed (default: the public template).
    [string]$ConfigPath = '',
    # v2.2: build the copy for one run mode (sets the scan config's Mode); output goes to dist\<config name>-<mode>\.
    [ValidateSet('', 'Assessment', 'Monitor')][string]$Mode = '',
    # Allow a build from a branch other than main, or with uncommitted changes (for a test build only; never released).
    [switch]$AllowNonMain
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$src = Join-Path $repo 'src/Invoke-NemesIISAssessment.ps1'
if (!$ConfigPath) { $ConfigPath = Join-Path $repo 'config/ScanConfig.example.psd1' }
$ConfigPath = (Resolve-Path -LiteralPath $ConfigPath).Path
. (Join-Path $PSScriptRoot 'CollectorBuild.ps1')

function Fail([string]$msg) { Write-Error "Release refused: $msg" -ErrorAction Continue; exit 1 }

# 1. Clean working tree on main
Push-Location $repo
try {
    $dirty = @(& git status --porcelain)
    if ($LASTEXITCODE -ne 0) { Fail 'git status failed (is git installed and is this the repository?)' }
    if ($dirty.Count -and -not $AllowNonMain) { Fail "the working tree has uncommitted changes:`n$($dirty -join "`n")" }
    $branch = (& git rev-parse --abbrev-ref HEAD).Trim()
    if ($branch -ne 'main' -and -not $AllowNonMain) { Fail "HEAD is on '$branch', not main. Merge the approved pull request first." }
    $commit = (& git rev-parse HEAD).Trim()
} finally { Pop-Location }

# 2. Version strings
$text = [IO.File]::ReadAllText($src)
$lines = $text -split "`n"
$m = [regex]::Match($text, "(?m)^\`$ScriptVersion = '(\d+\.\d+)'")
if (!$m.Success) { Fail '$ScriptVersion not found' }
$ver = $m.Groups[1].Value
$name = "Invoke-NemesIISAssessment-v$ver.ps1"
$problems = [System.Collections.Generic.List[string]]::new()
if ($text -notmatch ("(?m)^\`$ScriptName = '" + [regex]::Escape($name) + "'")) { $problems.Add("`$ScriptName is not '$name'") }
$schemas = @([regex]::Matches($text, "Schema = '(NemesIIS-Assessment-v[0-9.]+)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
if (($schemas -join ',') -ne "NemesIIS-Assessment-v$ver") { $problems.Add("JSON Schema is '$($schemas -join ',')', expected 'NemesIIS-Assessment-v$ver'") }
if ($lines[1] -notmatch ('collector v' + [regex]::Escape($ver) + '\s*$')) { $problems.Add('header first line does not name the version') }
$names = @([regex]::Matches($text, 'Invoke-NemesIISAssessment-v[0-9.]+\.ps1') | ForEach-Object { $_.Value } | Sort-Object -Unique)
if (($names -join ',') -ne $name) { $problems.Add("file names in the script: $($names -join ', ')") }
if (@($lines | Where-Object { $_ -match '^\s*powershell\.exe .*' + [regex]::Escape($name) }).Count -ne 3) { $problems.Add('the three usage example lines do not all use the release name') }
if ($text -notmatch ("FeedVersion = '[^']*to v" + [regex]::Escape($ver) + '[;)\s]')) { $problems.Add('IOC FeedVersion text does not name this version') }
$blocks = @($lines | Where-Object { $_ -match '^v(\d+\.\d+) \(' } | ForEach-Object { [regex]::Match($_, '^v(\d+\.\d+)').Groups[1].Value })
if (!$blocks.Count -or $blocks[-1] -ne $ver) { $problems.Add("the last header notes block is not 'v$ver (<date>; ...)'") }
if ($problems.Count) { Fail ("version strings disagree:`n - " + ($problems -join "`n - ")) }

# 3. Join detection, scan config and reporting adapters
$cfgName = [string](Import-PowerShellDataFile -LiteralPath $ConfigPath)['Name']
if ($cfgName -notmatch '^[A-Za-z0-9_-]+$') { Fail "scan config Name '$cfgName' must be letters, digits, '-' or '_' (it names the dist folder)" }
try { $built = Get-NemesIISBuild -RepoRoot $repo -ConfigPath $ConfigPath -Mode $Mode } catch { Fail $_.Exception.Message }
$perr = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($built, [ref]$null, [ref]$perr)
if (@($perr).Count) { Fail ("the joined script does not parse:`n" + (@($perr | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join "`n")) }
$distName = if ($Mode) { "$cfgName-$Mode" } else { $cfgName }
$outDir = Join-Path (Join-Path $repo 'dist') $distName
if (!(Test-Path -LiteralPath $outDir)) { New-Item -ItemType Directory -Path $outDir | Out-Null }
$out = Join-Path $outDir $name
[IO.File]::WriteAllText($out, $built, (New-Object System.Text.UTF8Encoding($false)))
$h2 = (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLowerInvariant()

# 4. Hash file (LF, no BOM)
[IO.File]::WriteAllText((Join-Path $outDir 'SHA256SUMS.txt'), "$h2  $name`n", (New-Object System.Text.UTF8Encoding($false)))

Write-Output "Built $out (scan config $cfgName from $(Split-Path $ConfigPath -Leaf)$(if ($Mode) { ", mode $Mode" }))"
Write-Output "SHA-256 $h2"
Write-Output "Commit  $commit"
Write-Output "Next (maintainer, after approval): git tag -a collector-v$ver -m '<approval note>' $commit; git push origin collector-v$ver; create the GitHub Release with dist\$distName\$name and dist\$distName\SHA256SUMS.txt."

# Compares two collector JSON reports from the same server, for example a v1.17 run and a v2.0 run, and says field by field
# whether the results agree. Read-only: it reads the two files and prints to the console; it writes nothing.
#   powershell.exe -ExecutionPolicy Bypass -File tools\Compare-NemesIISReport.ps1 -Before <v1.17 json> -After <v2.0 json>
# Identity fields (schema, version, script name and hash, paths, collection time) are expected to differ and are not compared.
# The later run can see new log lines: findings and requests dated after the earlier run's CollectedUtc are listed as new
# activity, not as a difference. Both reports list at most 100 findings, so a server with more is compared on those listed.
# Windows PowerShell 5.1 compatible. Plain ASCII, LF.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Before,
    [Parameter(Mandatory)][string]$After
)
$ErrorActionPreference = 'Stop'
$a = Get-Content -LiteralPath $Before -Raw | ConvertFrom-Json
$b = Get-Content -LiteralPath $After -Raw | ConvertFrom-Json
function ToUtc($v) {
    # Windows PowerShell 5.1 keeps JSON times as text; PowerShell 7 turns them into dates. Both become a UTC DateTime here.
    if ($null -eq $v -or [string]$v -eq '') { return $null }
    if ($v -is [datetime]) { return $v.ToUniversalTime() }
    return [datetime]::Parse([string]$v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')
}
$cut = ToUtc $a.CollectedUtc
$rows = [System.Collections.Generic.List[object]]::new()
function J($v) { if ($null -eq $v) { return '' }; return ($v | ConvertTo-Json -Depth 6 -Compress) }
function Row([string]$field, $x, $y, [string]$note = '') {
    $jx = J $x; $jy = J $y
    $res = if ($jx -eq $jy) { 'Same' } elseif ($note) { $note } else { 'DIFFERS' }
    $rows.Add([pscustomobject]@{ Field = $field; Result = $res; Before = $jx; After = $jy })
}
function Older($items) { return @($items | Where-Object { $null -eq (ToUtc $_.TimeUtc) -or (ToUtc $_.TimeUtc) -le $cut }) }
function Newer($items) { return @($items | Where-Object { $null -ne (ToUtc $_.TimeUtc) -and (ToUtc $_.TimeUtc) -gt $cut }) }

if ($a.Computer -ne $b.Computer) { Write-Warning "Different servers: $($a.Computer) and $($b.Computer)" }
Write-Output "Before: $($a.Script) $($a.Schema) collected $($a.CollectedUtc)"
Write-Output "After:  $($b.Script) $($b.Schema) collected $($b.CollectedUtc)"
Write-Output ''

$grew = 'Changed (later run; check whether new log lines explain it)'
Row 'Classification' $a.Classification $b.Classification
Row 'ClassificationReasons' @($a.ClassificationReasons) @($b.ClassificationReasons) $grew
Row 'FindingCountsByTier' $a.FindingCountsByTier $b.FindingCountsByTier $grew
Row 'FindingCountsBySource' $a.FindingCountsBySource $b.FindingCountsBySource $grew
Row 'AttemptsBeforeFixActivation' $a.AttemptsBeforeFixActivation $b.AttemptsBeforeFixActivation
$key = { "$($_.Tier)|$($_.Rule)|$($_.Source)|$(if (ToUtc $_.TimeUtc) { (ToUtc $_.TimeUtc).ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture) })|$($_.Detail)" }
$fa = @(Older $a.Findings | ForEach-Object $key | Sort-Object); $fb = @(Older $b.Findings | ForEach-Object $key | Sort-Object)
$nf = @(Newer $b.Findings)
# The JSON lists at most 100 findings, most severe first. A newer finding of a higher tier can push older entries off the end of
# the later list, so a later list that is a strict subset of the earlier one is explained by the cap when newer findings exist.
$capNote = ''
$listMax = [int]$b.FindingsListedMax; if ($listMax -le 0) { $listMax = 100 }
if ($nf.Count -and @($b.Findings).Count -ge $listMax -and $fb.Count -lt $fa.Count -and @($fb | Where-Object { $fa -notcontains $_ }).Count -eq 0) {
    $capNote = "Changed (list cap: $($fa.Count - $fb.Count) older entr$(if ($fa.Count - $fb.Count -eq 1) { 'y' } else { 'ies' }) pushed off by newer findings; the rest identical)"
}
Row 'Findings dated up to the earlier run (tier, rule, source, time, detail)' $fa $fb $capNote
$rows.Add([pscustomobject]@{ Field = 'Findings dated after the earlier run'; Result = "$($nf.Count) new activity (information)"; Before = ''; After = (J @($nf | ForEach-Object $key)) })
Row 'IISRequests.BeforeFixActivation' $a.IISRequests.BeforeFixActivation $b.IISRequests.BeforeFixActivation
Row 'IISRequests.FirstUtc' $a.IISRequests.FirstUtc $b.IISRequests.FirstUtc
Row 'IISRequests.Count' $a.IISRequests.Count $b.IISRequests.Count $grew
Row 'IISRequests.LastUtc' $a.IISRequests.LastUtc $b.IISRequests.LastUtc $grew
Row 'IISRequests.StatusCounts' $a.IISRequests.StatusCounts $b.IISRequests.StatusCounts $grew
Row 'IISRequests.SourceIPs' @($a.IISRequests.SourceIPs | Sort-Object) @($b.IISRequests.SourceIPs | Sort-Object) $grew
Row 'CVE2026105519' $a.CVE2026105519 $b.CVE2026105519 $grew
Row 'Iis2BleedPattern' $a.Iis2BleedPattern $b.Iis2BleedPattern $grew
Row 'LowTierRequests.Count' $a.LowTierRequests.Count $b.LowTierRequests.Count $grew
Row 'HttpErr.Matches' $a.HttpErr.Matches $b.HttpErr.Matches $grew
foreach ($p in @('DotNetStatus', 'DotNetFileBuild', 'DotNetActiveSinceUtc', 'OobStatus', 'RunningBuild', 'OobRequiredBuild', 'LastBootUtc')) { Row "Patch.$p" $a.Patch.$p $b.Patch.$p }
Row 'Iis2Bleed.Status' $a.Iis2Bleed.Status $b.Iis2Bleed.Status
Row 'ProcessTelemetry.State' $a.ProcessTelemetry.State $b.ProcessTelemetry.State
Row 'Advisories' @($a.Advisories) @($b.Advisories)
Row 'Gaps' @($a.Gaps) @($b.Gaps) $grew
Row 'ExposedSites' @($a.ExposedSites) @($b.ExposedSites)
Row 'Roles.Summary' $a.Roles.Summary $b.Roles.Summary
Row 'IOCFeed.Status / rows' "$($a.IOCFeed.Status)/$($a.IOCFeed.RowsLoaded)" "$($b.IOCFeed.Status)/$($b.IOCFeed.RowsLoaded)"
$pa = if ($null -ne $a.AlertPlan) { $a.AlertPlan } else { $a.SyncroAlertPlan }
$pb = if ($null -ne $b.AlertPlan) { $b.AlertPlan } else { $b.SyncroAlertPlan }
Row 'Alert plan (SyncroAlertPlan in v1.x, AlertPlan in v2.0)' @($pa) @($pb)
Row 'CompilationLanguage' $a.CompilationLanguage $b.CompilationLanguage
Row 'Exchange agents (name, known)' @($a.ExchangeTransportAgents | ForEach-Object { "$($_.Name)|$($_.Known)" }) @($b.ExchangeTransportAgents | ForEach-Object { "$($_.Name)|$($_.Known)" })

$rows | Format-Table -AutoSize -Wrap Field, Result, Before, After | Out-String -Width 400
$bad = @($rows | Where-Object { $_.Result -eq 'DIFFERS' })
$chg = @($rows | Where-Object { $_.Result -like 'Changed*' })
Write-Output ("Summary: {0} fields compared, {1} DIFFER, {2} changed in a way a later run can explain, the rest the same." -f $rows.Count, $bad.Count, $chg.Count)
if ($bad.Count) { Write-Output ('DIFFER: ' + (@($bad | ForEach-Object Field) -join '; ')) }

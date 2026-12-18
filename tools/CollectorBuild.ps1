# Shared build functions for the collector (v2.0): joins detection, one scan config and the reporting adapters into one
# script. Dot-sourced by tools/Build-Release.ps1 and by the tests. It writes nothing itself.
# Windows PowerShell 5.1 compatible. Plain ASCII, LF.

$script:CollectorSource = 'src/Invoke-NemesIISAssessment.ps1'
$script:CollectorParameters = @('ReviewStartUtc', 'ReviewEndUtc', 'MaxReviewDays', 'FocusStartUtc', 'FocusEndUtc', 'FocusPadBeforeMinutes',
    'FocusPadAfterMinutes', 'MaxFocusWindows', 'EvidenceMode', 'MaxFullChannelMB', 'MinFreeSpaceGB', 'MaxIisLogFiles', 'MaxIisHits',
    'CrashWindowSeconds', 'OutboundScanMinAddresses', 'MaxEventsPerQuery', 'IocCsvPath')

function Test-NemesIISScanConfig {
    # Returns a list of problems with a scan config file; an empty list is a pass.
    param([Parameter(Mandatory)][string]$Path, [string[]]$AdapterNames = @())
    $problems = [System.Collections.Generic.List[string]]::new()
    $text = [IO.File]::ReadAllText($Path)
    foreach ($ch in $text.ToCharArray()) { if ([int]$ch -gt 0x7E -or ([int]$ch -lt 0x20 -and [int]$ch -ne 9 -and [int]$ch -ne 10)) { $problems.Add('the file must be plain ASCII with LF line endings'); break } }
    if (@($text -split "`n" | Where-Object { $_ -match '^@\{\s*$' }).Count -ne 1) { $problems.Add("the table must open with '@{' alone on one line (the build puts '`$ScanConfig = ' in front of it)") }
    try { $c = Import-PowerShellDataFile -LiteralPath $Path } catch { $problems.Add("not a data-only .psd1: $($_.Exception.Message)"); return , $problems }
    if (-not [string]$c['Name']) { $problems.Add('Name is missing') }
    $root = [string]$c['OutputRoot']
    if ($root -notmatch '^(?i)[A-Z]:\\[^\\]+' -or $root -match '[*?"<>|]') { $problems.Add("OutputRoot '$root' is not a full local folder path below a drive root") }
    $p = $c['Parameters']
    if ($p) { foreach ($k in $p.Keys) { if ($script:CollectorParameters -notcontains $k) { $problems.Add("Parameters.$k is not a collector parameter") } } }
    if ($p -and $p['EvidenceMode'] -and @('Auto', 'Always', 'Never') -notcontains $p['EvidenceMode']) { $problems.Add('Parameters.EvidenceMode must be Auto, Always or Never') }
    $r = $c['Reporting']; $adapter = 'None'; if ($r -and $r['Adapter']) { $adapter = [string]$r['Adapter'] }
    if ($adapter -ne 'None' -and $AdapterNames -notcontains $adapter) { $problems.Add("Reporting.Adapter '$adapter' is not one of: None, $($AdapterNames -join ', ')") }
    if ($r -and $r['Syncro']) {
        $s = $r['Syncro']
        if ($s['EmailMode'] -and @('Applicable', 'All', 'AlertsOnly', 'None') -notcontains $s['EmailMode']) { $problems.Add('Reporting.Syncro.EmailMode must be Applicable, All, AlertsOnly or None') }
        if ($s['UploadMode'] -and @('Applicable', 'All', 'AlertsOnly', 'None') -notcontains $s['UploadMode']) { $problems.Add('Reporting.Syncro.UploadMode must be Applicable, All, AlertsOnly or None') }
    }
    # v2.2: run mode and per-mode settings.
    if ($c['Mode'] -and @('Assessment', 'Monitor') -notcontains $c['Mode']) { $problems.Add('Mode must be Assessment or Monitor') }
    $modes = $c['Modes']
    if ($modes) {
        foreach ($mk in $modes.Keys) {
            if (@('Assessment', 'Monitor') -notcontains $mk) { $problems.Add("Modes.$mk is not a mode (Assessment or Monitor)"); continue }
            $m = $modes[$mk]
            foreach ($k in @($m.Keys)) { if (@('Parameters', 'Alerts', 'Reporting') -notcontains $k) { $problems.Add("Modes.$mk.$k is not a mode setting (Parameters, Alerts or Reporting)") } }
            if ($m['Parameters']) { foreach ($k in $m['Parameters'].Keys) { if ($script:CollectorParameters -notcontains $k) { $problems.Add("Modes.$mk.Parameters.$k is not a collector parameter") } } }
            $ms = if ($m['Reporting']) { $m['Reporting']['Syncro'] } else { $null }
            if ($ms) {
                if ($ms['EmailMode'] -and @('Applicable', 'All', 'AlertsOnly', 'None') -notcontains $ms['EmailMode']) { $problems.Add("Modes.$mk.Reporting.Syncro.EmailMode must be Applicable, All, AlertsOnly or None") }
                if ($ms['UploadMode'] -and @('Applicable', 'All', 'AlertsOnly', 'None') -notcontains $ms['UploadMode']) { $problems.Add("Modes.$mk.Reporting.Syncro.UploadMode must be Applicable, All, AlertsOnly or None") }
            }
        }
    }
    foreach ($t in @($c['KnownScheduledTasks'])) { if ($t -and (-not $t['TaskPath'] -or -not $t['TaskName'] -or -not $t['Action'] -or -not $t['Note'])) { $problems.Add('every KnownScheduledTasks entry needs TaskPath, TaskName, Action and Note') } }
    foreach ($t in @($c['KnownTransportAgents'])) { if ($t -and (-not $t['Name'] -or -not $t['PathLike'] -or -not $t['Note'])) { $problems.Add('every KnownTransportAgents entry needs Name, PathLike and Note') } }
    foreach ($t in @($c['KnownScriptBlocks'])) { if ($t -and -not ($t['TextPattern'] -or $t['PathPattern'])) { $problems.Add('every KnownScriptBlocks entry needs TextPattern or PathPattern') } }
    foreach ($t in @(@($c['KnownScheduledTasks']) + @($c['KnownScriptBlocks']) | Where-Object { $_ })) {
        foreach ($rx in @($t['Action'], $t['TextPattern'], $t['PathPattern'])) { if ($rx) { try { [void][regex]::new([string]$rx) } catch { $problems.Add("invalid regex '$rx'") } } }
    }
    return , $problems
}

function Get-ReportingAdapterFile([string]$RepoRoot) {
    return @(Get-ChildItem -LiteralPath (Join-Path $RepoRoot 'src/reporting') -Filter '*.ps1' -File | Sort-Object Name)
}

function Get-NemesIISBuild {
    # Returns the text of the joined collector: detection with the scan config and every reporting adapter embedded.
    # v2.2: -Mode sets the scan config's Mode in the build, for RMMs that cannot pass parameters (one copy per mode).
    param([Parameter(Mandatory)][string]$RepoRoot, [Parameter(Mandatory)][string]$ConfigPath, [ValidateSet('', 'Assessment', 'Monitor')][string]$Mode = '')
    $src = [IO.File]::ReadAllText((Join-Path $RepoRoot $script:CollectorSource))
    $adapters = Get-ReportingAdapterFile $RepoRoot
    $names = @($adapters | ForEach-Object { $_.BaseName })
    $problems = Test-NemesIISScanConfig -Path $ConfigPath -AdapterNames $names
    if ($problems.Count) { throw ("scan config $ConfigPath is not valid:`n - " + ($problems -join "`n - ")) }

    $cfgLines = [IO.File]::ReadAllText($ConfigPath).TrimEnd("`n") -split "`n"
    for ($i = 0; $i -lt $cfgLines.Count; $i++) { if ($cfgLines[$i] -match '^@\{\s*$') { $cfgLines[$i] = '$ScanConfig = @{'; break } }
    $cfgText = "# Scan config embedded by tools/Build-Release.ps1 from $(Split-Path $ConfigPath -Leaf)`n" + ($cfgLines -join "`n")
    if ($Mode) { $cfgText += "`n`$ScanConfig['Mode'] = '$Mode'   # set by tools/Build-Release.ps1 -Mode $Mode" }

    $adapterText = (@($adapters | ForEach-Object { "# ---- adapter $($_.Name) ----`n" + [IO.File]::ReadAllText($_.FullName).TrimEnd("`n") }) -join "`n")

    $rxCfg = '(?s)(#region ScanConfig\n).*?(\n#endregion ScanConfig)'
    $rxAd = '(?s)(#region ReportingAdapters\n).*?(#endregion ReportingAdapters)'
    if ([regex]::Matches($src, $rxCfg).Count -ne 1) { throw 'ScanConfig region markers not found exactly once in the collector source' }
    if ([regex]::Matches($src, $rxAd).Count -ne 1) { throw 'ReportingAdapters region markers not found exactly once in the collector source' }
    $out = [regex]::Replace($src, $rxCfg, { param($m) $m.Groups[1].Value + $cfgText + $m.Groups[2].Value })
    $out = [regex]::Replace($out, $rxAd, { param($m) $m.Groups[1].Value + $adapterText + "`n" + $m.Groups[2].Value })
    return $out
}

<#
NemesIIS / IIS OOB assessment and evidence collector v2.2
Windows PowerShell 5.1. Windows Server 2016, 2019, 2022 and 2025.

READ-ONLY with respect to server configuration. No patching, restarts, quarantine,
service changes, credential changes or log clearing. It only reads system state and writes
files under the output folder named by OutputRoot in the scan configuration (ScanConfig).

One run produces, side by side, under <OutputRoot>:
  NemesIIS_<HOST>_<UTCSTAMP>.json        Small structured report
  Targeted_<HOST>_<UTCSTAMP>\            Filtered evidence: CSV extracts, filtered and attack-window EVTX, inventories (always created)
  Evidence_<HOST>_<UTCSTAMP>\            Full evidence: complete IIS logs and complete event-log channels (when triggered, see -EvidenceMode)
  Run_<HOST>_<UTCSTAMP>.log              Console transcript
  Targeted_<HOST>_<UTCSTAMP>.zip         Verified copy of the Targeted folder

How the file is put together (v2.0):
  Detection     this file in the repository (src/Invoke-NemesIISAssessment.ps1): every check, the classification and the report.
  Scan config   a data-only .psd1 (config/ScanConfig.example.psd1 is the template): output folder, parameter defaults, alert
                names, reporting settings and the known or approved items of the site that runs it. tools/Build-Release.ps1
                embeds one config file between the ScanConfig region markers below; -ConfigPath loads another at run time.
  Reporting     adapters in src/reporting/ (None = local files only; Syncro = worked example for an RMM). The build embeds them
                between the ReportingAdapters region markers below; the config picks one. src/reporting/README.md describes
                what an adapter receives, so a site can add its own (email, another RMM, a ticket system).
  Order         reporting runs BEFORE the full evidence copy, so a run-time limit reached during the copy does not lose the report.

The IOC feed is embedded in this script (no companion file is needed). -IocCsvPath can supply
an alternative feed; its file name, SHA-256 and row counts are reported.

v1.14 (Dec 11 2026; sources: Microsoft Security Blog Dec 11 2026, Huntress blog and support advisory,
CERT-EU 2026-024, Kudelski Security iis2bleed alert):
  Fixes   findings sorted by severity before the JSON 100 cap; PowerShell Operational log copied at the START of the run;
          an event-log read that fails is retried once and reported in plain words; .NET 'active since' is the first restart
          after the install (not the latest restart); IIS sites and server roles in the email.
  New     CVE-2026-105519 request shapes (cookieless (X( token, traversal, WebResource.axd) correlated with IIS worker crashes;
          Exchange Auth Certificate export path (Services.wssecurity/x509cert); ARTEX and Microsoft recon command markers;
          Defender exclusions covering ASP.NET compilation folders; explicit machineKey presence (never the values);
          iis2bleed (CVE-2026-145705) fixed-build check; Exchange transport agents and AMSI module; IIS global modules;
          PrintSpoofer and Cygwin; low-tier requests (traversal-only, padding-only paths, no User-Agent).
  Configuration items to act on are listed as ADVISORIES (JSON, email); they do not change the classification.

v1.15 (Dec 12 2026, from the v1.14 tests on three production servers):
  Process auditing  Security 4688 counts as recorded only when events exist after the first 10 minutes following the last
                    restart. Two of the test servers had 4688 events only at startup (auditpol: Process Creation 'No Auditing'), which
                    v1.11 to v1.14 wrongly reported as 'Present'. Now reported as 'StartupOnly' and listed as a gap.
  Crash window      CVE-2026-105519 request shapes are tied to IIS worker crashes within -CrashWindowSeconds (default 60, was
                    300): Exchange application pools crash routinely (one Exchange server: 97 WAS 5011 events in 4 days).
  Defender rule     event 5007 counts as an exclusion change only for the Windows Defender\Exclusions registry key (v1.14 fired
                    on a cloud feature setting whose name contains 'Exclusions').
  iis2bleed         8.3 short-name requests (for example WEB~1.CON) are listed, and a short-name request followed by a 206
                    response to the same client within 10 minutes is a Suspicious finding.
  Marker            'NMS:' followed by a hex token is an exploit marker (new variant seen in the wild, Dec 12).
  Known agent       Exchange DkimSigner (DKIM signing) is listed as known, not as an advisory, unless it changed in the window.

v1.16 (Dec 12 2026; source: Microsoft Security Blog Dec 11 2026, ARTEX activity on Servers A to D):
  ARTEX marker      the framework name followed by an intent number, with or without a separator (artex-7421, artex_12,
                    artex 3), in a process command line is ConfirmedExecution (PROC-ARTEX-MARKER). The name alone is Strong
                    (PROC-ARTEX-NAME). The name in a PowerShell script block is Suspicious.
  Encoded commands  PowerShell -EncodedCommand arguments (any accepted abbreviation) in process command lines are decoded
                    before the marker, machine-key and recon checks; findings show the decoded text.
  Command lines     the 'Include command line in process creation events' policy value is reported. Where process auditing
                    is off, a missing command-line policy is listed as a second gap (both settings are needed).
  Compiled code     the ARTEX marker is checked in ASP.NET compiled source; a file named sh.aspx (ARTEX web shell name,
                    Server C) in any scanned folder is Strong (FILE-ARTEX-WEBSHELL-NAME).
  Script log        every part of a multi-part script block that belongs to this collector is skipped (v1.15 skipped only
                    the part that carries the collector name, so later parts could flag the collector itself where script
                    block logging is on).

v1.17 (Dec 15 2026; sources: Microsoft Learn December 2026
.NET Framework cumulative update and KB5137284/KB5137295 pages, Microsoft Learn HTTP Server API error logging, v1.16 fleet run Dec 15):
  .NET fix          decided by the System.Web.dll FILE BUILD in every copy (4.8.1 = 4.8.9366.0, 4.8 = 4.8.4813.0; the 4.6.2 to
                    4.7.2 branch is NotMapped until its build is confirmed), not by the December KB, so a later superseding .NET update (January 12, 2027) still reads as fixed.
                    Patch state is two-way: ActiveVerified = OK, anything else = fix needed. Update failures are no longer judged.
  Breakout          U+2029 and U+FF02 added to the request shape, raw and encoded (16 real U+FF02 requests seen on one server).
  HTTPERR           HTTP.sys error logs are read with the IIS request rules; requests abandoned by a worker process join the crash check.
  Build records     ASP.NET *.compiled records whose virtual path holds a breakout character or exploit marker are Strong.
  Totals            -MaxIisHits limits only the listed rows; totals, times, addresses, attempts and focus windows use every request.
  Labels            'Restart pending' classification when a fix only awaits its restart; attempts and suspicious findings are counted
                    apart, and a server without ASP.NET says the .NET fix does not apply; 'Present without command lines'.
  Known-good        Windows Admin Center task and script blocks, Server Essentials BPA task. Defender detections on .log files only are
                    Suspicious, not Strong. Compilation language per IIS application (information only). Script SHA-256 in each report.

v2.0 (Dec 17 2026; generic split):
  Split             detection, scan config and reporting adapters are separate source files joined by tools/Build-Release.ps1.
                    Findings, counts and classification are meant to be identical to v1.17 with the same settings.
  Scan config       output folder, parameter defaults, alert names, reporting settings, self-exclusion paths and known items
                    (Exchange transport agents, scheduled tasks, script-block marks) come from the config, not from the code.
                    -ConfigPath loads a .psd1 at run time instead of the embedded one.
  Names             script Invoke-NemesIISAssessment, JSON schema NemesIIS-Assessment-v2.0, JSON key AlertPlan (was
                    SyncroAlertPlan), -NoReporting (alias -NoSyncro).
v2.1 (Dec 17 2026; sources: Microsoft Security Blog Dec 11 2026, "December 15, 2026, update" (NemesIIS Autohunt worm);
      ESET research Dec 14 2026 as reported by Security Affairs and The Hacker News (account name only)):
  IOC feed v1.8     Microsoft's worm and loader SHA-256 values, five domains and two addresses.
  Defender          Worm:Win32/IISNemes.A (already Strong) and the loader names Trojan:Win64/Convagent.DA!MTB and .DB!MTB are Strong.
  Persistence       scheduled tasks WinDefUpd and WinDefUpdBoot are Strong (task list and Security 4698).
  Loader            iis.exe, iisadmin.exe, iisadmin.exe.exe, dll.exe (any folder) and dllhost.exe outside the Windows system
                    folders: Suspicious as files or running processes; Strong when an IIS worker started them.
  Commands          worm domains, /sys/iis.exe, /sys/sihosts.exe, iispost.php or 'autohunt' in a process command line, a
                    PowerShell script block or a scheduled task action is Strong.
  Account           a local or domain account named nmsadm (ESET) is Strong; its creation (Security 4720) too.
  Exclusions        a Defender exclusion naming a loader file or worm indicator is Strong (current settings and event 5007).
  Spreading         ipdeny.com in the DNS cache, or one process with open connections to -OutboundScanMinAddresses or more
                    public addresses on ports 80 and 443 at run time, is Suspicious (point in time).

v2.2 (Dec 18 2026; run modes for scheduled monitoring):
  Mode              -Mode Assessment (default; reports everything, as before) or Monitor (for scheduled runs), else ScanConfig
                    Mode. tools/Build-Release.ps1 -Mode builds one copy per mode, for RMMs that cannot pass parameters
                    (Syncro adds its script variables as the first line, which a param block does not allow).
  Monitor           alerts only for what this server's earlier runs have not reported: a new strong/confirmed indicator, a
                    fix that was active and is not any more, or (with RaiseAttemptsAlert) more attempts before the fix.
                    Exploit attempts alone never alert, in either mode. EvidenceMode Auto copies full evidence only for a new
                    compromise alert. ScanConfig Modes.<mode> holds Parameters, Alerts and Reporting settings for one mode
                    (the example config: Monitor emails and uploads only when an alert is raised).
  State             every run writes NemesIIS-State_<computer>.json in the output folder: the strong/confirmed indicators
                    reported so far, whether a fix was not active, and the attempts before the fix. Delete it to start over.
  Syncro            UploadMode AlertsOnly; Recent Activity row and asset field show the mode and alerts held back.

Examples (elevated PowerShell, or an RMM running as SYSTEM):
  powershell.exe -ExecutionPolicy Bypass -File .\Invoke-NemesIISAssessment-v2.2.ps1
  powershell.exe -ExecutionPolicy Bypass -File .\Invoke-NemesIISAssessment-v2.2.ps1 -ReviewStartUtc 2026-12-08T00:00:00Z -FocusStartUtc 2026-12-10T14:45:00Z -FocusEndUtc 2026-12-10T20:15:00Z
  powershell.exe -ExecutionPolicy Bypass -File .\Invoke-NemesIISAssessment-v2.2.ps1 -EvidenceMode Never   (fleet triage, no full logs)
#>
[CmdletBinding()]
param(
 [string]$ReviewStartUtc = '',                 # Start of the review window (default: 2026-12-08T00:00:00Z, capped at -MaxReviewDays)
 [string]$ReviewEndUtc = '',                   # End of the review window (default: now)
 [int]$MaxReviewDays = 45,
 [string]$FocusStartUtc = '',                  # Optional explicit window exported with ALL events
 [string]$FocusEndUtc = '',
 [int]$FocusPadBeforeMinutes = 15,             # Padding around suspicious IIS requests for all-event export
 [int]$FocusPadAfterMinutes = 120,
 [int]$MaxFocusWindows = 5,
 [ValidateSet('Auto','Always','Never')][string]$EvidenceMode = 'Auto',
 [int]$MaxFullChannelMB = 8192,                # Larger channels are not copied in full (targeted extract still covers them)
 [int]$MinFreeSpaceGB = 10,                    # Free space that must remain on the evidence drive after each full copy
 [int]$MaxIisLogFiles = 400,
 [int]$MaxIisHits = 1000,
 [int]$CrashWindowSeconds = 60,                # v1.15: request shape and IIS worker crash correlation window
 [int]$OutboundScanMinAddresses = 100,         # v2.1: public addresses on ports 80/443 one process must hold open to count as scanning
 [int]$MaxEventsPerQuery = 200000,
 [string]$IocCsvPath = '',
 [Alias('NoSyncro')][switch]$NoReporting,                                                   # Local files only, whatever adapter the config names
 [string]$ConfigPath = '',                                                                   # Data-only .psd1 to use instead of the embedded scan config
 [ValidateSet('', 'Assessment', 'Monitor')][string]$Mode = ''                                # v2.2: run mode; default from ScanConfig (see the v2.2 notes)
)

$ErrorActionPreference = 'Stop'
$ScriptVersion = '2.2'
$ScriptName = 'Invoke-NemesIISAssessment-v2.2.ps1'
# v2.0: every copy of this script carries this text, so PowerShell script blocks that hold it are skipped as the collector's own.
$SelfScriptMarker = 'NemesIIS-Assessment self-marker'
$Inv = [Globalization.CultureInfo]::InvariantCulture
$nowUtc = (Get-Date).ToUniversalTime()
$stamp = $nowUtc.ToString('yyyyMMdd''T''HHmmss''Z''', $Inv)
$hostName = $env:COMPUTERNAME

# ---------- Scan configuration (v2.0) ----------
# tools/Build-Release.ps1 replaces the line between the two region markers with one data-only .psd1 (config/). Keep the markers.
#region ScanConfig
$ScanConfig = $null
#endregion ScanConfig
$configSource = 'Embedded'
if ($ConfigPath) { $ScanConfig = Import-PowerShellDataFile -LiteralPath $ConfigPath; $configSource = $ConfigPath }
if ($null -eq $ScanConfig) { throw 'No scan configuration. Create one with New-NemesIISScanConfig.ps1 (template: config/ScanConfig.example.psd1), then pass -ConfigPath <file>.psd1 or build the script with tools/Build-Release.ps1. Nothing was written.' }
function Get-ConfigValue($table, [string]$key, $default) { if ($table -is [Collections.IDictionary] -and $table.Contains($key)) { return $table[$key] }; return $default }
$configProblems = [System.Collections.Generic.List[string]]::new()
$outRootText = [string](Get-ConfigValue $ScanConfig 'OutputRoot' '')
if (!$outRootText -or $outRootText -notmatch '^(?i)[A-Z]:\\[^\\]+' -or $outRootText -match '[*?"<>|]') { throw "ScanConfig OutputRoot must be a full local folder path below a drive root, such as C:\ProgramData\NemesIIS (got '$outRootText'). Nothing was written." }
function Merge-ConfigTable($base, $over) {
 # v2.2: copy of $base with the keys of $over laid on top; nested tables are merged key by key.
 $out = @{}
 if ($base -is [Collections.IDictionary]) { foreach ($k in @($base.Keys)) { $out[$k] = $base[$k] } }
 if ($over -is [Collections.IDictionary]) { foreach ($k in @($over.Keys)) { if ($out[$k] -is [Collections.IDictionary] -and $over[$k] -is [Collections.IDictionary]) { $out[$k] = Merge-ConfigTable $out[$k] $over[$k] } else { $out[$k] = $over[$k] } } }
 return $out
}
# v2.2: run mode. Assessment reports everything (as before). Monitor, for scheduled runs, raises alerts only for compromise
# indicators, lost fixes and attempt increases that this server's earlier runs have not reported (state file in the output
# folder). Order: -Mode, then ScanConfig Mode (tools/Build-Release.ps1 -Mode sets it in the build), then Assessment.
$runMode = 'Assessment'; $modeSource = 'default'
$cfgMode = [string](Get-ConfigValue $ScanConfig 'Mode' '')
if ($cfgMode) { $runMode = $cfgMode; $modeSource = 'ScanConfig Mode' }
if ($Mode) { $runMode = $Mode; $modeSource = '-Mode' }
$runMode = @(@('Assessment', 'Monitor') | Where-Object { $_ -eq $runMode.Trim() })[0]
if (!$runMode) { throw "Run mode from $modeSource is not Assessment or Monitor. Nothing was written." }
$isMonitor = $runMode -eq 'Monitor'
# Settings for the mode (ScanConfig Modes.<mode>: Parameters, Alerts, Reporting) are laid over the general ones.
$modeCfg = Get-ConfigValue (Get-ConfigValue $ScanConfig 'Modes' @{}) $runMode @{}
# Parameter defaults from the config; a value given on the command line wins.
$cfgParams = Merge-ConfigTable (Get-ConfigValue $ScanConfig 'Parameters' @{}) (Get-ConfigValue $modeCfg 'Parameters' @{})
$paramNames = @($MyInvocation.MyCommand.Parameters.Keys)
foreach ($k in @($cfgParams.Keys)) {
 if ($paramNames -notcontains $k -or $k -in @('ConfigPath', 'NoReporting', 'Mode')) { $configProblems.Add("Parameters.$k is not a parameter of this script; ignored"); continue }
 if ($PSBoundParameters.ContainsKey($k)) { continue }
 try { Set-Variable -Name $k -Value $cfgParams[$k] } catch { throw "ScanConfig Parameters.${k}: $($_.Exception.Message). Nothing was written." }
}
$reportingCfg = Merge-ConfigTable (Get-ConfigValue $ScanConfig 'Reporting' @{}) (Get-ConfigValue $modeCfg 'Reporting' @{})
$reportingAdapter = if ($NoReporting) { 'None' } else { [string](Get-ConfigValue $reportingCfg 'Adapter' 'None') }
$alertCfg = Merge-ConfigTable (Get-ConfigValue $ScanConfig 'Alerts' @{}) (Get-ConfigValue $modeCfg 'Alerts' @{})
$selfPathPrefixes = @(Get-ConfigValue $ScanConfig 'SelfPathPrefixes' @() | Where-Object { $_ })
$rxSelfPath = if ($selfPathPrefixes.Count) { '(?i)' + ((@($selfPathPrefixes | ForEach-Object { [regex]::Escape([string]$_) })) -join '|') } else { '' }
$rxSelfScript = '(?i)' + ((@(@($SelfScriptMarker) + @(Get-ConfigValue $ScanConfig 'SelfScriptMarkers' @() | Where-Object { $_ }) | ForEach-Object { [regex]::Escape([string]$_) })) -join '|')

# ---------- Reporting adapters (v2.0) ----------
# tools/Build-Release.ps1 puts every adapter from src/reporting/ between the region markers. Each one registers itself in
# $ReportingAdapters under its name with a Start and a Report script block; see src/reporting/README.md. 'None' is not an
# adapter: it means local files only (the Targeted ZIP is still built), which is also what happens when an adapter cannot run.
$ReportingAdapters = @{}
#region ReportingAdapters
#endregion ReportingAdapters
if ($reportingAdapter -ne 'None' -and !$ReportingAdapters.ContainsKey($reportingAdapter)) { $configProblems.Add("reporting adapter '$reportingAdapter' is not in this build; local files only"); $reportingAdapter = 'None' }

$root = [string]$ScanConfig.OutputRoot
New-Item -ItemType Directory -Force -Path $root | Out-Null
$targetDir = Join-Path $root ("Targeted_{0}_{1}" -f $hostName, $stamp)
$evidenceDir = Join-Path $root ("Evidence_{0}_{1}" -f $hostName, $stamp)
$reportPath = Join-Path $root ("NemesIIS_{0}_{1}.json" -f $hostName, $stamp)
$transcriptPath = Join-Path $root ("Run_{0}_{1}.log" -f $hostName, $stamp)
$zipPath = Join-Path $root ("Targeted_{0}_{1}.zip" -f $hostName, $stamp)
New-Item -ItemType Directory -Force -Path $targetDir | Out-Null
try { Start-Transcript -Path $transcriptPath -Force | Out-Null; $transcribing = $true } catch { $transcribing = $false }
# v1.17: SHA-256 of this script file as it ran, so each report shows which copy produced it (compare with the release SHA256SUMS.txt).
$scriptPath = [string]$PSCommandPath; $scriptSha256 = 'Unavailable'
try { if ($scriptPath) { $scriptSha256 = (Get-FileHash -LiteralPath $scriptPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() } } catch { $scriptSha256 = "Unavailable: $($_.Exception.Message)" }
Write-Host ("NemesIIS v{0} script SHA-256 {1}" -f $ScriptVersion, $scriptSha256)
# v2.0: the adapter's start hook (the Syncro adapter writes its 'started' Recent Activity row here).
$reportStart = [ordered]@{ ScriptVersion = $ScriptVersion; HostName = $hostName; NowUtc = $nowUtc; Config = $reportingCfg }
if ($ReportingAdapters[$reportingAdapter].Start) { try { foreach ($o in $ReportingAdapters[$reportingAdapter].Start.Invoke($reportStart)) { Write-Output $o } } catch { Write-Warning "Reporting start hook ($reportingAdapter) failed: $($_.Exception.Message)" } }

$warnings = [System.Collections.Generic.List[string]]::new()
$advisories = [System.Collections.Generic.List[string]]::new()      # v1.14: configuration to act on; does not change the classification
$failedQueries = [System.Collections.Generic.List[string]]::new()   # v1.14: event-log reads that failed after a retry
$findings = [System.Collections.Generic.List[object]]::new()
$status = [ordered]@{}           # per-area collection status
$exportStatus = [System.Collections.Generic.List[object]]::new()   # per-file status (targeted + evidence)
$stage = 0; $stageCount = 16

foreach ($cp in $configProblems) { $warnings.Add("ScanConfig: $cp"); Write-Warning "ScanConfig: $cp" }
function Step([string]$name) { $script:stage++; Write-Host ("NemesIIS v{0} [{1}/{2}] {3}" -f $ScriptVersion, $script:stage, $stageCount, $name) -ForegroundColor Cyan }
function Note([string]$area, [string]$msg) { $script:warnings.Add("${area}: $msg"); Write-Warning "${area}: $msg" }
function ToUtcText($dt) { if ($null -eq $dt) { return '' }; return ([datetime]$dt).ToUniversalTime().ToString('yyyy-MM-dd''T''HH:mm:ss.fff''Z''', $Inv) }
function ParseUtc([string]$text) {
 if ([string]::IsNullOrWhiteSpace($text)) { return $null }
 return [datetime]::Parse($text, $Inv, ([Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal))
}
function XTime([datetime]$utc) { return $utc.ToString('yyyy-MM-dd''T''HH:mm:ss.fff''Z''', $Inv) }
function AddFinding([string]$tier, [string]$rule, [string]$source, $timeUtc, [string]$detail, [string]$ref = '') {
 # Tiers: Attempt, AttemptRejected, Suspicious, Strong, ConfirmedExecution
 $script:findings.Add([pscustomobject]@{Tier = $tier; Rule = $rule; Source = $source; TimeUtc = (ToUtcText $timeUtc); Detail = $detail; EvidenceRef = $ref })
}
function Get-FindingKey($f, [string]$runTimeText) {
 # v2.2: identity of a finding across runs, for Monitor mode. Point-in-time findings (stamped with this run's time, such as a
 # running process) are keyed without the time and without numbers (process ids, counts), so they are not new on every run.
 $t = [string]$f.TimeUtc; $d = ([string]$f.Detail -replace '\s+', ' ').Trim()
 if ($d.Length -gt 400) { $d = $d.Substring(0, 400) }
 if ($t -eq $runTimeText) { $t = 'run time'; $d = $d -replace '\d+', '#' }
 return "$($f.Tier)|$($f.Rule)|$($f.Source)|$t|$d"
}
function AddExport([string]$set, [string]$item, [string]$state, [string]$file = '', [string]$err = '') {
 $bytes = 0L; if ($file -and (Test-Path -LiteralPath $file)) { $bytes = (Get-Item -LiteralPath $file).Length }
 $script:exportStatus.Add([pscustomobject]@{Set = $set; Item = $item; Status = $state; Bytes = $bytes; File = $file; Error = $err; UTC = (ToUtcText (Get-Date)) })
}
function FreeBytes([string]$path) {
 try { $drive = (Get-Item -LiteralPath $path).PSDrive.Name; return [long](Get-PSDrive -Name $drive).Free } catch { return -1L }
}
function Get-EventData($ev) {
 # Returns a hashtable of EventData/UserData values plus a flattened text form.
 $h = @{}
 try {
  $x = [xml]$ev.ToXml()
  if ($x.Event.EventData) { $i = 0; foreach ($d in $x.Event.EventData.ChildNodes) { $n = $d.GetAttribute('Name'); if (!$n) { $n = "Data$i" }; $h[$n] = $d.InnerText; $i++ } }
  if ($x.Event.UserData) { foreach ($d in $x.Event.UserData.SelectNodes('.//*[not(*)]')) { $h[$d.LocalName] = $d.InnerText } }
 } catch {}
 return $h
}
function Get-EventsSafe([string]$logName, [string]$xpath, [string]$label, [int]$max = $MaxEventsPerQuery, [string]$path = '') {
 # Returns @{Events=...; State=...}. State distinguishes Collected / NoEvents / Unavailable / Error / CapReached.
 # v1.14: a read error is retried once (a busy or damaged log can fail transiently); a second failure is reported in plain words.
 # -path reads a saved .evtx copy instead of the live channel (the PowerShell log copied at the start of the run).
 $result = @{ Events = @(); State = 'Unknown'; Error = ''; Retried = $false }
 for ($attempt = 1; $attempt -le 2; $attempt++) {
  try {
   if ($path) { $got = @(Get-WinEvent -Path $path -FilterXPath $xpath -MaxEvents $max -ErrorAction Stop) }
   else { $got = @(Get-WinEvent -LogName $logName -FilterXPath $xpath -MaxEvents $max -ErrorAction Stop) }
   $result.Events = $got; $result.Error = ''
   $result.State = if ($got.Count -ge $max) { 'CapReached' } else { 'Collected' }
   break
  } catch {
   $msg = $_.Exception.Message
   if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $msg -match 'No events were found') { $result.State = 'NoEvents'; $result.Error = ''; break }
   elseif ($msg -match 'not an event log|no event log|could not be found|does not exist') { $result.State = 'Unavailable'; $result.Error = $msg; break }
   else { $result.State = 'Error'; $result.Error = $msg; if ($attempt -eq 1) { $result.Retried = $true; Start-Sleep -Seconds 3 } }
  }
 }
 $script:status["Query:$label"] = "$($result.State) ($(@($result.Events).Count))$(if ($result.Retried) { ' after retry' })"
 if ($result.State -eq 'Error') {
  $why = if ($result.Error -match '(?i)corrupt') { 'The log file reports corruption. ' } else { '' }
  Note "Query:$label" "This event log could not be read after two attempts, so results from it are incomplete. $why$($result.Error)"
  $script:failedQueries.Add("$label ($($result.Error))")
 } elseif ($result.State -eq 'CapReached') { Note "Query:$label" "CapReached: only the newest $max events were read" }
 return $result
}
function TimeClause([datetime]$s, [datetime]$e) { return "TimeCreated[@SystemTime>='$(XTime $s)' and @SystemTime<='$(XTime $e)']" }
function IdClause([int[]]$ids) { return '(' + (($ids | ForEach-Object { "EventID=$_" }) -join ' or ') + ')' }
function Export-Evtx([string]$set, [string]$channel, [string]$dest, [string]$query = '') {
 try {
  if ($query) { & wevtutil.exe epl $channel $dest "/q:$query" 2>&1 | Out-Null } else { & wevtutil.exe epl $channel $dest 2>&1 | Out-Null }
  if ($LASTEXITCODE -ne 0) { throw "wevtutil exit code $LASTEXITCODE" }
  if (!(Test-Path -LiteralPath $dest)) { throw 'export file not created' }
  AddExport $set $channel 'Exported' $dest
  return $true
 } catch { AddExport $set $channel 'Failed' $dest $_.Exception.Message; Note "Export:$set" "${channel}: $($_.Exception.Message)"; return $false }
}
function Copy-Shared([string]$src, [string]$dest) {
 # Copies a file that may be open for writing (IIS, logs) without modifying the source.
 $in = New-Object IO.FileStream($src, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
 try { $out = New-Object IO.FileStream($dest, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None); try { $in.CopyTo($out) } finally { $out.Dispose() } } finally { $in.Dispose() }
 try { (Get-Item -LiteralPath $dest).LastWriteTimeUtc = (Get-Item -LiteralPath $src).LastWriteTimeUtc } catch {}
}
function Collapse([string]$t, [int]$max = 2000) { if (!$t) { return '' }; $t = ($t -replace '\s+', ' ').Trim(); if ($t.Length -gt $max) { $t = $t.Substring(0, $max) + ' [truncated]' }; return $t }

function ReadShared([string]$p) {
 # Reads a text file that another process may hold open (IIS and Exchange configuration), without locking or changing it.
 $fs = New-Object IO.FileStream($p, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
 try { $rd = New-Object IO.StreamReader($fs, $true); try { return $rd.ReadToEnd() } finally { $rd.Dispose() } } finally { $fs.Dispose() }
}
function SignerOf([string]$p) {
 # Authenticode signature of a file (embedded or catalog). Read-only.
 try {
  $sg = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
  $subj = ''; if ($sg.SignerCertificate) { $subj = [string]$sg.SignerCertificate.Subject }
  return [pscustomobject]@{ Status = [string]$sg.Status; Subject = $subj; Microsoft = (([string]$sg.Status -eq 'Valid') -and ($subj -match 'O=Microsoft Corporation')) }
 } catch { return [pscustomobject]@{ Status = 'Error'; Subject = $_.Exception.Message; Microsoft = $false } }
}
function Get-BootTimesSince([datetime]$fromUtc) {
 # Restart times (System log, Kernel-General 12 'The operating system started'), oldest first, as UTC.
 try { return @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 12; StartTime = $fromUtc.ToLocalTime() } -MaxEvents 200 -ErrorAction Stop | ForEach-Object { $_.TimeCreated.ToUniversalTime() } | Sort-Object) } catch { return @() }
}

# v1.14: copy the PowerShell Operational log FIRST. This run's own PowerShell activity is written to that log and can push older
# events out of a small log before the analysis or the evidence copy reaches it. The 4104 analysis reads this copy.
$psEarlyCopy = Join-Path (Join-Path $targetDir 'EVTX') 'PowerShell-Operational-AtStart.evtx'
$psEarlyOk = $false
try {
 New-Item -ItemType Directory -Force -Path (Join-Path $targetDir 'EVTX') | Out-Null
 $null = Get-WinEvent -ListLog 'Microsoft-Windows-PowerShell/Operational' -ErrorAction Stop
 $psEarlyOk = Export-Evtx 'Targeted' 'Microsoft-Windows-PowerShell/Operational' $psEarlyCopy
} catch { Note 'PowerShellCopy' "PowerShell Operational log not copied at the start of the run: $($_.Exception.Message)" }
$status.PowerShellCopyAtStart = if ($psEarlyOk) { 'Copied' } else { 'NotCopied' }

# ---------- Embedded IOC feed (identical to ioc/NemesIIS-IOCs.csv, feed v1.8) ----------
$EmbeddedIocCsv = @'
Type,Value,Context,Verified
sha256,1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0,recovery-stage.ps1,Huntress 2026-12-10
sha256,1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96,Administrator_svc.ps1,Huntress 2026-12-10
sha256,3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb,Batch script f (netsrv miner installer),Huntress 2026-12-10
sha256,5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257,Hosted on kaquanhao.oss-cn-hongkong.aliyuncs.com,Huntress 2026-12-10
sha256,904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9,EfsRuntime.cs.gz system profiler source,Huntress 2026-12-10
sha256,90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64,Invoke-ConPtyShell.ps1,Huntress 2026-12-10
sha256,92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd,Script x (downloads nw.exe),Huntress 2026-12-10
sha256,99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820,Old ASPX webshell,Huntress 2026-12-10
sha256,9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28,GodPotato-NET4.exe,Huntress 2026-12-10
sha256,9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b,agent-windows-stable Rust miner dropper,Huntress 2026-12-10
sha256,a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0,svchost malware (Stratum relay),Huntress 2026-12-10
sha256,7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe,FinalNimAgent.exe,Huntress 2026-12-10
sha256,0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3,tesst.json miner config,Huntress 2026-12-10
sha256,30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2,netsrv.exe,Huntress 2026-12-10
sha256,29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa,netsrv.exe (second host),Huntress 2026-12-10
sha256,a07b4c8cb8c9703ea2a93e02f8e37c18b2c1ded8a01c35061abc8aafd6749636,Carried from v1.6 feed,Not found on Huntress page 2026-12-11
sha256,f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41,nw.exe (carried from v1.6 feed),Not found on Huntress page 2026-12-11
domain,kaquanhao.oss-cn-hongkong.aliyuncs.com,NukeRAT payload host,Huntress 2026-12-10
domain,c05.45-39-198-18.sslip.io,install.ps1 C2,Huntress 2026-12-10
domain,td-pool-01.f1push-eino.workers.dev,Mining pool,Huntress 2026-12-10
domain,un.info.np,Hosts ASPX webshell download,Huntress 2026-12-10
ip,129.226.91.205,PowerShell reverse shell C2 (port 8081),Huntress 2026-12-10
ip,38.102.85.181,Invoke-ConPtyShell host,Huntress 2026-12-10
ip,45.39.198.18,install.ps1 source,Huntress 2026-12-10
ip,149.104.111.71,nw.exe and x script host,Huntress 2026-12-10
ip,104.243.43.115,Private mining pool (port 443),Huntress 2026-12-10
ip,149.56.17.168,Payload host (port 8384),Huntress 2026-12-10
ip,132.243.175.158,FinalNimAgent host (port 8008),Huntress 2026-12-10
ip,134.255.225.217,Miner payload host (port 8082),Huntress 2026-12-10
ip,180.71.194.241,Script host (port 4999),Huntress 2026-12-10
ip,38.242.137.130,Miner payload host (port 7000),Huntress 2026-12-10
ip,59.96.60.100,Script host (port 6767),Huntress 2026-12-10
sha256,3915ffe2f8f9bf922b3c2932bc36567d3502eb3d4ea39c6227ebb178715e5647,NemesIIS Autohunt loader (iis.exe / iisadmin.exe.exe),Microsoft 2026-12-15
sha256,9a58148e4e1c76300bfb963558d0c8a66bee0a7f8a724ec91b6b3b05c0081b83,NemesIIS Autohunt loader,Microsoft 2026-12-15
sha256,02c28d2dc4913434607a15947b93dc7c6185f7009f190bac8fc648e2d681fd41,NemesIIS Autohunt worm,Microsoft 2026-12-15
sha256,31ded54b265bfca16fcf092de87066e39c57c492a80ad967b5d4cc21998c7ac3,NemesIIS Autohunt worm,Microsoft 2026-12-15
domain,i.jiancai008.com,Worm payload host (/sys/iis.exe),Microsoft 2026-12-15
domain,site.jiancai008.com,Worm reporting (/post.php port 88),Microsoft 2026-12-15
domain,i.zhzy999.net,Worm payload host (/sys/iis.exe),Microsoft 2026-12-15
domain,x.trustx.cc,Worm payload host and reporting (/iispost.php),Microsoft 2026-12-15
domain,i.vietnam852.com,Worm payload host (ports 80 and 88),Microsoft 2026-12-15
ip,103.169.206.73,Worm payload host (i.jiancai008.com),Microsoft 2026-12-15
ip,177.104.169.18,Worm reporting (site.jiancai008.com and x.trustx.cc),Microsoft 2026-12-15
'@
$ExpectedEmbeddedIocSha256 = 'f00acfa9a71bba96cea7b70e3c40a6204b1486e95c64e572f117c25753451522'

# ===================================================================================
Step 'OS, roles, services and IIS sites'
$os = $null; $build = 0; $ubr = -1; $lastBootUtc = $null
try {
 $osCim = Get-CimInstance Win32_OperatingSystem
 $build = [int]$osCim.BuildNumber; $lastBootUtc = $osCim.LastBootUpTime.ToUniversalTime()
 try { $ubr = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR -ErrorAction Stop).UBR } catch {}
 $os = [ordered]@{ Caption = $osCim.Caption; Version = $osCim.Version; Build = $build; UBR = $ubr; FullBuild = "$build.$ubr"; LastBootUtc = (ToUtcText $lastBootUtc) }
 $status.OS = 'Collected'
} catch { $status.OS = 'Failed'; Note 'OS' $_.Exception.Message }
$osFamily = switch ($build) { 14393 { '2016' } 17763 { '2019' } 20348 { '2022' } 26100 { '2025' } default { 'Unknown' } }
if ($osFamily -eq 'Unknown') { Note 'OS' "Build $build is not a mapped Windows Server release; patch verdicts will be Unknown" }

$features = @()
if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
 try { $features = @(Get-WindowsFeature | Where-Object { $_.Installed -and $_.Name -match '^(Web-|NET-|RDS-)' } | Select-Object -ExpandProperty Name); $status.Features = 'Collected' }
 catch { $status.Features = 'Failed'; Note 'Features' $_.Exception.Message }
} else { $status.Features = 'Unavailable' }
$iisInstalled = ($features -contains 'Web-Server') -or [bool](Get-Service W3SVC -ErrorAction SilentlyContinue)
$aspNetInstalled = [bool]($features | Where-Object { $_ -match '^Web-Asp-Net' })
$rdgInstalled = ($features -contains 'RDS-Gateway') -or [bool](Get-Service TSGateway -ErrorAction SilentlyContinue)
$exchangePath = $env:ExchangeInstallPath
$services = @(Get-Service W3SVC, WAS, TSGateway, MSExchangeFrontEndTransport -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Status = [string]$_.Status; StartType = [string]$_.StartType } })

$sites = @(); $webRoots = [System.Collections.Generic.List[string]]::new(); $logDirs = [System.Collections.Generic.List[string]]::new()
$logDirs.Add('C:\inetpub\logs\LogFiles')
if ($iisInstalled) {
 try {
  Import-Module WebAdministration -ErrorAction Stop
  $sites = @(Get-Website | ForEach-Object {
   $pp = [Environment]::ExpandEnvironmentVariables([string]$_.PhysicalPath)
   $ld = [Environment]::ExpandEnvironmentVariables([string]$_.logFile.directory)
   if ($pp -and (Test-Path -LiteralPath $pp)) { $webRoots.Add($pp) }
   if ($ld) { $logDirs.Add((Join-Path $ld ("W3SVC{0}" -f $_.Id))) }
   [pscustomobject]@{ Id = $_.Id; Name = $_.Name; State = [string]$_.State; PhysicalPath = $pp; LogDirectory = $ld; Bindings = @($_.Bindings.Collection | ForEach-Object { "$($_.protocol):$($_.bindingInformation)" }) }
  })
  $status.IIS = 'Collected'
 } catch { $status.IIS = 'Failed'; Note 'IIS' $_.Exception.Message }
} else { $status.IIS = 'NotInstalled' }
# Exposure surface: a started site with an http/https binding that is not loopback-only.
$exposedSites = @($sites | Where-Object { $_.State -eq 'Started' -and (@($_.Bindings | Where-Object { $_ -match '^https?:' -and $_ -notmatch '^https?:127\.0\.0\.1:' }).Count -gt 0) })
$listening = @(); try { $listening = @(Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess -Unique) ; $status.TCP = 'Collected' } catch { $status.TCP = 'Failed' }
$wan = $null
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}
foreach ($url in @('https://api.ipify.org', 'https://checkip.amazonaws.com')) { try { $c = ([string](Invoke-RestMethod -Uri $url -TimeoutSec 6)).Trim(); $a = $null; if ([Net.IPAddress]::TryParse($c, [ref]$a) -and $a.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) { $wan = $c; break } } catch {} }
$status.OutboundWAN = if ($wan) { 'Collected' } else { 'Unavailable' }
# Shown in the summary line, email subject and body, Recent Activity row, asset field and RMM alerts (v1.12), for external exposure testing.
$wanText = if ($wan) { $wan } else { 'unknown' }
$firewall = @(); try { $firewall = @(Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Enabled = [string]$_.Enabled; DefaultInboundAction = [string]$_.DefaultInboundAction } }); $status.Firewall = 'Collected' } catch { $status.Firewall = 'Failed' }

# Review window
$defaultReviewStart = [datetime]::SpecifyKind([datetime]'2026-12-08T00:00:00', [DateTimeKind]::Utc)
$reviewStart = ParseUtc $ReviewStartUtc; if (!$reviewStart) { $reviewStart = $defaultReviewStart }
$reviewEnd = ParseUtc $ReviewEndUtc; if (!$reviewEnd) { $reviewEnd = $nowUtc }
if (($reviewEnd - $reviewStart).TotalDays -gt $MaxReviewDays) { $reviewStart = $reviewEnd.AddDays(-$MaxReviewDays); Note 'Window' "Review window capped at $MaxReviewDays days" }
Write-Host ("  Review window {0} to {1}" -f (ToUtcText $reviewStart), (ToUtcText $reviewEnd))

# ===================================================================================
Step 'Patch inventory, install times and activation'
$installedRelease = 0; try { $installedRelease = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release -ErrorAction Stop).Release } catch {}
$dotNetVersion = if ($installedRelease -ge 533320) { '4.8.1' } elseif ($installedRelease -ge 528040) { '4.8' } elseif ($installedRelease -ge 461808) { '4.7.2' } elseif ($installedRelease -gt 0) { 'older than 4.7.2' } else { 'Unknown' }
# Component KBs that install for CVE-2026-142748 (Microsoft Learn, December 2026 .NET Framework cumulative update).
# Offering KBs (5139776, 5139772) are not used to decide whether the fix is installed (Microsoft states they are not expected in the
# installed list). Windows Update history records the offering, not the component, so an offering success time is used as INSTALL-TIME
# evidence once the component KB itself is confirmed (seen in v1.7 on a Server 2022 host: KB5139776 in history, KB5137284 in the hotfix list).
$dotNetOfferingKbs = @('KB5139776', 'KB5139772')
$dotNetFixReleaseUtc = [datetime]::SpecifyKind([datetime]'2026-12-08T00:00:00', [DateTimeKind]::Utc)   # v1.17: release date of the December .NET updates
$dotNetKbMap = @{
 '2016' = @{ '4.8' = 'KB5137295'; 'older' = 'KB5134786' }
 '2019' = @{ '4.8' = 'KB5137289'; 'older' = 'KB5137290' }
 '2022' = @{ '4.8.1' = 'KB5137284'; '4.8' = 'KB5137287' }
 '2025' = @{ '4.8.1' = 'KB5137282' }
}
# CVE-2026-105519 out-of-band Windows update KB and first fixed build (Microsoft / CIRCL TR-107).
$oobMap = @{ '2016' = @{ KB = 'KB5143581'; UBR = 9784 }; '2019' = @{ KB = 'KB5143582'; UBR = 9625 }; '2022' = @{ KB = 'KB5143584'; UBR = 6019 }; '2025' = @{ KB = 'KB5143580'; UBR = 34034; HotpatchKB = 'KB5143588'; HotpatchUBR = 33922 } }

$hotfixes = @(); try { $hotfixes = @(Get-HotFix | ForEach-Object { [pscustomobject]@{ KB = $_.HotFixID; Description = $_.Description; InstalledOnLocalDate = $(if ($_.InstalledOn) { $_.InstalledOn.ToString('yyyy-MM-dd', $Inv) } else { '' }) } }); $status.Hotfix = 'Collected' } catch { $status.Hotfix = 'Failed'; Note 'Hotfix' $_.Exception.Message }
$wuHistory = @()
try {
 $session = New-Object -ComObject Microsoft.Update.Session
 $searcher = $session.CreateUpdateSearcher(); $total = $searcher.GetTotalHistoryCount()
 if ($total -gt 0) {
  $wuHistory = @($searcher.QueryHistory(0, [Math]::Min($total, 1000)) | ForEach-Object {
   $kb = ''; if ($_.Title -match '(KB\d{6,8})') { $kb = $Matches[1] }
   [pscustomobject]@{ KB = $kb; Title = $_.Title; DateUtc = (ToUtcText ([datetime]::SpecifyKind([datetime]$_.Date, [DateTimeKind]::Utc))); ResultCode = [int]$_.ResultCode; Operation = [int]$_.Operation }
  })
 }
 $status.WUHistory = "Collected ($($wuHistory.Count))"
} catch { $status.WUHistory = 'Failed'; Note 'WUHistory' $_.Exception.Message }
$cbsPackages = @()
try {
 $cbsPackages = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages' -ErrorAction Stop | ForEach-Object {
  $name = $_.PSChildName
  if ($name -match 'KB\d{6,8}') {
   $p = Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue
   $t = $null; if ($p -and $null -ne $p.InstallTimeHigh -and $null -ne $p.InstallTimeLow) { try { $hi = [long][BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$p.InstallTimeHigh), 0); $lo = [long][BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$p.InstallTimeLow), 0); $t = [datetime]::FromFileTimeUtc(($hi -shl 32) -bor $lo) } catch {} }
   [pscustomobject]@{ Package = $name; KB = ([regex]::Match($name, 'KB\d{6,8}').Value); CurrentState = $(if ($p) { $p.CurrentState } else { $null }); InstallTimeUtc = (ToUtcText $t) }
  }
 })
 $status.CBS = "Collected ($($cbsPackages.Count))"
} catch { $status.CBS = 'Failed'; Note 'CBS' $_.Exception.Message }
# Servicing events in the Setup log: 1 = change initiated, 4 = restart needed, 2 = package reached the Installed state, 3 = change FAILED.
# v1.13: event 3 is collected; v1.11/v1.12 ignored it and treated event 4 as installed, so a failed install after restart showed as active (seen Dec 11 2026).
$setupKb = @()
try {
 $setupKb = @(Get-WinEvent -FilterHashtable @{ LogName = 'Setup'; Id = 1, 2, 3, 4 } -ErrorAction Stop | ForEach-Object {
  $k = ''; $m = [string]$_.Message
  if ($m -match '(KB\d{6,8})') { $k = $Matches[1] } elseif ($_.Properties.Count -and ([string]$_.Properties[0].Value) -match '^(KB\d{6,8})') { $k = $Matches[1] }
  if ($k) { [pscustomobject]@{ KB = $k; Id = [int]$_.Id; TimeUtc = $_.TimeCreated.ToUniversalTime(); Code = ([regex]::Match($m, '0x[0-9A-Fa-f]{8}')).Value } }
 })
 $status.SetupLog = "Collected ($($setupKb.Count))"
} catch { $status.SetupLog = $(if ($_.Exception.Message -match 'No events were found') { 'NoEvents' } else { 'Failed: ' + $_.Exception.Message }) }
$pendingReboot = $false; $pendingReasons = @()
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pendingReboot = $true; $pendingReasons += 'CBS' }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pendingReboot = $true; $pendingReasons += 'WindowsUpdate' }
$smKey = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction SilentlyContinue
if ($smKey -and $smKey.PSObject.Properties['PendingFileRenameOperations'] -and $smKey.PendingFileRenameOperations) { $pendingReboot = $true; $pendingReasons += 'PendingFileRename' }

function Find-KbInstall([string]$kb, [string[]]$offeringKbs = @()) {
 # Returns evidence of installation and the earliest successful-install time from: Setup log (component KB), Windows Update
 # history (component KB, or the offering KB once the component is confirmed), CBS package time, then hotfix date only.
 if (!$kb) { return $null }
 $hf = @($hotfixes | Where-Object { $_.KB -eq $kb })
 $wu = @($wuHistory | Where-Object { $_.KB -eq $kb -and $_.Operation -eq 1 -and $_.ResultCode -in @(2, 3) } | Sort-Object DateUtc)
 $cb = @($cbsPackages | Where-Object { $_.KB -eq $kb })
 $su = @($setupKb | Where-Object { $_.KB -eq $kb })
 $suDone = @($su | Where-Object { $_.Id -eq 2 } | Sort-Object TimeUtc)   # only 'Installed' counts as installed (v1.13)
 $wuFail = @($wuHistory | Where-Object { ($_.KB -eq $kb -or $_.KB -in $offeringKbs) -and $_.Operation -eq 1 -and $_.ResultCode -in @(4, 5) })
 if (!$hf.Count -and !$wu.Count -and !$cb.Count -and !$su.Count -and !$wuFail.Count) { return $null }
 $wuOffer = @(); if ($offeringKbs.Count) { $wuOffer = @($wuHistory | Where-Object { $_.KB -in $offeringKbs -and $_.Operation -eq 1 -and $_.ResultCode -in @(2, 3) } | Sort-Object DateUtc) }
 # Failure detection: the latest failure (Setup event 3, or Windows Update history result 4 Failed / 5 Aborted) newer than the latest success
 # (Setup event 2, or history result 2/3) means the update is NOT installed, unless a newer attempt is staged (Setup event 4 after the failure).
 $fails = @(@($su | Where-Object { $_.Id -eq 3 } | ForEach-Object { [pscustomobject]@{ T = $_.TimeUtc; Code = $_.Code; S = 'SetupLog' } }) + @($wuFail | ForEach-Object { [pscustomobject]@{ T = (ParseUtc $_.DateUtc); Code = "result $($_.ResultCode)"; S = 'WindowsUpdateHistory' } }) | Where-Object { $null -ne $_.T } | Sort-Object T)
 $succ = @(@($suDone | ForEach-Object { $_.TimeUtc }) + @(@($wu) + @($wuOffer) | ForEach-Object { ParseUtc $_.DateUtc }) | Where-Object { $null -ne $_ } | Sort-Object)
 $failed = $false; $lastFail = $null
 if ($fails.Count) {
  $lastFail = $fails[-1]
  $failed = (!$succ.Count -or $lastFail.T -gt $succ[-1])
  if ($failed -and @($su | Where-Object { $_.Id -eq 4 -and $_.TimeUtc -gt $lastFail.T }).Count) { $failed = $false }
 }
 $cand = @()
 if ($suDone.Count) { $cand += [pscustomobject]@{ T = $suDone[0].TimeUtc; S = 'SetupLog' } }
 if ($wu.Count) { $cand += [pscustomobject]@{ T = (ParseUtc $wu[0].DateUtc); S = 'WindowsUpdateHistory' } }
 if ($wuOffer.Count) { $cand += [pscustomobject]@{ T = (ParseUtc $wuOffer[0].DateUtc); S = "WindowsUpdateHistory(offering $($wuOffer[0].KB))" } }
 $time = $null; $timeSource = ''
 $cand = @($cand | Where-Object { $null -ne $_.T } | Sort-Object T)
 if ($cand.Count) { $time = $cand[0].T; $timeSource = $cand[0].S }
 elseif (@($cb | Where-Object { $_.InstallTimeUtc }).Count) { $time = ParseUtc (@($cb | Where-Object { $_.InstallTimeUtc } | Sort-Object InstallTimeUtc)[0].InstallTimeUtc); $timeSource = 'CBSPackage' }
 elseif ($hf.Count -and $hf[0].InstalledOnLocalDate) { $timeSource = 'HotfixDateOnly' }
 # Servicing that finished during the restart (event 2 shortly after boot, after a restart-needed event 4) marks the conservative activation time.
 $finishedAfterBoot = $null
 # A 'restart needed' (Setup event 4) for this KB after the last boot, not yet followed by event 2, means this fix itself awaits a restart.
 $restartNeededAfterBoot = $false
 if ($lastBootUtc) { $r4 = @($su | Where-Object { $_.Id -eq 4 -and $_.TimeUtc -gt $lastBootUtc } | Sort-Object TimeUtc); if ($r4.Count) { $restartNeededAfterBoot = -not @($su | Where-Object { $_.Id -eq 2 -and $_.TimeUtc -gt $r4[-1].TimeUtc }).Count } }
 if ($lastBootUtc) { $fa = @($su | Where-Object { $_.Id -eq 2 -and $_.TimeUtc -ge $lastBootUtc -and $_.TimeUtc -le $lastBootUtc.AddMinutes(60) } | Sort-Object TimeUtc); if ($fa.Count) { $finishedAfterBoot = $fa[0].TimeUtc } }
 return [pscustomobject]@{ KB = $kb; InHotfixList = [bool]$hf.Count; InWUHistory = [bool]($wu.Count -or $wuOffer.Count); InCBS = [bool]$cb.Count; InSetupLog = [bool]$su.Count; InstallTimeUtc = $time; InstallTimeSource = $timeSource; Failed = $failed; LastFailureUtc = $(if ($lastFail) { $lastFail.T } else { $null }); FailureDetail = $(if ($lastFail) { "$($lastFail.S) $($lastFail.Code)".Trim() } else { '' }); FinishedAfterBootUtc = $finishedAfterBoot; RestartNeededAfterBoot = $restartNeededAfterBoot; HotfixLocalDate = $(if ($hf.Count) { $hf[0].InstalledOnLocalDate } else { '' }) }
}
# v1.17: the .NET fix is decided by the System.Web.dll FILE BUILD, not by the December KB number. A later .NET cumulative update
# (the next is due January 12, 2027) supersedes the December component KBs but carries the same or a higher System.Web.dll build,
# so a KB-map check would report a patched server as NotFound. First fixed builds per servicing branch (file version):
# .NET 4.8.1 = 4.8.9366.0, .NET 4.8 = 4.8.4813.0 (December 8 2026 updates for CVE-2026-142748; System.Web.dll on every patched
# server in the v1.16 fleet run of Dec 15 2026). The 4.6.2 to 4.7.2 branch (4.7.x files) has no confirmed build, so it stays NotMapped
# (fix not verified, never Critical) until Microsoft's file list confirms one. Patch state is two-way (Dec 15 2026):
# ActiveVerified = OK; any other value means the fix is still needed (the value only says why). Update failures are not judged.
function Get-SystemWebFixedBuild([version]$v) {
 if ($null -eq $v -or $v.Major -ne 4) { return $null }
 if ($v.Minor -eq 8 -and $v.Build -ge 9000) { return [version]'4.8.9366.0' }
 if ($v.Minor -eq 8) { return [version]'4.8.4813.0' }
 return $null
}
$swCopies = [System.Collections.Generic.List[object]]::new()
foreach ($swRel in @('Microsoft.NET\assembly\GAC_64\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll', 'Microsoft.NET\assembly\GAC_32\System.Web\v4.0_4.0.0.0__b03f5f7f11d50a3a\System.Web.dll', 'Microsoft.NET\Framework64\v4.0.30319\System.Web.dll', 'Microsoft.NET\Framework\v4.0.30319\System.Web.dll')) {
 $swPath = Join-Path $env:WINDIR $swRel
 if (!(Test-Path -LiteralPath $swPath)) { continue }
 try {
  $swItem = Get-Item -LiteralPath $swPath; $swVi = $swItem.VersionInfo
  $swVer = [version]::new($swVi.FileMajorPart, $swVi.FileMinorPart, $swVi.FileBuildPart, $swVi.FilePrivatePart)
  $swFixed = Get-SystemWebFixedBuild $swVer
  $swCopies.Add([pscustomobject]@{ Path = $swPath; FileVersion = [string]$swVer; FixedBuild = $(if ($swFixed) { [string]$swFixed } else { 'NotMapped' }); Fixed = [bool]($swFixed -and $swVer -ge $swFixed); Version = $swVer; Mapped = [bool]$swFixed })
 } catch { $swCopies.Add([pscustomobject]@{ Path = $swPath; FileVersion = "read error: $($_.Exception.Message)"; FixedBuild = ''; Fixed = $false; Version = $null; Mapped = $false }) }
}
$swRead = @($swCopies | Where-Object { $null -ne $_.Version })
$swBelow = @($swRead | Where-Object { $_.Mapped -and !$_.Fixed })
$swUnmapped = @($swRead | Where-Object { !$_.Mapped })
$pfroSystemWeb = [bool]($smKey -and $smKey.PSObject.Properties['PendingFileRenameOperations'] -and ((@($smKey.PendingFileRenameOperations) -join ' ') -match '(?i)System\.Web\.dll'))
$patch = [ordered]@{ OSFamily = $osFamily; DotNetVersion = $dotNetVersion; DotNetRelease = $installedRelease; DotNetExpectedKB = ''; DotNetStatus = 'Unknown'; DotNetFixedBuild = ''; DotNetFileBuild = ''; DotNetFileCheck = @($swCopies | ForEach-Object { "$($_.Path) $($_.FileVersion) (fixed from $($_.FixedBuild))" }); DotNetInstallUtc = ''; DotNetInstallSource = ''; DotNetActiveSinceUtc = ''; DotNetActiveSinceSource = '';
 DotNetLastFailureUtc = ''; DotNetFailureDetail = ''; OobKB = ''; OobStatus = 'Unknown'; OobRequiredBuild = ''; OobLastFailureUtc = ''; OobFailureDetail = ''; RunningBuild = "$build.$ubr"; LastBootUtc = (ToUtcText $lastBootUtc); PendingReboot = $pendingReboot; PendingReasons = ($pendingReasons -join ','); Notes = @() }
if ($swRead.Count) { $swLow = @($swRead | Sort-Object Version)[0]; $patch.DotNetFileBuild = $swLow.FileVersion; $patch.DotNetFixedBuild = $swLow.FixedBuild }
if ($dotNetKbMap.ContainsKey($osFamily)) {
 # December component KB: kept as install-time evidence and for the report; it no longer decides whether the fix is installed.
 $key = if ($dotNetKbMap[$osFamily].ContainsKey($dotNetVersion)) { $dotNetVersion } elseif ($dotNetKbMap[$osFamily].ContainsKey('older')) { 'older' } else { '' }
 $ev = $null; if ($key) { $patch.DotNetExpectedKB = $dotNetKbMap[$osFamily][$key]; $ev = Find-KbInstall $patch.DotNetExpectedKB $dotNetOfferingKbs }
 if ($ev) { $patch.DotNetLastFailureUtc = (ToUtcText $ev.LastFailureUtc); $patch.DotNetFailureDetail = $ev.FailureDetail }
 if (!$swRead.Count) { $patch.DotNetStatus = 'Unknown'; $patch.Notes += 'System.Web.dll (.NET Framework 4.x) was not found or could not be read, so the CVE-2026-142748 fix cannot be checked.' }
 elseif ($swUnmapped.Count) { $patch.DotNetStatus = 'NotMapped'; $patch.Notes += "System.Web.dll $(@($swUnmapped | ForEach-Object FileVersion) -join ', ') is on a .NET servicing branch with no mapped fixed build; verify in the Security Update Guide." }
 elseif ($swBelow.Count) {
  # The file is still below the fixed build. Only a staged update waiting for its restart is reported differently; it is still not in effect.
  $staged = $pendingReboot -and ($pfroSystemWeb -or ($ev -and $ev.InstallTimeUtc -and (!$lastBootUtc -or $ev.InstallTimeUtc -gt $lastBootUtc)) -or ($ev -and $ev.RestartNeededAfterBoot))
  if ($staged) { $patch.DotNetStatus = 'InstalledRestartPending'; $patch.Notes += "System.Web.dll is still $($patch.DotNetFileBuild) (fixed from $($patch.DotNetFixedBuild)); the update is staged and takes effect at the pending restart ($($pendingReasons -join ','))." }
  else { $patch.DotNetStatus = 'NotFound'; $patch.Notes += "System.Web.dll $(@($swBelow | ForEach-Object { "$($_.FileVersion) ($($_.Path))" }) -join '; ') is below the fixed build $($patch.DotNetFixedBuild): the CVE-2026-142748 fix is not installed." }
 }
 else {
  # Every copy is at or above the fixed build. Install time: the December KB records, else the earliest successful .NET Framework
  # update in Windows Update history since the fix was released (a later cumulative update carries the same fix).
  $instUtc = $null; $instSrc = ''; $instKb = ''; $instRestartNeeded = $false
  if ($ev -and $ev.InstallTimeUtc) { $instUtc = $ev.InstallTimeUtc; $instSrc = $ev.InstallTimeSource; $instKb = $ev.KB; $instRestartNeeded = $ev.RestartNeededAfterBoot }
  else {
   $netWu = @($wuHistory | Where-Object { $_.Title -match '(?i)\.NET Framework' -and $_.Operation -eq 1 -and $_.ResultCode -in @(2, 3) -and $_.DateUtc -and (ParseUtc $_.DateUtc) -ge $dotNetFixReleaseUtc } | Sort-Object DateUtc)
   if ($netWu.Count) { $instUtc = ParseUtc $netWu[0].DateUtc; $instSrc = "WindowsUpdateHistory(.NET update $($netWu[0].KB))"; $instKb = $netWu[0].KB }
  }
  if ($instUtc) { $patch.DotNetInstallUtc = (ToUtcText $instUtc); $patch.DotNetInstallSource = $instSrc }
  if ($instUtc -and $lastBootUtc -and $lastBootUtc -gt $instUtc -and !$instRestartNeeded) {
   $patch.DotNetStatus = 'ActiveVerified'
   # v1.14: the fix took effect at the FIRST restart after the install, not the latest one.
   $boots = @(Get-BootTimesSince ($instUtc.AddMinutes(-60)))
   $since = $null
   # Servicing that finished during a restart: Setup 'installed' (2) within 60 minutes after a restart, and a 'restart needed' (4) for this
   # KB before that restart. Without the earlier event 4 the install may have happened after the restart, so it is not treated this way.
   $b0 = @($boots | Where-Object { $_ -le $instUtc -and $_ -ge $instUtc.AddMinutes(-60) })
   if ($instSrc -eq 'SetupLog' -and $b0.Count -and @($setupKb | Where-Object { $_.KB -eq $instKb -and $_.Id -eq 4 -and $_.TimeUtc -lt $b0[-1] }).Count) {
    $since = $instUtc; $patch.DotNetActiveSinceSource = 'Servicing completed during a restart (Setup log completion time, conservative)'
   }
   if (!$since) { $b1 = @($boots | Where-Object { $_ -gt $instUtc }); if ($b1.Count) { $since = $b1[0]; $patch.DotNetActiveSinceSource = 'First restart after the install (System log Kernel-General 12)' } }
   if (!$since) { $since = $lastBootUtc; $patch.DotNetActiveSinceSource = 'Latest restart (no earlier restart record after the install in the System log)' }
   $fin = @($setupKb | Where-Object { $_.KB -eq $instKb -and $_.Id -eq 2 -and $_.TimeUtc -gt $since -and $_.TimeUtc -le $since.AddMinutes(60) } | Sort-Object TimeUtc)
   if ($fin.Count) { $since = $fin[0].TimeUtc; $patch.DotNetActiveSinceSource += '; servicing completed during that restart (Setup log time, conservative)'; $patch.Notes += 'Servicing completed during the restart; activation time is the Setup log completion time (conservative).' }
   $patch.DotNetActiveSinceUtc = (ToUtcText $since)
  }
  elseif ($pendingReboot -or $instRestartNeeded) { $patch.DotNetStatus = 'InstalledRestartPending'; $patch.Notes += "System.Web.dll $($patch.DotNetFileBuild) is in place; a restart is pending ($($pendingReasons -join ',')) and the fix is not verified active until the server restarts." }
  elseif ($instUtc) { $patch.DotNetStatus = 'InstalledActivationUnknown'; $patch.Notes += 'Installed after the last restart; .NET fixes need a restart (or every IIS application pool and .NET process restarted) to take effect.' }
  else { $patch.DotNetStatus = 'InstalledActivationUnknown'; $patch.Notes += "System.Web.dll $($patch.DotNetFileBuild) is in place, but no install record (Setup log, Windows Update history) dates it, so activation cannot be verified. A restart, then a re-run, settles it." }
 }
} else { $patch.DotNetStatus = 'NotMapped'; $patch.Notes += "Windows build $build is not a Windows Server release with a listed fix for CVE-2026-142748; treat the .NET fix as not in place." }
if ($oobMap.ContainsKey($osFamily)) {
 $o = $oobMap[$osFamily]; $patch.OobKB = $o.KB; $patch.OobRequiredBuild = "$build.$($o.UBR)"
 $buildOk = ($ubr -ge $o.UBR) -or ($o.HotpatchUBR -and $ubr -ge $o.HotpatchUBR -and [bool](Find-KbInstall $o.HotpatchKB))
 $ev = Find-KbInstall $o.KB
 if ($ev) { $patch.OobLastFailureUtc = (ToUtcText $ev.LastFailureUtc); $patch.OobFailureDetail = $ev.FailureDetail }
 # The running build (UBR) only changes once the update is in effect, so a qualifying build is active even if another restart is pending.
 if ($buildOk) { $patch.OobStatus = 'ActiveVerified'; if ($pendingReboot) { $patch.Notes += "Running build $build.$ubr meets the OOB minimum; the pending restart ($($pendingReasons -join ',')) is for something else." } }
 elseif ($pendingReboot -and $ev) { $patch.OobStatus = 'InstalledRestartPending'; $patch.Notes += "$($o.KB) is in update records and a restart is pending; running build $build.$ubr is below $build.$($o.UBR), so the IIS update is not in effect until the server restarts." }
 elseif ($ev) { $patch.OobStatus = 'NotActive'; $patch.Notes += "$($o.KB) appears in update records but running build $build.$ubr is below $build.$($o.UBR) and no restart is pending: the update is not in effect." }
 else { $patch.OobStatus = 'NotFound' }
}
$systemWeb = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'
if (Test-Path -LiteralPath $systemWeb) { $f = Get-Item -LiteralPath $systemWeb; $patch.SystemWebVersion = $f.VersionInfo.FileVersion; $patch.SystemWebLastWriteUtc = (ToUtcText $f.LastWriteTimeUtc) }
# Exposure window: from fix release / review start until .NET fix activation (or now).
$exposureEndUtc = if ($patch.DotNetActiveSinceUtc) { ParseUtc $patch.DotNetActiveSinceUtc } else { $nowUtc }
$patchRows = [System.Collections.Generic.List[object]]::new()
foreach ($w in $wuHistory) { if ($w.DateUtc -and (ParseUtc $w.DateUtc) -ge $reviewStart.AddDays(-7)) { $patchRows.Add([pscustomobject]@{ Source = 'WUHistory'; TimeUtc = $w.DateUtc; KB = $w.KB; Detail = "$($w.Title) (Result $($w.ResultCode))" }) } }
foreach ($c in $cbsPackages) { if ($c.InstallTimeUtc -and (ParseUtc $c.InstallTimeUtc) -ge $reviewStart.AddDays(-7)) { $patchRows.Add([pscustomobject]@{ Source = 'CBS'; TimeUtc = $c.InstallTimeUtc; KB = $c.KB; Detail = "$($c.Package) state $($c.CurrentState)" }) } }
foreach ($h in $hotfixes) { $patchRows.Add([pscustomobject]@{ Source = 'Hotfix(date only, local)'; TimeUtc = $h.InstalledOnLocalDate; KB = $h.KB; Detail = $h.Description }) }

# ===================================================================================
Step 'IIS logs: exploit requests (file-by-file)'
$iisHits = [System.Collections.Generic.List[object]]::new()
$iisLow = [System.Collections.Generic.List[object]]::new()     # v1.14: lower-tier request shapes (listed, not findings)
$r206 = @{}; $r206Count = 0                                  # v1.15: 206 (partial content) responses by client, for the iis2bleed pattern
$iisFiles = [System.Collections.Generic.List[object]]::new()
$hitIps = New-Object 'System.Collections.Generic.HashSet[string]'
# v1.17: totals over EVERY exploit-shaped request, not only the listed ones. On a busy server (v1.16) the -MaxIisHits list cap also cut the
# count, last time, status counts, source addresses and focus windows, and pre-fix clusters were skipped.
$hitStats = @{ Total = 0; FirstUtc = $null; LastUtc = $null; Status = @{}; Folder = @{}; Times = [System.Collections.Generic.List[datetime]]::new() }
function AddHitStat($t, [string]$ip, [string]$st, [string]$folder) {
 $hs = $script:hitStats; $hs['Total'] = $hs['Total'] + 1
 if ($t) { if ($hs['Times'].Count -lt 200000) { $hs['Times'].Add([datetime]$t) }; if (!$hs['FirstUtc'] -or $t -lt $hs['FirstUtc']) { $hs['FirstUtc'] = $t }; if (!$hs['LastUtc'] -or $t -gt $hs['LastUtc']) { $hs['LastUtc'] = $t } }
 $sk = if ($st) { $st } else { '-' }; $hs['Status'][$sk] = 1 + [int]$hs['Status'][$sk]
 $hs['Folder'][$folder] = 1 + [int]$hs['Folder'][$folder]
 if ($ip -and $script:hitIps.Count -lt 10000) { [void]$script:hitIps.Add($ip) }
}
$rxMarker = '(?i)NEMESIIS|X-NemesIIS|__NEM_|\bNMS:[0-9a-f]{8,}'
# v1.17: U+2029 (paragraph separator) and U+FF02 (fullwidth quotation mark), raw, UTF-8 percent-encoded and %u-encoded. Seen in Dec 2026:
# 16 real requests on one server used U+FF02 and were caught only by the X-NemesIIS marker.
$rxBreakout = '(?i)(\u201C|\u201D|%E2%80%9[CD]|\u2028|\u2029|%E2%80%A[89]|\uFF02|%EF%BC%82|%u201[CD]|%u202[89]|%uFF02)'
$rxCarrier = '(?i)(WinSxS|aspnet_webadmin|(/\.\.\.){3,})'
$rxHuntressPath = '(?i)(/\.\.\.){7,8}/Windows/WinSxS/[^/]*aspnet_webadmin_b03f5f7f11d50a3a[^/]*/default\.aspx'
$rxReadback = '(?i)(^|/)o_[a-z0-9]{6}\.txt'
# v1.14 (Microsoft Security Blog, Dec 11 2026): Exchange Auth Certificate export path, and CVE-2026-105519 request shapes.
$rxExchCert = '(?i)Services\.wssecurity/x509cert'
$rxCookieless = '(?i)\(x\('
$rxTravRaw = '(?i)%2e%2e|%5c%2e%2e'
$rxTravDec = '/\.\.\?|\\\.\.\\\.\.'
function Split-IisLine([string]$line, [string[]]$fields) {
 $p = $line.Split(' ')
 if ($p.Count -ne $fields.Count) {
  $si = [Array]::IndexOf($fields, 'cs-uri-stem')
  if ($si -lt 0 -or $p.Count -lt $fields.Count) { return $null }
  $after = $fields.Count - $si - 1
  $p = @($p[0..($si - 1)]) + @(($p[$si..($p.Count - $after - 1)]) -join ' ') + @($p[($p.Count - $after)..($p.Count - 1)])
 }
 $h = @{}; for ($i = 0; $i -lt $fields.Count; $i++) { $h[$fields[$i]] = $p[$i] }; return $h
}
$logFiles = @()
foreach ($d in @($logDirs | Select-Object -Unique)) {
 if (Test-Path -LiteralPath $d) { $logFiles += @(Get-ChildItem -LiteralPath $d -Filter '*.log' -File -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $reviewStart.AddDays(-1) }) }
}
$logFiles = @($logFiles | Sort-Object FullName -Unique | Sort-Object LastWriteTimeUtc | Select-Object -Last $MaxIisLogFiles)
$status.IISLogFiles = "$($logFiles.Count) files in window"
if ($iisInstalled -and !$logFiles.Count) { Note 'IISLogs' 'IIS is installed but no log files were found in the review window' }
$n = 0
foreach ($f in $logFiles) {
 $n++; Write-Host ("  IIS log {0}/{1}: {2}" -f $n, $logFiles.Count, $f.FullName) -ForegroundColor DarkCyan
 $fields = @(); $lines = 0; $fileHits = 0; $state = 'Read'
 try {
  $fs = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
  $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)
  try {
   while ($null -ne ($line = $sr.ReadLine())) {
    if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(9).Trim().Split(' '); continue }
    if ($line.StartsWith('#') -or !$line) { continue }
    $lines++
    if ($line.IndexOf(' 206 ', [StringComparison]::Ordinal) -ge 0 -and $fields.Count -and $r206Count -lt 200000) {
     $r6 = Split-IisLine $line $fields
     if ($r6 -and [string]$r6['sc-status'] -eq '206' -and $r6['c-ip']) {
      $t6 = $null; try { $t6 = [datetime]::ParseExact("$($r6['date']) $($r6['time'])", 'yyyy-MM-dd HH:mm:ss', $Inv, [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal') } catch {}
      if ($t6 -and $t6 -ge $reviewStart) { $k6 = [string]$r6['c-ip']; if (!$r206.ContainsKey($k6)) { $r206[$k6] = [System.Collections.Generic.List[datetime]]::new() }; $r206[$k6].Add($t6); $r206Count++ }
     }
    }
    if ($line.IndexOf('NEMESIIS', [StringComparison]::OrdinalIgnoreCase) -lt 0 -and $line.IndexOf('WinSxS', [StringComparison]::OrdinalIgnoreCase) -lt 0 -and $line.IndexOf('o_', [StringComparison]::Ordinal) -lt 0 -and $line.IndexOf([char]0x201D) -lt 0 -and $line.IndexOf('%E2%80%9', [StringComparison]::OrdinalIgnoreCase) -lt 0 -and $line.IndexOf('(x(', [StringComparison]::OrdinalIgnoreCase) -lt 0 -and $line.IndexOf('..', [StringComparison]::Ordinal) -lt 0 -and $line.IndexOf('%2e', [StringComparison]::OrdinalIgnoreCase) -lt 0 -and $line.IndexOf('%5c', [StringComparison]::OrdinalIgnoreCase) -lt 0 -and $line.IndexOf('wssecurity', [StringComparison]::OrdinalIgnoreCase) -lt 0 -and $line.IndexOf('//////////', [StringComparison]::Ordinal) -lt 0 -and $line.IndexOf('~', [StringComparison]::Ordinal) -lt 0 -and $line.IndexOf('%7e', [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
    $decoded = $line; try { $decoded = [Uri]::UnescapeDataString($line) } catch {}
    $rule = $null; $tier = $null; $low = $null; $r = $null
    if ($line -match $rxMarker -or $decoded -match $rxMarker) { $rule = 'IIS-REQ-NEMESIIS-MARKER'; $tier = 'Attempt' }
    elseif (($decoded -match $rxBreakout) -and ($decoded -match $rxCarrier)) { $rule = 'IIS-REQ-NEMESIIS-SHAPE'; $tier = 'Attempt' }
    elseif ($decoded -match $rxHuntressPath) { $rule = 'IIS-REQ-HUNTRESS-PATH'; $tier = 'Attempt' }
    elseif ($decoded -match $rxExchCert) { $rule = 'IIS-REQ-EXCHANGE-CERT-EXPORT'; $tier = 'Attempt' }
    elseif ($decoded -match $rxReadback) { $rule = 'IIS-REQ-OUTPUT-READBACK'; $tier = 'Suspicious' }
    if (!$rule) {
     # v1.14: CVE-2026-105519 shapes are judged on stem + '?' + query (as Microsoft's hunting query builds it).
     if ($fields.Count) { $r = Split-IisLine $line $fields }
     $uRaw = if ($r) { ([string]$r['cs-uri-stem']) + '?' + ([string]$r['cs-uri-query']) } else { $line }
     $uDec = $uRaw; try { $uDec = [Uri]::UnescapeDataString($uRaw) } catch {}
     $trav = ($uRaw -match $rxTravRaw) -or ($uDec -match $rxTravDec)
     if ($uDec -match $rxCookieless) { $rule = 'IIS-REQ-105519-SHAPE'; $tier = 'Attempt' }
     elseif ($trav -and $uDec -match '(?i)webresource\.axd') { $rule = 'IIS-REQ-105519-TRAVERSAL-AXD'; $tier = 'Suspicious' }
     elseif ($trav) { $low = 'IIS-REQ-TRAVERSAL-SHAPE' }
     elseif (($uDec.Split('?')[0]) -match '~\d') { $low = 'IIS-REQ-SHORTNAME' }   # v1.15: 8.3 short name (iis2bleed web.config leak pattern)
     elseif ($r) {
      # Huntress: padding-only paths of 250 to 298 characters (no payload; probing the long-path behaviour).
      $stemD = [string]$r['cs-uri-stem']; try { $stemD = [Uri]::UnescapeDataString($stemD) } catch {}
      if ($stemD.Length -ge 250 -and $stemD.Length -le 298) { $core = $stemD -replace '[/.]', ''; if ($core.Length -le 10 -or $core -match '^(.)\1*$') { $low = 'IIS-REQ-PADDING-ONLY-PATH' } }
     }
    }
    if (!$rule -and !$low) { continue }
    if (!$r -and $fields.Count) { $r = Split-IisLine $line $fields }
    $ua = ''; if ($r) { $ua = [string]$r['cs(User-Agent)'] }
    $noUa = (!$ua -or $ua -eq '-')
    $t = $null; $ip = ''; $st = ''; $stem = ''; $sub = ''; $by = ''; $tt = ''; $port = ''
    if ($r) {
     try { $t = [datetime]::ParseExact("$($r['date']) $($r['time'])", 'yyyy-MM-dd HH:mm:ss', $Inv, [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal') } catch {}
     $ip = [string]$r['c-ip']; $st = [string]$r['sc-status']; $stem = [string]$r['cs-uri-stem']; $sub = [string]$r['sc-substatus']; $by = [string]$r['sc-bytes']; $tt = [string]$r['time-taken']; $port = [string]$r['s-port']
    }
    if ($tier -eq 'Attempt' -and $st -eq '200') { $tier = 'Suspicious' }   # exploit-shaped request answered 200 deserves review; status alone proves nothing
    if ($t -and $t -lt $reviewStart) { continue }
    if ($low) {
     if ($iisLow.Count -lt 2000) { $iisLow.Add([pscustomobject]@{ TimeUtc = (ToUtcText $t); ClientIP = $ip; Status = $st; Port = $port; Rule = $low; Tier = 'Info'; NoUserAgent = $noUa; File = $f.FullName; StemLength = $stem.Length; Line = (Collapse $line 1500) }) }
     continue
    }
    $fileHits++
    AddHitStat $t $ip $st (Split-Path (Split-Path $f.FullName -Parent) -Leaf)
    if ($iisHits.Count -lt $MaxIisHits -or $tier -ne 'Attempt') {   # requests answered 200 (Suspicious) are always listed
     $iisHits.Add([pscustomobject]@{ TimeUtc = (ToUtcText $t); ClientIP = $ip; Status = $st; SubStatus = $sub; Bytes = $by; TimeTakenMs = $tt; Port = $port; Rule = $rule; Tier = $tier; NoUserAgent = $noUa; File = $f.FullName; StemLength = $stem.Length; Source = 'IIS'; Reason = ''; Line = (Collapse $line 3000) })
    }
   }
  } finally { $sr.Dispose(); $fs.Dispose() }
 } catch { $state = 'Error: ' + $_.Exception.Message; Note 'IISLog' "$($f.FullName): $($_.Exception.Message)" }
 $iisFiles.Add([pscustomobject]@{ File = $f.FullName; Bytes = $f.Length; LastWriteUtc = (ToUtcText $f.LastWriteTimeUtc); Lines = $lines; Hits = $fileHits; State = $state })
}
if ($hitStats['Total'] -gt $iisHits.Count) { Note 'IISLogs' "List cap $MaxIisHits reached: $($hitStats['Total']) exploit-shaped requests counted, $($iisHits.Count) listed (requests answered 200 are always listed; totals, times, status counts, addresses and focus windows use all of them)" }
$status.IISLogs = "Scanned $($logFiles.Count) files; $($hitStats['Total']) suspicious requests ($($iisHits.Count) listed); $($iisLow.Count) lower-tier requests"
# v1.17: HTTP.sys error logs (HTTPERR). Requests that HTTP.sys rejects, or whose worker process crashed or dropped them, are not in the
# IIS log (seen Dec 2026 on an Exchange server: both IIS sites stopped, RD Gateway on 443, so HTTPERR was the only web record). Microsoft Learn, HTTP Server
# API error logging: folder = registry ErrorLoggingDir (default %SystemRoot%\System32\LogFiles) plus a subfolder HTTPERR, files
# httperr<N>.log, times in UTC, one URL field (path and query), fields in a fixed order when no #Fields line is present.
function Get-RequestRule([string]$raw, [string]$dec) {
 # The stage 3 request rules for one URL (path plus query); returns the rule ID or ''. Used for HTTPERR lines.
 if ($raw -match $rxMarker -or $dec -match $rxMarker) { return 'IIS-REQ-NEMESIIS-MARKER' }
 if (($dec -match $rxBreakout -or $raw -match $rxBreakout) -and $dec -match $rxCarrier) { return 'IIS-REQ-NEMESIIS-SHAPE' }
 if ($dec -match $rxHuntressPath) { return 'IIS-REQ-HUNTRESS-PATH' }
 if ($dec -match $rxExchCert) { return 'IIS-REQ-EXCHANGE-CERT-EXPORT' }
 if ($dec -match $rxReadback) { return 'IIS-REQ-OUTPUT-READBACK' }
 if ($dec -match $rxCookieless) { return 'IIS-REQ-105519-SHAPE' }
 if ((($raw -match $rxTravRaw) -or ($dec -match $rxTravDec)) -and $dec -match '(?i)webresource\.axd') { return 'IIS-REQ-105519-TRAVERSAL-AXD' }
 return ''
}
$httpErrDir = Join-Path $env:WINDIR 'System32\LogFiles\HTTPERR'
try { $eld = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -Name ErrorLoggingDir -ErrorAction Stop).ErrorLoggingDir; if ($eld) { $httpErrDir = Join-Path ([Environment]::ExpandEnvironmentVariables($eld)) 'HTTPERR' } } catch { $eld = '' }   # value absent: default folder
$httpErrDefaultFields = @('date', 'time', 'c-ip', 'c-port', 's-ip', 's-port', 'cs-version', 'cs-method', 'cs-uri', 'sc-status', 's-siteid', 's-reason', 's-queuename')
$httpErrFiles = @(); if (Test-Path -LiteralPath $httpErrDir) { $httpErrFiles = @(Get-ChildItem -LiteralPath $httpErrDir -Filter 'httperr*.log' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $reviewStart.AddDays(-1) } | Sort-Object LastWriteTimeUtc | Select-Object -Last $MaxIisLogFiles) }
$httpErrAbandoned = [System.Collections.Generic.List[datetime]]::new()   # reason Connection_Abandoned_By_AppPool: the worker process crashed or dropped the request
$httpErr = [ordered]@{ Folder = $httpErrDir; Files = $httpErrFiles.Count; Lines = 0; Matches = 0; AbandonedByAppPool = 0; State = $(if (Test-Path -LiteralPath $httpErrDir) { 'Read' } else { 'FolderNotFound' }) }
foreach ($f in $httpErrFiles) {
 $fields = $httpErrDefaultFields; $lines = 0; $fileHits = 0; $state = 'Read'
 try {
  $fs = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
  $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)
  try {
   while ($null -ne ($line = $sr.ReadLine())) {
    if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(9).Trim().Split(' '); continue }
    if ($line.StartsWith('#') -or !$line) { continue }
    $lines++
    $hp = $line.Split(' '); $he = @{}; for ($i = 0; $i -lt [Math]::Min($fields.Count, $hp.Count); $i++) { $he[$fields[$i]] = $hp[$i] }
    $t = $null; try { $t = [datetime]::ParseExact("$($he['date']) $($he['time'])", 'yyyy-MM-dd HH:mm:ss', $Inv, [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal') } catch { $t = $null }
    if ($t -and $t -lt $reviewStart) { continue }
    $reason = [string]$he['s-reason']
    if ($reason -eq 'Connection_Abandoned_By_AppPool' -and $t) { $httpErrAbandoned.Add($t) }
    $uri = [string]$he['cs-uri']; if (!$uri -or $uri -eq '-') { continue }
    $dec = $uri; try { $dec = [Uri]::UnescapeDataString($uri) } catch { $dec = $uri }
    $rule = Get-RequestRule $uri $dec
    if (!$rule) { continue }
    $tier = if ($rule -in @('IIS-REQ-OUTPUT-READBACK', 'IIS-REQ-105519-TRAVERSAL-AXD')) { 'Suspicious' } else { 'Attempt' }
    $ip = [string]$he['c-ip']; $st = [string]$he['sc-status']
    $fileHits++
    AddHitStat $t $ip $st 'HTTPERR'
    if ($iisHits.Count -lt $MaxIisHits -or $tier -ne 'Attempt') {   # requests answered 200 (Suspicious) are always listed
     $iisHits.Add([pscustomobject]@{ TimeUtc = (ToUtcText $t); ClientIP = $ip; Status = $st; SubStatus = ''; Bytes = ''; TimeTakenMs = ''; Port = [string]$he['s-port']; Rule = $rule; Tier = $tier; NoUserAgent = $false; File = $f.FullName; StemLength = $uri.Split('?')[0].Length; Source = 'HTTPERR'; Reason = $reason; Line = (Collapse $line 3000) })
    }
   }
  } finally { $sr.Dispose(); $fs.Dispose() }
 } catch { $state = 'Error: ' + $_.Exception.Message; Note 'HTTPERR' "$($f.FullName): $($_.Exception.Message)" }
 $httpErr.Lines += $lines; $httpErr.Matches += $fileHits
 $iisFiles.Add([pscustomobject]@{ File = $f.FullName; Bytes = $f.Length; LastWriteUtc = (ToUtcText $f.LastWriteTimeUtc); Lines = $lines; Hits = $fileHits; State = $state })
}
$httpErr.AbandonedByAppPool = $httpErrAbandoned.Count
$status.HTTPERR = "$($httpErr.State): $($httpErrFiles.Count) files, $($httpErr.Matches) exploit-shaped requests, $($httpErrAbandoned.Count) requests abandoned by a worker process"
# v1.15: iis2bleed (CVE-2026-145705) request pattern: a 404 for an 8.3 short name such as WEB~1.CON, then a 206 to the same client
# (University of Michigan Safe Computing alert, Dec 9 2026). A short-name request alone is not proof of exploitation.
$bleedCount = 0
if ($r206Count -ge 200000) { Note 'iis2bleed' '206 response tracking cap reached; the short-name check may be incomplete' }
foreach ($s in @($iisLow | Where-Object { $_.Rule -eq 'IIS-REQ-SHORTNAME' -and $_.TimeUtc -and $_.ClientIP })) {
 if (!$r206.ContainsKey([string]$s.ClientIP)) { continue }
 $s0 = ParseUtc $s.TimeUtc
 $nx = @($r206[[string]$s.ClientIP] | Where-Object { $_ -ge $s0 -and ($_ - $s0).TotalSeconds -le 600 })
 if ($nx.Count) {
  $bleedCount++
  if ($bleedCount -le 20) { AddFinding 'Suspicious' 'IIS-IIS2BLEED-SHORTNAME-THEN-206' 'BuiltIn:IISLog' $s0 "Short-name request (status $($s.Status)) from $($s.ClientIP), then $($nx.Count) partial-content (206) response(s) to the same client within 10 minutes: the iis2bleed request pattern. A short-name request alone is not proof; check what the 206 responses served." 'Targeted\IIS-LowTier-Requests.csv' }
 }
}
if ($bleedCount -gt 20) { Note 'iis2bleed' "$bleedCount short-name and 206 coincidences; only the first 20 are listed as findings" }
# All requests from the source IPs of exploit requests (context for the analyst), second pass only when needed.
$ipActivity = [System.Collections.Generic.List[object]]::new()
if ($hitIps.Count) {
 foreach ($f in $logFiles) {
  try {
   $fs = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
   $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)
   try { while ($null -ne ($line = $sr.ReadLine())) { if ($ipActivity.Count -ge 5000) { break }; if ($line.StartsWith('#')) { continue }; foreach ($ip in $hitIps) { if ($line.Contains(" $ip ")) { $ipActivity.Add([pscustomobject]@{ File = $f.Name; Line = (Collapse $line 1500) }); break } } } } finally { $sr.Dispose(); $fs.Dispose() }
  } catch {}
 }
}
foreach ($h in $iisHits) { if ($h.Source -eq 'HTTPERR') { AddFinding $h.Tier $h.Rule 'BuiltIn:HTTPERR' (ParseUtc $h.TimeUtc) ("{0} status {1} from {2} (HTTP.sys error log {3}, reason {4})" -f $h.Rule, $h.Status, $h.ClientIP, (Split-Path $h.File -Leaf), $h.Reason) 'Targeted\IIS-Exploit-Requests.csv' } else { AddFinding $h.Tier $h.Rule 'BuiltIn:IISLog' (ParseUtc $h.TimeUtc) ("{0} status {1} from {2} ({3})" -f $h.Rule, $h.Status, $h.ClientIP, (Split-Path $h.File -Leaf)) 'Targeted\IIS-Exploit-Requests.csv' } }

# Focus windows: suspicious request clusters (+ explicit focus window) exported with ALL events.
$focus = [System.Collections.Generic.List[object]]::new()
$hitTimes = @($hitStats['Times'] | Sort-Object)
foreach ($ht in $hitTimes) {
 $s = $ht.AddMinutes(-$FocusPadBeforeMinutes); $e = $ht.AddMinutes($FocusPadAfterMinutes)
 if ($focus.Count -and $s -le $focus[$focus.Count - 1].End) { $focus[$focus.Count - 1].Requests++; if ($e -gt $focus[$focus.Count - 1].End) { $focus[$focus.Count - 1].End = $e } }
 else { $focus.Add([pscustomobject]@{ Start = $s; End = $e; Reason = 'IIS exploit request cluster'; Requests = 1 }) }
}
if ($focus.Count -gt $MaxFocusWindows) {
 # v1.17: clusters before the verified .NET fix activation come first (largest first), then the most recent ones. v1.16 kept only the
 # most recent clusters, so on a busy server the pre-fix attack windows were not exported.
 $fixT = ParseUtc $patch.DotNetActiveSinceUtc
 $pre = @($focus | Where-Object { !$fixT -or $_.Start -lt $fixT } | Sort-Object Requests -Descending)
 $post = @($focus | Where-Object { $fixT -and $_.Start -ge $fixT } | Sort-Object Start -Descending)
 $keep = @(@($pre) + @($post) | Select-Object -First $MaxFocusWindows | Sort-Object Start)
 Note 'Focus' "$($focus.Count) request clusters; $MaxFocusWindows exported with all events (clusters before the .NET fix activation first, largest first, then the most recent)"
 $focus.Clear(); foreach ($k in $keep) { $focus.Add($k) }
}
$fs0 = ParseUtc $FocusStartUtc; $fe0 = ParseUtc $FocusEndUtc
if ($fs0 -and $fe0 -and $fe0 -gt $fs0) { $focus.Add([pscustomobject]@{ Start = $fs0; End = $fe0; Reason = 'Explicit focus window'; Requests = '' }) }
foreach ($w in $focus) { if ($w.End -gt $nowUtc) { $w.End = $nowUtc } }

# ===================================================================================
Step 'Event-log inventory (retention and coverage)'
$channels = [ordered]@{ Security = 'Security'; System = 'System'; Application = 'Application'; PowerShell = 'Microsoft-Windows-PowerShell/Operational'; Defender = 'Microsoft-Windows-Windows Defender/Operational'; RDGateway = 'Microsoft-Windows-TerminalServices-Gateway/Operational'; Setup = 'Setup' }
$inventory = [System.Collections.Generic.List[object]]::new()
foreach ($k in $channels.Keys) {
 $name = $channels[$k]; $row = [ordered]@{ Key = $k; Channel = $name; Present = $false; Enabled = ''; RecordCount = ''; FileSizeMB = ''; MaxSizeMB = ''; LogMode = ''; OldestEventUtc = ''; NewestEventUtc = ''; CoversReviewStart = $false; Error = '' }
 try {
  $l = Get-WinEvent -ListLog $name -ErrorAction Stop
  $row.Present = $true; $row.Enabled = [string]$l.IsEnabled; $row.RecordCount = [string]$l.RecordCount; $row.FileSizeMB = [Math]::Round($l.FileSize / 1MB, 1); $row.MaxSizeMB = [Math]::Round($l.MaximumSizeInBytes / 1MB, 1); $row.LogMode = [string]$l.LogMode
  try { $o = Get-WinEvent -LogName $name -MaxEvents 1 -Oldest -ErrorAction Stop; $row.OldestEventUtc = ToUtcText $o.TimeCreated; $row.CoversReviewStart = ($o.TimeCreated.ToUniversalTime() -le $reviewStart) } catch {}
  try { $nw = Get-WinEvent -LogName $name -MaxEvents 1 -ErrorAction Stop; $row.NewestEventUtc = ToUtcText $nw.TimeCreated } catch {}
 } catch { $row.Error = $_.Exception.Message }
 $inventory.Add([pscustomobject]$row)
 if ($row.Present -and !$row.CoversReviewStart -and $row.OldestEventUtc) { Note 'Retention' "$name starts at $($row.OldestEventUtc), after the review start; earlier activity cannot be assessed from this channel" }
}
$status.Inventory = 'Collected'
function ChannelPresent([string]$k) { return [bool](@($inventory | Where-Object { $_.Key -eq $k -and $_.Present }).Count) }

# ===================================================================================
Step 'Windows events of interest (structured extract)'
$tw = TimeClause $reviewStart $reviewEnd
$w3wpPaths = @('C:\Windows\System32\inetsrv\w3wp.exe', 'C:\Windows\system32\inetsrv\w3wp.exe', 'c:\windows\system32\inetsrv\w3wp.exe', 'C:\WINDOWS\system32\inetsrv\w3wp.exe', 'C:\Windows\SysWOW64\inetsrv\w3wp.exe', 'c:\windows\syswow64\inetsrv\w3wp.exe')
$vbcPaths = @('C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe', 'C:\Windows\Microsoft.NET\Framework\v4.0.30319\vbc.exe', 'c:\windows\microsoft.net\framework64\v4.0.30319\vbc.exe', 'c:\windows\microsoft.net\framework\v4.0.30319\vbc.exe')
# One pass returns both the IIS worker STARTS (their command line names the application pool after -ap) and every process the workers
# started, so each child can be tied to its application pool by process ID (ParentPid of the child = Pid of the worker start).
$xpIisChildren = "*[System[EventID=4688 and $tw]] and *[EventData[" + ((@($w3wpPaths | ForEach-Object { "Data[@Name='ParentProcessName']='$_'" }) + @($w3wpPaths | ForEach-Object { "Data[@Name='NewProcessName']='$_'" })) -join ' or ') + ']]'
$xpCompilers = "*[System[EventID=4688 and $tw]] and *[EventData[" + (($vbcPaths | ForEach-Object { "Data[@Name='NewProcessName']='$_'" }) -join ' or ') + ']]'
$secIds = @(4697, 4698, 4699, 4719, 4720, 4722, 4724, 4728, 4732, 4756, 1102)
$xpSecPersist = "*[System[$(IdClause $secIds) and $tw]]"
$sysIds = @(7045, 104, 41, 12, 13, 1074, 6005, 6006, 6008, 19, 20, 43)
$xpSystem = "*[System[$(IdClause $sysIds) and $tw]]"
$xpAspNet = "*[System[Provider[@Name='ASP.NET 4.0.30319.0'] and $tw]]"
$xpAppCrash = "*[System[EventID=1000 and $tw]]"
$xpWas = "*[System[Provider[@Name='Microsoft-Windows-WAS'] and (Level=2 or Level=3) and $tw]]"   # v1.14: worker-process failures (WAS 5011 etc.)
$defIds = @(1006, 1007, 1008, 1015, 1116, 1117, 1118, 1119, 5001, 5004, 5007, 5010, 5012, 5013)
$xpDefender = "*[System[$(IdClause $defIds) and $tw]]"
$xpPs4104 = "*[System[EventID=4104 and $tw]]"
$xpAll = "*[System[$tw]]"

$shellNames = '^(cmd|powershell|pwsh|whoami|hostname|ipconfig|tasklist|netstat|net|net1|route|certutil|reg|findstr|find|appcmd|aspnet_regiis|systeminfo|nltest|curl|bitsadmin|mshta|rundll32|regsvr32|wscript|cscript|python\d*|pythonw|schtasks|sc|wmic|quser|query|arp|nslookup|tar|7z|rar)\.exe$'
$rxMarkerCmd = '(?i)NEMESIIS-RCE|NEMESIIS-CMD|__NEM_|echo\s+RCE:|o_[a-z0-9]{6}\.txt|set\s+/a\s+\d{8}-1|set\s+/a\s+\d{4}\+\d{4}|whoami[^|&]*>\s*\S*\\Temp\\KB\d+\.tmp'
$rxKeyCmd = '(?i)machineKey|validationKey|decryptionKey|AutoGenKey'
$rxArtexNum = '(?i)(?<![a-z0-9])artex[-_:\s]?\d+'    # v1.16: ARTEX name plus intent number (Microsoft: 'cmd /c echo artex-7421')
$rxArtexName = '(?i)(?<![a-z0-9])artex(?![a-z])'      # v1.16: ARTEX name alone
$rxReconMarkerCmd = '(?i)HELLO_|MARKER_|echo\s+"==='   # v1.14: Microsoft recon-to-payload hunting markers (w3wp children only)
$rxPsSusp = '(?i)machineKey|AutoGenKey|EdgeComponentStaging|Invoke-ConPtyShell|GodPotato|PrintSpoofer|EtherHiding|xmrig|NEMESIIS|(?<![a-z0-9])artex(?![a-z])'
$rxPsReview = '(?i)DownloadString|DownloadFile|FromBase64String.*IEX|IEX\s*\(|Net\.WebClient'
# v2.1: NemesIIS Autohunt worm (Microsoft Security Blog Dec 11 2026, "December 15, 2026, update"; ESET Dec 14 2026 for the account).
# Indicators in command lines, script blocks, task actions and exclusions: the worm's domains, payload paths, report page and name.
$rxWormIndicator = '(?i)jiancai008\.com|zhzy999\.net|trustx\.cc|vietnam852\.com|/sys/(iis|sihosts)\.exe|iispost\.php|(?<![a-z0-9])autohunt(?![a-z])'
# Loader file names (Microsoft: iis.exe, iisadmin.exe.exe, iisadmin.exe, dllhost.exe, dll.exe; the list is not exhaustive).
$rxWormLoaderName = '(?i)^(iis|iisadmin|iisadmin\.exe|dll)\.exe$'
$rxWormTaskName = '(?i)^WinDefUpd(Boot)?$'   # SYSTEM tasks every 30 minutes and at logon (Microsoft)
$wormAccountName = 'nmsadm'                     # hidden local administrator (ESET, one cluster)
function Get-WormLoaderTier([string]$path) {
 # 'Suspicious' for a loader file name. dllhost.exe is a Windows program, so it counts only outside the Windows system folders.
 if (!$path) { return '' }
 $p = [Environment]::ExpandEnvironmentVariables($path.Trim().Trim('"'))
 $leaf = ($p -split '[\\/]')[-1]
 if ($leaf -match $rxWormLoaderName) { return 'Suspicious' }
 if ($leaf -match '(?i)^dllhost\.exe$' -and $p -match '\\' -and $p -notmatch '(?i)^(\\\\\?\\|\\\?\?\\)?([a-z]:)?\\Windows\\(System32|SysWOW64|WinSxS)\\') { return 'Suspicious' }
 return ''
}
function Get-WormExclusionTier([string]$x) {
 # Microsoft: the loader adds its install paths and processes to Defender exclusions. A loader name or worm indicator is
 # 'Strong'; a bare dllhost.exe or one in the Windows system folders is 'Suspicious'; anything else ''.
 if (!$x) { return '' }
 $v = [Environment]::ExpandEnvironmentVariables($x.Trim().Trim('"')).TrimEnd('\')
 if ($v -match $rxWormIndicator) { return 'Strong' }
 $leaf = ($v -split '[\\/]')[-1]
 if ($leaf -match $rxWormLoaderName) { return 'Strong' }
 if ($leaf -match '(?i)^dllhost\.exe$') { if ($v -match '\\' -and $v -notmatch '(?i)^([a-z]:)?\\Windows\\(System32|SysWOW64)\\') { return 'Strong' }; return 'Suspicious' }
 return ''
}
function Test-PublicAddress([string]$a) {
 # True for a globally routed unicast address (not private, loopback, link-local, carrier-grade NAT, multicast or unspecified).
 $ip = $null; if (![Net.IPAddress]::TryParse($a, [ref]$ip)) { return $false }
 if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
 $b = $ip.GetAddressBytes()
 if ($b.Length -eq 4) {
  if ($b[0] -eq 0 -or $b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -ge 224) { return $false }
  if (($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127)) { return $false }
  return $true
 }
 if ($ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal -or $ip.IsIPv6Multicast -or $ip.Equals([Net.IPAddress]::IPv6Loopback) -or $ip.Equals([Net.IPAddress]::IPv6Any) -or (($b[0] -band 0xFE) -eq 0xFC)) { return $false }
 return $true
}
function Get-OutboundWebFanout($conns, [int]$min) {
 # v2.1: per process, the distinct public addresses it holds open (SynSent or Established) on ports 80 and 443 at run time.
 # The worm scans whole /16 blocks on 80 and 443 with 512 threads (Microsoft), so one process reaching many addresses at once stands out.
 $by = @{}
 foreach ($c in @($conns)) {
  if (@(80, 443) -notcontains [int]$c.RemotePort) { continue }
  if (@('SynSent', 'Established') -notcontains [string]$c.State) { continue }
  if (!(Test-PublicAddress ([string]$c.RemoteAddress))) { continue }
  $k = [string]$c.OwningProcess
  if (!$by.ContainsKey($k)) { $by[$k] = New-Object 'System.Collections.Generic.HashSet[string]' }
  [void]$by[$k].Add([string]$c.RemoteAddress)
 }
 return @($by.Keys | ForEach-Object { [pscustomobject]@{ Pid = [int]$_; Addresses = $by[$_].Count; Scanning = ($by[$_].Count -ge $min) } } | Sort-Object Addresses -Descending)
}
$events = [System.Collections.Generic.List[object]]::new()
$seen = New-Object 'System.Collections.Generic.HashSet[string]'
function AddEventRow($ev, [string]$rule, [string]$tier) {
 $key = "$($ev.LogName)|$($ev.RecordId)|$rule"; if (!$script:seen.Add($key)) { return }
 $d = Get-EventData $ev
 $acct = ''; if ($d['SubjectUserName']) { $acct = "$($d['SubjectDomainName'])\$($d['SubjectUserName'])" }
 $detail = ''; if ($ev.Id -ne 4688) { try { $detail = Collapse $ev.Message 1500 } catch {}; if (!$detail) { $detail = Collapse (($d.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join '; ') 1500 } }
 $script:events.Add([pscustomobject]@{ TimeUtc = (ToUtcText $ev.TimeCreated); Channel = $ev.LogName; Provider = $ev.ProviderName; EventId = $ev.Id; RecordId = $ev.RecordId; Rule = $rule; Tier = $tier; Account = $acct; Process = [string]$d['NewProcessName']; Pid = [string]$d['NewProcessId']; ParentProcess = [string]$d['ParentProcessName']; ParentPid = [string]$d['ProcessId']; CommandLine = (Collapse ([string]$d['CommandLine']) 2000); Detail = $detail })
}
function Get-DecodedCommand([string]$cmd) {
 # v1.16: text of PowerShell -EncodedCommand arguments (-e, -ec, -en, -enc ... -EncodedCommand; '-' or '/'), so markers inside
 # encoded commands can match. Returns '' when there is nothing to decode.
 if (!$cmd -or $cmd.Length -lt 20) { return '' }
 $out = [System.Collections.Generic.List[string]]::new()
 foreach ($m in [regex]::Matches($cmd, '(?i)(?:^|[\s"''])[-/](e[a-z]*)\s+["'']?([A-Za-z0-9+/]{16,}={0,2})')) {
  $n = $m.Groups[1].Value.ToLowerInvariant()
  if ($n -ne 'ec' -and !('encodedcommand'.StartsWith($n, [StringComparison]::Ordinal))) { continue }
  $b = $m.Groups[2].Value; $pad = (4 - $b.Length % 4) % 4; if ($pad -eq 3) { continue }
  try { $out.Add([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($b + ('=' * $pad)))) } catch {}
 }
 return ($out -join ' ')
}
function Classify4688($ev, [string]$sourceRule) {
 $d = Get-EventData $ev
 $proc = [string]$d['NewProcessName']; $parent = [string]$d['ParentProcessName']; $cmd = [string]$d['CommandLine']
 $decoded = Get-DecodedCommand $cmd
 $cmdAll = if ($decoded) { "$cmd $decoded" } else { $cmd }
 $shown = if ($decoded) { "$(Collapse $cmd 120) [decoded: $(Collapse $decoded 400)]" } else { Collapse $cmd 300 }
 $leaf = ''; if ($proc) { $leaf = (Split-Path $proc -Leaf).ToLowerInvariant() }
 $parentIsW3wp = $parent -match '(?i)\\w3wp\.exe$'
 $t = $ev.TimeCreated.ToUniversalTime()
 if ($rxSelfPath -and $cmd -match $rxSelfPath) { return }   # never flag the site's own tooling (ScanConfig SelfPathPrefixes)
 if ($cmdAll -match $rxWormIndicator) { AddEventRow $ev 'PROC-WORM-INDICATOR' 'Strong'; AddFinding 'Strong' 'PROC-WORM-INDICATOR' 'BuiltIn:Security4688' $t "$leaf parent $(Split-Path $parent -Leaf): NemesIIS Autohunt worm indicator '$([regex]::Match($cmdAll, $rxWormIndicator).Value)' in the command line: $shown" 'Targeted\Events-Of-Interest.csv'; return }
 if ($cmdAll -match $rxArtexNum) { AddEventRow $ev 'PROC-ARTEX-MARKER' 'ConfirmedExecution'; AddFinding 'ConfirmedExecution' 'PROC-ARTEX-MARKER' 'BuiltIn:Security4688' $t "$leaf parent $(Split-Path $parent -Leaf): ARTEX framework marker (name and intent number): $shown" 'Targeted\Events-Of-Interest.csv'; return }
 if ($cmdAll -match $rxMarkerCmd) { AddEventRow $ev 'PROC-NEMESIIS-MARKER' 'ConfirmedExecution'; AddFinding 'ConfirmedExecution' 'PROC-NEMESIIS-MARKER' 'BuiltIn:Security4688' $t "$leaf : $shown" 'Targeted\Events-Of-Interest.csv'; return }
 if ($cmdAll -match $rxArtexName) { AddEventRow $ev 'PROC-ARTEX-NAME' 'Strong'; AddFinding 'Strong' 'PROC-ARTEX-NAME' 'BuiltIn:Security4688' $t "$leaf parent $(Split-Path $parent -Leaf): the ARTEX framework name is in the command line: $shown" 'Targeted\Events-Of-Interest.csv'; return }
 if ($cmdAll -match $rxKeyCmd -and $leaf -match '^(findstr|find|reg|appcmd|aspnet_regiis|powershell|pwsh|cmd)\.exe$') {
  $tier = if ($parentIsW3wp) { 'Strong' } else { 'Suspicious' }
  AddEventRow $ev 'PROC-MACHINEKEY-ACCESS' $tier; AddFinding $tier 'PROC-MACHINEKEY-ACCESS' 'BuiltIn:Security4688' $t "$leaf parent $(Split-Path $parent -Leaf): $shown" 'Targeted\Events-Of-Interest.csv'; return
 }
 if ($parentIsW3wp) {
  if ($cmdAll -match $rxReconMarkerCmd) { AddEventRow $ev 'PROC-W3WP-RECON-MARKER' 'ConfirmedExecution'; AddFinding 'ConfirmedExecution' 'PROC-W3WP-RECON-MARKER' 'BuiltIn:Security4688' $t "w3wp started $leaf with a recon marker (Microsoft hunting guidance): $shown" 'Targeted\Events-Of-Interest.csv'; return }
  if ($leaf -eq 'vbc.exe') {
   $near = @($hitTimes | Where-Object { [Math]::Abs(($t - $_).TotalSeconds) -le 60 }).Count -gt 0
   $tier = if ($near) { 'Strong' } else { 'Suspicious' }; $rule = if ($near) { 'PROC-W3WP-VBC-AFTER-EXPLOIT-REQUEST' } else { 'PROC-W3WP-VBC' }
   AddEventRow $ev $rule $tier; AddFinding $tier $rule 'BuiltIn:Security4688' $t "w3wp started vbc.exe (ASP.NET VB compilation)" 'Targeted\Events-Of-Interest.csv'; return
  }
  if ($leaf -match '^(csc|cvtres|conhost)\.exe$') { AddEventRow $ev 'PROC-W3WP-COMPILE-OR-CONSOLE' 'Info'; return }
  if (Get-WormLoaderTier $proc) { AddEventRow $ev 'PROC-W3WP-WORM-LOADER' 'Strong'; AddFinding 'Strong' 'PROC-W3WP-WORM-LOADER' 'BuiltIn:Security4688' $t "w3wp started $proc (NemesIIS Autohunt loader name): $shown" 'Targeted\Events-Of-Interest.csv'; return }
  if ($leaf -match $shellNames) { AddEventRow $ev 'PROC-W3WP-SHELL-OR-DISCOVERY' 'Strong'; AddFinding 'Strong' 'PROC-W3WP-SHELL-OR-DISCOVERY' 'BuiltIn:Security4688' $t "w3wp started $leaf : $shown" 'Targeted\Events-Of-Interest.csv'; return }
  AddEventRow $ev 'PROC-W3WP-CHILD' 'Suspicious'; AddFinding 'Suspicious' 'PROC-W3WP-CHILD' 'BuiltIn:Security4688' $t "w3wp started $leaf" 'Targeted\Events-Of-Interest.csv'; return
 }
 if ($sourceRule -eq 'FocusWindow' -and $leaf -match $shellNames -and $cmd -match '(?i)\\inetpub\\|\\Windows\\Temp\\|ProgramData\\netsvc|-enc(odedcommand)?\s+[A-Za-z0-9+/=]{100,}') { AddEventRow $ev 'PROC-FOCUS-REVIEW' 'Info' }
}

if (ChannelPresent 'Security') {
 $q = Get-EventsSafe 'Security' $xpIisChildren 'Security-IISWorkersAndChildren'
 foreach ($ev in $q.Events) { $dd = Get-EventData $ev; if ([string]$dd['NewProcessName'] -match '(?i)\\w3wp\.exe$') { AddEventRow $ev 'PROC-W3WP-START' 'Info' } else { Classify4688 $ev 'IISChildren' } }
 $q = Get-EventsSafe 'Security' $xpCompilers 'Security-Compilers'; foreach ($ev in $q.Events) { Classify4688 $ev 'Compilers' }
 $q = Get-EventsSafe 'Security' $xpSecPersist 'Security-Persistence'
 foreach ($ev in $q.Events) {
  switch ($ev.Id) {
   1102 { AddEventRow $ev 'LOG-CLEARED' 'Suspicious'; AddFinding 'Suspicious' 'LOG-CLEARED' 'BuiltIn:Security1102' $ev.TimeCreated 'Security log cleared' 'Targeted\Events-Of-Interest.csv' }
   4698 { $d = Get-EventData $ev; $tn = [string]$d['TaskName']; $tLeaf = ($tn -split '\\')[-1]
    if ($tLeaf -match $rxWormTaskName -or ([string]$d['TaskContent']) -match $rxWormIndicator) { AddEventRow $ev 'PERSIST-TASK-WORM' 'Strong'; AddFinding 'Strong' 'PERSIST-TASK-WORM' 'BuiltIn:Security4698' $ev.TimeCreated "Scheduled task created: $tn (NemesIIS Autohunt task name or indicator)" 'Targeted\Events-Of-Interest.csv' }
    elseif ($tn -match '(?i)\\MicrosoftEdgeUpdateTask[0-9a-f]{4}$') { AddEventRow $ev 'PERSIST-TASK-HUNTRESS-NAME' 'Strong'; AddFinding 'Strong' 'PERSIST-TASK-HUNTRESS-NAME' 'BuiltIn:Security4698' $ev.TimeCreated $d['TaskName'] 'Targeted\Events-Of-Interest.csv' } else { AddEventRow $ev 'PERSIST-TASK-CREATED' 'Info' } }
   4720 { $d = Get-EventData $ev; if ([string]$d['TargetUserName'] -eq $wormAccountName) { AddEventRow $ev 'ACCOUNT-WORM-CREATED' 'Strong'; AddFinding 'Strong' 'ACCOUNT-WORM-CREATED' 'BuiltIn:Security4720' $ev.TimeCreated "Account $($d['TargetDomainName'])\$($d['TargetUserName']) created by $($d['SubjectDomainName'])\$($d['SubjectUserName']) (NemesIIS Autohunt account name, ESET)" 'Targeted\Events-Of-Interest.csv' } else { AddEventRow $ev 'SEC-4720' 'Info' } }
   default { AddEventRow $ev "SEC-$($ev.Id)" 'Info' }
  }
 }
 foreach ($w in $focus) { $q = Get-EventsSafe 'Security' "*[System[EventID=4688 and $(TimeClause $w.Start $w.End)]]" "Security-4688-Focus-$(XTime $w.Start)"; foreach ($ev in $q.Events) { Classify4688 $ev 'FocusWindow' } }
} else { $status.Security = 'Unavailable'; Note 'Security' 'Security channel unavailable; process evidence cannot be assessed' }
# Process-creation telemetry. 'Audit Process Creation' is off by default on Windows Server; without Security 4688 the IIS worker
# child-process, compiler and command-line checks see nothing, so an empty result must not read as clean.
$procTelemetry = [ordered]@{ Events4688 = 'Unknown'; CommandLines = 'Unknown'; CmdLinePolicy = 'Unknown'; NewestUtc = ''; Sampled = 0; LastBootUtc = (ToUtcText $lastBootUtc); Note = '' }
# v1.16: 'Include command line in process creation events' (Administrative Templates > System > Audit Process Creation).
# Microsoft Learn (ADMX_AuditSettings): HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit, ProcessCreationIncludeCmdLine_Enabled.
try {
 $clp = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -Name 'ProcessCreationIncludeCmdLine_Enabled' -ErrorAction Stop
 $procTelemetry.CmdLinePolicy = if ([int]$clp.ProcessCreationIncludeCmdLine_Enabled -eq 1) { 'Enabled' } else { "Disabled (value $($clp.ProcessCreationIncludeCmdLine_Enabled))" }
} catch { $procTelemetry.CmdLinePolicy = 'NotConfigured' }
if (ChannelPresent 'Security') {
 try {
  $p = @(Get-WinEvent -LogName 'Security' -FilterXPath '*[System[EventID=4688]]' -MaxEvents 25 -ErrorAction Stop)
  $procTelemetry.Events4688 = 'Present'; $procTelemetry.Sampled = $p.Count; $procTelemetry.NewestUtc = (ToUtcText $p[0].TimeCreated)
  # v1.15: events only from the first minutes after a restart are not auditing. This run starts wevtutil.exe at its beginning, so a
  # server that audits process creation always has a 4688 event from this run.
  if ($lastBootUtc) {
   $settle = $lastBootUtc.AddMinutes(10); $newest = $p[0].TimeCreated.ToUniversalTime()
   if ($nowUtc -lt $settle) { $procTelemetry.Events4688 = 'PresentUnconfirmed'; $procTelemetry.Note = 'Restarted less than 10 minutes before this run; continuous auditing cannot be confirmed yet.' }
   elseif ($newest -le $settle) { $procTelemetry.Events4688 = 'StartupOnly'; $procTelemetry.Note = "The newest 4688 event ($(ToUtcText $newest)) is from the first minutes after the last restart ($(ToUtcText $lastBootUtc)); process creation is not being audited now." }
  }
  $procTelemetry.CommandLines = if (@($p | Where-Object { [string](Get-EventData $_)['CommandLine'] }).Count) { 'Present' } else { 'NotRecorded' }
 } catch {
  if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $_.Exception.Message -match 'No events were found') { $procTelemetry.Events4688 = 'NotRecorded'; $procTelemetry.CommandLines = 'NotRecorded' }
  else { $procTelemetry.Events4688 = 'Error'; Note 'ProcessTelemetry' $_.Exception.Message }
 }
}
$status.ProcessTelemetry = "4688 $($procTelemetry.Events4688); command lines $($procTelemetry.CommandLines); command-line policy $($procTelemetry.CmdLinePolicy)"
# v1.17: one plain label for the Recent Activity row (seen Dec 15 2026 on a domain controller: 'Present' was shown although command lines were not recorded).
$procLabel = if ($procTelemetry.Events4688 -eq 'Present' -and $procTelemetry.CommandLines -ne 'Present') { 'Present without command lines' } else { [string]$procTelemetry.Events4688 }
$procTelemetry.Summary = $procLabel
if (ChannelPresent 'System') {
 $q = Get-EventsSafe 'System' $xpSystem 'System'
 foreach ($ev in $q.Events) {
  $tier = 'Info'; $rule = "SYS-$($ev.Id)"
  if ($ev.Id -eq 104) {
   $clr = ''; $clrUser = ''
   try { $x = [xml]$ev.ToXml(); $clr = [string]$x.Event.UserData.LogFileCleared.Channel; $clrUser = [string]$x.Event.UserData.LogFileCleared.SubjectUserName } catch {}
   if (!$clr -and ([string]$ev.Message) -match 'The (.+?) log file was cleared') { $clr = $Matches[1] }
   $bySystem = ($clrUser -eq 'SYSTEM') -or ($ev.UserId -and $ev.UserId.Value -eq 'S-1-5-18')
   # Exchange Managed Availability clears this one channel itself as SYSTEM (Microsoft Q&A: expected behaviour). Any other channel, or any other account, stays Suspicious.
   if ($clr -eq 'Microsoft-Exchange-ManagedAvailability/ThrottlingConfig' -and $bySystem) { $rule = 'LOG-CLEARED-EXCHANGE-ROUTINE' }
   else { $tier = 'Suspicious'; $rule = 'LOG-CLEARED'; AddFinding 'Suspicious' 'LOG-CLEARED' 'BuiltIn:System104' $ev.TimeCreated "Event log cleared: $(if ($clr) { $clr } else { 'channel not recorded' }) by $(if ($clrUser) { $clrUser } else { 'unknown account' })" 'Targeted\Events-Of-Interest.csv' }
  }
  AddEventRow $ev $rule $tier
 }
 $q = Get-EventsSafe 'System' $xpWas 'System-WAS'
 foreach ($ev in $q.Events) { $m = ''; try { $m = [string]$ev.Message } catch {}; if ($ev.Id -eq 5011 -or $m -match '(?i)terminated unexpectedly|fatal communication error|automatically disabled|failed to respond to a ping') { AddEventRow $ev 'SYS-WAS-WORKER-FAILURE' 'Info' } else { AddEventRow $ev "SYS-WAS-$($ev.Id)" 'Info' } }
}
if (ChannelPresent 'Application') {
 $q = Get-EventsSafe 'Application' $xpAspNet 'Application-ASPNET'
 foreach ($ev in $q.Events) {
  $msg = ''; try { $msg = [string]$ev.Message } catch {}; if (!$msg) { $msg = ((Get-EventData $ev).Values -join ' ') }
  $evT = $ev.TimeCreated.ToUniversalTime()
  $nearHit = @($hitTimes | Where-Object { [Math]::Abs(($evT - $_).TotalSeconds) -le 10 }).Count -gt 0
  $hostAddr = ([regex]::Match($msg, '(?i)User host address:\s*([0-9A-Fa-f:.]+)')).Groups[1].Value
  $fromHitIp = [bool]($hostAddr -and $hitIps.Contains($hostAddr))
  $isCompile = ($ev.Id -eq 1310) -or ($msg -match '(?i)HttpCompileException|A compilation error has occurred')
  if ($isCompile -and ($nearHit -or $fromHitIp -or $msg -match '(?i)aspnet_webadmin|WinSxS')) {
   # Seen Dec 10 2026 on an Exchange server: the exploit reached the WinSxS carrier and ASP.NET compiled the injected code, which failed to build (CS1578).
   $err = ([regex]::Match($msg, '(?i)error (CS|BC)\d{4}[^\r\n]{0,120}')).Value
   AddEventRow $ev 'APP-ASPNET-EXPLOIT-REACHED-COMPILE' 'Suspicious'
   AddFinding 'Suspicious' 'APP-ASPNET-EXPLOIT-REACHED-COMPILE' 'BuiltIn:Application1310' $ev.TimeCreated "An exploit request reached ASP.NET compilation; the compile failed ($err), so that request's code did not build. The vulnerable path is reachable while the .NET fix is not active. ASP.NET logs at most one error per minute by default, so further attempts may be unlogged." 'Targeted\Events-Of-Interest.csv'
  }
  elseif ($msg -match '(?i)NEMESIIS|WinSxS|aspnet_webadmin' -or $msg -match '[\u2028\u2029\uFF02]') {
   $rejected = $msg -match '(?i)maxUrlLength|potentially dangerous|illegal characters|maxQueryStringLength'
   $tier = if ($rejected) { 'AttemptRejected' } else { 'Attempt' }
   AddEventRow $ev 'APP-ASPNET-NEMESIIS' $tier
   $why = ([regex]::Match($msg, '(?i)(HttpException|Exception)[^\r\n]{0,200}')).Value
   AddFinding $tier 'APP-ASPNET-NEMESIIS' 'BuiltIn:Application1309' $ev.TimeCreated "ASP.NET recorded the exploit request: $why" 'Targeted\Events-Of-Interest.csv'
  } elseif ($fromHitIp -and $msg -match '(?i)potentially dangerous|maxUrlLength|illegal characters|maxQueryStringLength') {
   AddEventRow $ev 'APP-ASPNET-REJECTED-EXPLOIT-SOURCE' 'AttemptRejected'
   AddFinding 'AttemptRejected' 'APP-ASPNET-REJECTED-EXPLOIT-SOURCE' 'BuiltIn:Application1309' $ev.TimeCreated "ASP.NET rejected a request from exploit source $hostAddr" 'Targeted\Events-Of-Interest.csv'
  } else { AddEventRow $ev "ASPNET-$($ev.Id)" 'Info' }
 }
 $q = Get-EventsSafe 'Application' $xpAppCrash 'Application-Crash'; foreach ($ev in $q.Events) { $m = ''; try { $m = [string]$ev.Message } catch {}; if ($m -match '(?i)w3wp\.exe') { AddEventRow $ev 'APP-W3WP-CRASH' 'Info' } }
}
if (ChannelPresent 'PowerShell') {
 if ($psEarlyOk) { $q = Get-EventsSafe 'Microsoft-Windows-PowerShell/Operational' $xpPs4104 'PowerShell-4104 (copy taken at start)' 50000 $psEarlyCopy }
 else { $q = Get-EventsSafe 'Microsoft-Windows-PowerShell/Operational' $xpPs4104 'PowerShell-4104' 50000 }
 # v1.16: a long script is logged as several 4104 parts with one ScriptBlockId; skip every part of a block whose any part is this collector.
 $psRows = [System.Collections.Generic.List[object]]::new(); $psSelfIds = New-Object 'System.Collections.Generic.HashSet[string]'
 foreach ($ev in $q.Events) { $d = Get-EventData $ev; $psRows.Add([pscustomobject]@{ Ev = $ev; D = $d }); $sbId = [string]$d['ScriptBlockId']; if ($sbId -and ([string]$d['ScriptBlockText']) -match $rxSelfScript) { [void]$psSelfIds.Add($sbId) } }
 # v1.17: known script blocks (v2.0: ScanConfig KnownScriptBlocks, for example Windows Admin Center modules) are listed as known
 # when the block (any part, same ScriptBlockId) matches an entry's TextPattern or PathPattern and carries no hard indicator.
 $knownScriptBlocks = @(Get-ConfigValue $ScanConfig 'KnownScriptBlocks' @())
 $rxPsHard = '(?i)EdgeComponentStaging|Invoke-ConPtyShell|GodPotato|PrintSpoofer|EtherHiding|xmrig|NEMESIIS|(?<![a-z0-9])artex(?![a-z])'
 $psWacIds = New-Object 'System.Collections.Generic.HashSet[string]'
 foreach ($pr in $psRows) { $sbId = [string]$pr.D['ScriptBlockId']; if ($sbId) { foreach ($kb in $knownScriptBlocks) { if ((([string]$kb.TextPattern) -and ([string]$pr.D['ScriptBlockText']) -match [string]$kb.TextPattern) -or (([string]$kb.PathPattern) -and ([string]$pr.D['Path']) -match [string]$kb.PathPattern)) { [void]$psWacIds.Add($sbId); break } } } }
 foreach ($pr in $psRows) {
  $ev = $pr.Ev; $d = $pr.D; $sb = [string]$d['ScriptBlockText']
  if ($sb -match $rxSelfScript -or ($d['ScriptBlockId'] -and $psSelfIds.Contains([string]$d['ScriptBlockId']))) { continue }
  if ($sb -match $rxWormIndicator) { AddEventRow $ev 'PS-SCRIPTBLOCK-WORM-INDICATOR' 'Strong'; AddFinding 'Strong' 'PS-SCRIPTBLOCK-WORM-INDICATOR' 'BuiltIn:PowerShell4104' $ev.TimeCreated "NemesIIS Autohunt worm indicator '$([regex]::Match($sb, $rxWormIndicator).Value)': $(Collapse $sb 300)" 'Targeted\Events-Of-Interest.csv'; continue }
  if ($sb -match $rxPsSusp) {
   $psTerm = [regex]::Match($sb, $rxPsSusp).Value
   if ($d['ScriptBlockId'] -and $psWacIds.Contains([string]$d['ScriptBlockId']) -and $sb -notmatch $rxPsHard) { AddEventRow $ev 'PS-SCRIPTBLOCK-KNOWN' 'Info'; continue }
   AddEventRow $ev 'PS-SCRIPTBLOCK-SUSPICIOUS' 'Suspicious'; AddFinding 'Suspicious' 'PS-SCRIPTBLOCK-SUSPICIOUS' 'BuiltIn:PowerShell4104' $ev.TimeCreated "matched '$psTerm': $(Collapse $sb 300)" 'Targeted\Events-Of-Interest.csv'
  } elseif ($sb -match $rxPsReview) { AddEventRow $ev 'PS-SCRIPTBLOCK-DOWNLOAD-REVIEW' 'Info' }
 }
} else { Note 'PowerShell' 'PowerShell Operational channel unavailable' }
# Defender detection names that are Strong. v2.1: Convagent.DA!MTB and .DB!MTB are the worm loader (Microsoft, Dec 15 2026);
# Worm:Win32/IISNemes.A was already covered by IISNemes.
$rxDefenderRelevant = '(?i)IISNemes|Convagent\.D[AB]\b|WebShell|Backdoor|CoinMiner|XMRig|GodPotato|HackTool|Exploit:'
function Get-ExclusionChangeItem([string]$msg) {
 # v2.1: the excluded items named in a Defender 5007 message (...\Windows Defender\Exclusions\<Paths|Processes|Extensions>\<item> = 0x0).
 return @([regex]::Matches($msg, '(?i)\\Windows Defender\\Exclusions\\(?:Paths|Processes|Extensions)\\([^\r\n]+?)\s*=\s*0x') | ForEach-Object { $_.Groups[1].Value.Trim() })
}
function Test-DefenderLogFileOnly([string]$pathText) {
 # True when every resource of a Defender detection (Path field, resources separated by ';', each prefixed like 'file:_') ends in .log.
 $items = @(($pathText -split ';') | ForEach-Object { ($_ -replace '^\s*[a-z]+:_', '').Trim() } | Where-Object { $_ })
 if (!$items.Count) { return $false }
 return (@($items | Where-Object { $_ -notmatch '(?i)\.log$' }).Count -eq 0)
}
if (ChannelPresent 'Defender') {
 # v1.15: event 5007 counts as an exclusion change only for the Windows Defender\Exclusions registry key (not feature settings).
 $q = Get-EventsSafe 'Microsoft-Windows-Windows Defender/Operational' $xpDefender 'Defender'
 foreach ($ev in $q.Events) {
  $m = ''; try { $m = [string]$ev.Message } catch {}
  $rule = "DEF-$($ev.Id)"; $tier = 'Info'
  if ($ev.Id -in @(1006, 1015, 1116, 1117)) {
   if ($m -match $rxDefenderRelevant) { $tier = 'Strong'; $rule = 'DEFENDER-DETECTION-RELEVANT' } else { $tier = 'Suspicious'; $rule = 'DEFENDER-DETECTION' }
   # v1.17: a detection whose every resource is a .log file is Suspicious, not Strong (JFSERVER, Dec 2026: exploit strings in Apache
   # access.log and error.log, read through a shadow copy by a backup tool). A log quoting a request is not a payload on disk.
   $dp = [string](Get-EventData $ev)['Path']; if (!$dp -and $m -match '(?im)^\s*Path:\s*(.+)$') { $dp = $Matches[1] }
   if ($tier -eq 'Strong' -and (Test-DefenderLogFileOnly $dp)) { $tier = 'Suspicious'; $rule = 'DEFENDER-DETECTION-LOG-FILE' }
  }
  elseif ($ev.Id -eq 5007 -and $m -match '(?i)\\Windows Defender\\Exclusions\\' -and @(Get-ExclusionChangeItem $m | Where-Object { (Get-WormExclusionTier $_) -eq 'Strong' }).Count) { $tier = 'Strong'; $rule = 'DEFENDER-EXCLUSION-WORM' }
  elseif ($ev.Id -eq 5007 -and $m -match '(?i)\\Windows Defender\\Exclusions\\') { if ($m -match '(?i)netsvc') { $tier = 'Strong'; $rule = 'DEFENDER-EXCLUSION-NETSVC' } else { $tier = 'Suspicious'; $rule = 'DEFENDER-EXCLUSION-CHANGED' } }
  elseif ($ev.Id -in @(5001, 5010, 5012)) { $tier = 'Suspicious'; $rule = 'DEFENDER-PROTECTION-DISABLED' }
  AddEventRow $ev $rule $tier
  if ($tier -ne 'Info') { AddFinding $tier $rule 'BuiltIn:Defender' $ev.TimeCreated (Collapse $m 300) 'Targeted\Events-Of-Interest.csv' }
 }
}
if (ChannelPresent 'RDGateway') { $q = Get-EventsSafe 'Microsoft-Windows-TerminalServices-Gateway/Operational' $xpAll 'RDGateway' 20000; foreach ($ev in $q.Events) { AddEventRow $ev "RDG-$($ev.Id)" 'Info' } }
if (ChannelPresent 'Setup') { $q = Get-EventsSafe 'Setup' $xpAll 'Setup' 5000; foreach ($ev in $q.Events) { AddEventRow $ev "SETUP-$($ev.Id)" 'Info'; try { $m = [string]$ev.Message; if ($m -match '(KB\d{6,8})') { $patchRows.Add([pscustomobject]@{ Source = "SetupLog-$($ev.Id)"; TimeUtc = (ToUtcText $ev.TimeCreated); KB = $Matches[1]; Detail = (Collapse $m 300) }) } } catch {} } }
foreach ($ev in @($events | Where-Object { $_.Channel -eq 'System' -and $_.EventId -in @(12, 13, 1074, 6005, 6006, 6008, 41) })) { $patchRows.Add([pscustomobject]@{ Source = "System-$($ev.EventId)"; TimeUtc = $ev.TimeUtc; KB = ''; Detail = (Collapse $ev.Detail 300) }) }
foreach ($ev in @($events | Where-Object { $_.Channel -eq 'System' -and $_.EventId -in @(19, 20, 43) })) { $kb = ''; if ($ev.Detail -match '(KB\d{6,8})') { $kb = $Matches[1] }; $patchRows.Add([pscustomobject]@{ Source = "WindowsUpdateClient-$($ev.EventId)"; TimeUtc = $ev.TimeUtc; KB = $kb; Detail = (Collapse $ev.Detail 300) }) }
# v1.14: CVE-2026-105519 request shapes close to an IIS worker crash or WAS worker failure (Microsoft: correlate request shapes with
# crashes and errors; this exploit leaves no evidence on disk, so request logs and crash records are the main evidence).
$crashTimes = @(@($events | Where-Object { $_.Rule -in @('APP-W3WP-CRASH', 'SYS-WAS-WORKER-FAILURE') -and $_.TimeUtc } | ForEach-Object { ParseUtc $_.TimeUtc }) + @($httpErrAbandoned))   # v1.17: plus HTTPERR Connection_Abandoned_By_AppPool
$crashCoincidences = 0
if ($crashTimes.Count) {
 foreach ($c in @(@($iisHits | Where-Object { $_.Rule -like 'IIS-REQ-105519*' }) + @($iisLow | Where-Object { $_.Rule -eq 'IIS-REQ-TRAVERSAL-SHAPE' }))) {
  if (!$c.TimeUtc) { continue }
  $ct = ParseUtc $c.TimeUtc
  $near = @($crashTimes | Where-Object { [Math]::Abs(($_ - $ct).TotalSeconds) -le $CrashWindowSeconds })
  if ($near.Count) {
   $crashCoincidences++
   if ($crashCoincidences -le 20) { AddFinding 'Suspicious' 'IIS-105519-SHAPE-NEAR-W3WP-CRASH' 'BuiltIn:IISLog+CrashEvents' $ct "$($c.Rule) from $($c.ClientIP) status $($c.Status) within $CrashWindowSeconds seconds of an IIS worker crash, WAS worker failure or request abandoned by a worker process at $(ToUtcText $near[0])" 'Targeted\IIS-Exploit-Requests.csv' }
  }
 }
 if ($crashCoincidences -gt 20) { Note 'CVE-2026-105519' "$crashCoincidences request and crash coincidences; only the first 20 are listed as findings" }
}

# ===================================================================================
Step 'IOC feed (embedded or supplied) and validation'
$ioc = [ordered]@{ Source = 'Embedded'; FileName = $ScriptName; SHA256 = ''; FeedVersion = '1.8 (scripts v2.1 to v2.2; feed v1.7 plus the NemesIIS Autohunt worm indicators of the Microsoft blog December 15, 2026 update)'; RowsLoaded = 0; RowsRejected = 0; Status = 'Unknown'; RejectedRows = @() }
$iocText = $EmbeddedIocCsv
if ($IocCsvPath) {
 if (Test-Path -LiteralPath $IocCsvPath) { $iocText = [IO.File]::ReadAllText($IocCsvPath); $ioc.Source = 'File'; $ioc.FileName = $IocCsvPath }
 else { $ioc.Status = 'SuppliedFileMissing'; Note 'IOCFeed' "Supplied IOC file not found: $IocCsvPath. The IOC assessment is INCOMPLETE; the embedded feed was NOT substituted."; $iocText = '' }
}
$iocRows = @()
if ($iocText) {
 $norm = ($iocText -replace "`r`n", "`n").Trim()
 $sha = [Security.Cryptography.SHA256]::Create(); try { $ioc.SHA256 = (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($norm)) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
 if ($ioc.Source -eq 'Embedded') { $ioc.IntegrityCheck = if ($ioc.SHA256 -eq $ExpectedEmbeddedIocSha256) { 'Pass' } else { 'FAIL - embedded feed differs from the released v1.8 feed (ioc/NemesIIS-IOCs.csv)' }; if ($ioc.IntegrityCheck -ne 'Pass') { Note 'IOCFeed' $ioc.IntegrityCheck } }
 $raw = @(($norm -split "`n") | Where-Object { $_.Trim() } | ConvertFrom-Csv)
 foreach ($r in $raw) {
  $t = ([string]$r.Type).Trim().ToLowerInvariant(); $v = ([string]$r.Value).Trim(); $ok = $false
  switch ($t) { 'sha256' { $ok = $v -match '^[0-9a-fA-F]{64}$'; $v = $v.ToLowerInvariant() } 'ip' { $tmp = $null; $ok = [Net.IPAddress]::TryParse($v, [ref]$tmp) } 'domain' { $ok = $v -match '^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$' } default { $ok = $false } }
  if ($ok) { $iocRows += [pscustomobject]@{ Type = $t; Value = $v; Context = [string]$r.Context } } else { $ioc.RowsRejected++; $ioc.RejectedRows += "$($r.Type),$($r.Value)" }
 }
 $ioc.RowsLoaded = $iocRows.Count
 $ioc.Status = if ($iocRows.Count -eq 0) { 'Empty' } elseif ($ioc.RowsRejected) { 'LoadedWithRejections' } else { 'Loaded' }
}
if ($ioc.RowsRejected) { Note 'IOCFeed' "$($ioc.RowsRejected) IOC rows rejected as invalid" }
$iocHashes = New-Object 'System.Collections.Generic.HashSet[string]'; foreach ($r in @($iocRows | Where-Object Type -eq 'sha256')) { [void]$iocHashes.Add($r.Value) }
$iocIps = @($iocRows | Where-Object Type -eq 'ip' | ForEach-Object Value)
$iocDomains = @($iocRows | Where-Object Type -eq 'domain' | ForEach-Object Value)

# ===================================================================================
Step 'Configuration: machine keys, compilation folders, IIS modules, Exchange agents and AMSI, iis2bleed build'
# All read-only. Explicit machine keys are reported as present or absent; key values are never read into the report.
$aspTempTargets = [System.Collections.Generic.List[string]]::new()
foreach ($fw in @('Framework64', 'Framework')) { foreach ($v in @('v4.0.30319', 'v2.0.50727')) { $aspTempTargets.Add((Join-Path $env:WINDIR "Microsoft.NET\$fw\$v\Temporary ASP.NET Files")) } }
$customTempDirs = [System.Collections.Generic.List[string]]::new()
$appHostPath = Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config'
$appHost = $null
if ($iisInstalled -and (Test-Path -LiteralPath $appHostPath)) { try { $appHost = [xml](ReadShared $appHostPath) } catch { Note 'IISConfig' "applicationHost.config not read: $($_.Exception.Message)" } }
$cfgRoots = [System.Collections.Generic.List[string]]::new()
foreach ($p in $webRoots) { $cfgRoots.Add($p) }
if ($appHost) { foreach ($n in @($appHost.SelectNodes('//sites/site/application/virtualDirectory'))) { $pp = [Environment]::ExpandEnvironmentVariables([string]$n.GetAttribute('physicalPath')); if ($pp -and (Test-Path -LiteralPath $pp)) { $cfgRoots.Add($pp) } } }
if ($exchangePath) { foreach ($sub in @('FrontEnd\HttpProxy', 'ClientAccess')) { $p = Join-Path $exchangePath $sub; if (Test-Path -LiteralPath $p) { $cfgRoots.Add($p) } } }
$cfgFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($fw in @('Framework64', 'Framework')) { foreach ($v in @('v4.0.30319', 'v2.0.50727')) { foreach ($cn in @('machine.config', 'web.config')) { $p = Join-Path $env:WINDIR "Microsoft.NET\$fw\$v\Config\$cn"; if (Test-Path -LiteralPath $p) { [void]$cfgFiles.Add($p) } } } }
$cfgCap = 5000
foreach ($root in @($cfgRoots | Select-Object -Unique)) {
 if ($cfgFiles.Count -ge $cfgCap) { Note 'WebConfig' "web.config scan cap $cfgCap reached"; break }
 try { foreach ($wc in @(Get-ChildItem -LiteralPath $root -Filter 'web.config' -File -Recurse -Force -ErrorAction SilentlyContinue)) { [void]$cfgFiles.Add($wc.FullName); if ($cfgFiles.Count -ge $cfgCap) { break } } } catch { Note 'WebConfig' "${root}: $($_.Exception.Message)" }
}
$mkRows = [System.Collections.Generic.List[object]]::new()
$amsiModuleFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$rxMk = '(?is)<machineKey\b([^>]*)>'
function KeyExplicit([string]$attrs, [string]$name) { $val = ([regex]::Match($attrs, "(?i)\b$name\s*=\s*""([^""]*)""")).Groups[1].Value; return [bool]($val -and $val -notmatch '^(?i)AutoGenerate') }
foreach ($cf in $cfgFiles) {
 $txt = ''
 try { $txt = ReadShared $cf } catch { $mkRows.Add([pscustomobject]@{ File = $cf; MachineKey = 'ReadError'; ValidationKeyExplicit = ''; DecryptionKeyExplicit = ''; ConfigSource = ''; EncryptedSection = ''; Note = $_.Exception.Message }); continue }
 if ($txt -match 'HttpRequestFilteringModule') { [void]$amsiModuleFiles.Add($cf) }
 foreach ($m in [regex]::Matches($txt, '(?is)<compilation\b[^>]*\btempDirectory\s*=\s*"([^"]+)"')) { $td = [Environment]::ExpandEnvironmentVariables($m.Groups[1].Value).TrimEnd('\'); if ($td -and !$customTempDirs.Contains($td)) { $customTempDirs.Add($td); $aspTempTargets.Add($td) } }
 $enc = [bool]($txt -match '(?i)configProtectionProvider')
 $seen = 0
 foreach ($m in [regex]::Matches($txt, $rxMk)) {
  $before = $txt.Substring(0, $m.Index); if ($before.LastIndexOf('<!--') -gt $before.LastIndexOf('-->')) { continue }   # inside a comment
  $seen++
  $at = $m.Groups[1].Value
  $vx = KeyExplicit $at 'validationKey'; $dx = KeyExplicit $at 'decryptionKey'
  $cs = ([regex]::Match($at, '(?i)\bconfigSource\s*=\s*"([^"]*)"')).Groups[1].Value
  if ($cs) { $csPath = Join-Path (Split-Path $cf -Parent) $cs; if (Test-Path -LiteralPath $csPath) { try { $at2 = ([regex]::Match((ReadShared $csPath), $rxMk)).Groups[1].Value; $vx = KeyExplicit $at2 'validationKey'; $dx = KeyExplicit $at2 'decryptionKey' } catch {} } }
  $mkRows.Add([pscustomobject]@{ File = $cf; MachineKey = 'Present'; ValidationKeyExplicit = $vx; DecryptionKeyExplicit = $dx; ConfigSource = $cs; EncryptedSection = $enc; Note = '' })
 }
 if (!$seen -and $enc) { $mkRows.Add([pscustomobject]@{ File = $cf; MachineKey = 'NotVisible'; ValidationKeyExplicit = ''; DecryptionKeyExplicit = ''; ConfigSource = ''; EncryptedSection = $true; Note = 'An encrypted configuration section is present; a machineKey inside it is not visible (not decrypted).' }) }
}
$mkExplicit = @($mkRows | Where-Object { $_.ValidationKeyExplicit -eq $true -or $_.DecryptionKeyExplicit -eq $true })
if ($mkExplicit.Count) { $advisories.Add("Explicit ASP.NET machine key in $($mkExplicit.Count) configuration file(s) (MachineKey-Config.csv): $((@($mkExplicit | Select-Object -First 5 | ForEach-Object File)) -join '; '). If this server was reachable from the internet without the December fixes, replace these keys (machine key procedure).") }
$status.WebConfig = "$($cfgFiles.Count) configuration files read; explicit machine keys in $($mkExplicit.Count)"
# v1.17: effective ASP.NET compilation defaultLanguage per IIS application, as INFORMATION only (Dec 15 2026): it may change at
# any time and never changes the classification. Exchange servers set defaultLanguage="c#" in web.config (written by Exchange setup), so
# VB payloads failed to compile there (seen Dec 10 2026, CS1578). Microsoft Learn, compilation element (ASP.NET settings schema):
# defaultLanguage defaults to "vb". Evaluated: 64-bit .NET 4 machine.config and root web.config, then each application root web.config
# down the virtual path. Not evaluated: <location> elements and web.config files in folders below an application root.
function Get-CompileLanguage([string]$text) {
 $clean = [regex]::Replace($text, '(?s)<!--.*?-->', '')
 $m = [regex]::Match($clean, '(?is)<compilation\b[^>]*\bdefaultLanguage\s*=\s*"([^"]*)"')
 if ($m.Success) { return $m.Groups[1].Value }
 return ''
}
$langRows = [System.Collections.Generic.List[object]]::new()
$langBase = 'vb'; $langBaseIn = 'ASP.NET built-in default'
foreach ($bc in @((Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\Config\machine.config'), (Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\Config\web.config'))) {
 if (Test-Path -LiteralPath $bc) { try { $bl = Get-CompileLanguage (ReadShared $bc); if ($bl) { $langBase = $bl; $langBaseIn = $bc } } catch { Note 'CompileLanguage' "${bc}: $($_.Exception.Message)" } }
}
if ($appHost) {
 foreach ($sn in @($appHost.SelectNodes('//sites/site'))) {
  $siteName = [string]$sn.GetAttribute('name'); $appLang = @{}
  foreach ($an in @(@($sn.SelectNodes('application')) | Sort-Object { ([string]$_.GetAttribute('path')).Length })) {
   $ap = [string]$an.GetAttribute('path'); if (!$ap) { $ap = '/' }
   $lang = $langBase; $langIn = $langBaseIn; $best = -1
   foreach ($k in @($appLang.Keys)) { if ($k.Length -gt $best -and $k -ne $ap -and ($k -eq '/' -or $ap.StartsWith($k + '/', [StringComparison]::OrdinalIgnoreCase))) { $best = $k.Length; $lang = $appLang[$k].Lang; $langIn = $appLang[$k].In } }
   $vd = $an.SelectSingleNode("virtualDirectory[@path='/']"); $pp = ''
   if ($vd) { $pp = [Environment]::ExpandEnvironmentVariables([string]$vd.GetAttribute('physicalPath')) }
   $wcPath = if ($pp) { Join-Path $pp 'web.config' } else { '' }
   if ($wcPath -and (Test-Path -LiteralPath $wcPath)) { try { $wl = Get-CompileLanguage (ReadShared $wcPath); if ($wl) { $lang = $wl; $langIn = $wcPath } } catch { $langIn = "$langIn (web.config not read: $($_.Exception.Message))" } }
   $appLang[$ap] = @{ Lang = $lang; In = $langIn }
   $langRows.Add([pscustomobject]@{ Site = $siteName; Application = $ap; PhysicalPath = $pp; DefaultLanguage = $lang; SetIn = $langIn })
  }
 }
}
$status.CompilationLanguage = "Collected for $($langRows.Count) applications (information only)"

# iis2bleed (CVE-2026-145705, HTTP.sys over HTTP/2 and HTTP/3): first fixed builds per Microsoft's CVE entry as listed by Kudelski
# Security and Uptycs (Dec 9-10 2026). Server 2016 is not listed. The December 10 IIS out-of-band update also contains this fix.
$iis2bleed = [ordered]@{ Status = 'NotListed'; RunningBuild = "$build.$ubr"; RequiredBuild = '' }
$bleedMap = @{ 17763 = 9623; 20348 = 6016; 26100 = 34029 }
if ($bleedMap.ContainsKey($build)) {
 $req = $bleedMap[$build]; $iis2bleed.RequiredBuild = "$build.$req"
 $iis2bleed.Status = if ($ubr -lt 0) { 'Unknown' } elseif ($ubr -ge $req) { 'Fixed' } elseif ($build -eq 26100 -and $ubr -eq 33917) { 'FixedHotpatch' } else { 'NotFixed' }
 if ($iis2bleed.Status -eq 'NotFixed' -and ($iisInstalled -or $rdgInstalled)) { $advisories.Add("iis2bleed (CVE-2026-145705, HTTP.sys) fix not in effect: running build $build.$ubr, needs $build.$req or later (December Windows update or the December 10 IIS update, then restart).") }
}

# IIS global (native) modules: a module added by an attacker loads into every IIS worker (Huntress lists new IIS modules as persistence).
$moduleRows = [System.Collections.Generic.List[object]]::new()
if ($appHost) {
 foreach ($n in @($appHost.SelectNodes('//globalModules/add'))) {
  $name = [string]$n.GetAttribute('name'); $img = [Environment]::ExpandEnvironmentVariables([string]$n.GetAttribute('image'))
  $fi = $null; if ($img -and (Test-Path -LiteralPath $img)) { $fi = Get-Item -LiteralPath $img -Force }
  $sig = if ($fi) { SignerOf $img } else { [pscustomobject]@{ Status = 'FileMissing'; Subject = ''; Microsoft = $false } }
  $recent = [bool]($fi -and (($fi.CreationTimeUtc -ge $reviewStart) -or ($fi.LastWriteTimeUtc -ge $reviewStart)))
  $moduleRows.Add([pscustomobject]@{ Name = $name; Image = $img; Signature = $sig.Status; Signer = $sig.Subject; MicrosoftSigned = $sig.Microsoft; CreatedUtc = $(if ($fi) { ToUtcText $fi.CreationTimeUtc } else { '' }); ModifiedUtc = $(if ($fi) { ToUtcText $fi.LastWriteTimeUtc } else { '' }); ChangedInWindow = $recent })
  if (!$sig.Microsoft) {
   if ($recent) { AddFinding 'Suspicious' 'IIS-GLOBAL-MODULE-NEW-NOT-MICROSOFT' 'BuiltIn:IISConfig' $fi.LastWriteTimeUtc "IIS global module '$name' ($img) is not Microsoft-signed ($($sig.Status)) and was created or changed in the review window" 'Targeted\IIS-Global-Modules.csv' }
   else { $advisories.Add("IIS global module '$name' is not Microsoft-signed ($($sig.Status); $img). Confirm it is expected.") }
  }
 }
 $status.IISGlobalModules = "Collected ($($moduleRows.Count))"
} elseif ($iisInstalled) { $status.IISGlobalModules = 'NotRead' }

# AMSI providers (Microsoft Learn: HKLM\SOFTWARE\Microsoft\AMSI\Providers) and, on Exchange, the AMSI request filtering module and
# transport agents (agents.config and fetagents.config in TransportRoles\Shared, read as XML; Microsoft Learn documents reading them).
$amsiProviders = [System.Collections.Generic.List[string]]::new()
try { foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction Stop)) { $dll = ''; try { $dll = [string](Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Classes\CLSID\$($k.PSChildName)\InprocServer32" -ErrorAction Stop).'(default)' } catch {}; $amsiProviders.Add("$($k.PSChildName) $dll".Trim()) } } catch {}
$agentRows = [System.Collections.Generic.List[object]]::new()
# v1.15: agents the site has confirmed (v2.0: ScanConfig KnownTransportAgents). A known agent whose file changed in the review window is still flagged.
$knownAgents = @(Get-ConfigValue $ScanConfig 'KnownTransportAgents' @())
$exchangeCheck = [ordered]@{ Present = [bool]$exchangePath; AgentConfigFiles = @(); Agents = 0; NonMicrosoftAgents = 0; KnownAgents = 0; WebConfigsChecked = 0; WebConfigsWithAmsiModule = 0; AmsiProviders = $amsiProviders.ToArray(); Note = '' }
if ($exchangePath) {
 foreach ($acName in @('agents.config', 'fetagents.config')) {
  $p = Join-Path $exchangePath "TransportRoles\Shared\$acName"
  if (!(Test-Path -LiteralPath $p)) { continue }
  $exchangeCheck.AgentConfigFiles += $p
  try {
   $ax = [xml](ReadShared $p)
   foreach ($a in @($ax.SelectNodes('//agentList/agent'))) {
    $an = [string]$a.GetAttribute('name'); $ap = [Environment]::ExpandEnvironmentVariables([string]$a.GetAttribute('assemblyPath'))
    $fi = $null; if ($ap -and (Test-Path -LiteralPath $ap)) { $fi = Get-Item -LiteralPath $ap -Force }
    $sig = if ($fi) { SignerOf $ap } else { [pscustomobject]@{ Status = 'FileMissing'; Subject = ''; Microsoft = $false } }
    $recent = [bool]($fi -and (($fi.CreationTimeUtc -ge $reviewStart) -or ($fi.LastWriteTimeUtc -ge $reviewStart)))
    $known = @($knownAgents | Where-Object { $an -eq $_.Name -and $ap -like $_.PathLike })
    $agentRows.Add([pscustomobject]@{ Known = $(if ($known.Count) { $known[0].Note } else { '' }); Config = $acName; Name = $an; Enabled = [string]$a.GetAttribute('enabled'); AssemblyPath = $ap; Signature = $sig.Status; Signer = $sig.Subject; MicrosoftSigned = $sig.Microsoft; CreatedUtc = $(if ($fi) { ToUtcText $fi.CreationTimeUtc } else { '' }); ModifiedUtc = $(if ($fi) { ToUtcText $fi.LastWriteTimeUtc } else { '' }); ChangedInWindow = $recent })
    if (!$sig.Microsoft) {
     $exchangeCheck.NonMicrosoftAgents++
     if ($recent) { AddFinding 'Suspicious' 'EXCHANGE-TRANSPORT-AGENT-NEW-NOT-MICROSOFT' 'BuiltIn:ExchangeConfig' $fi.LastWriteTimeUtc "Exchange transport agent '$an' ($acName, $ap) is not Microsoft-signed ($($sig.Status)) and its assembly was created or changed in the review window" 'Targeted\Exchange-Transport-Agents.csv' }
     elseif ($known.Count) { $exchangeCheck.KnownAgents++ }
     else { $advisories.Add("Exchange transport agent '$an' ($acName) is not Microsoft-signed ($($sig.Status); $ap). Confirm it is expected.") }
    }
   }
  } catch { Note 'ExchangeAgents' "${acName}: $($_.Exception.Message)" }
 }
 $exchangeCheck.Agents = $agentRows.Count
 $fe = Join-Path $exchangePath 'FrontEnd\HttpProxy'; $ca = Join-Path $exchangePath 'ClientAccess'
 $exWeb = @($cfgFiles | Where-Object { $_.StartsWith($fe, [StringComparison]::OrdinalIgnoreCase) -or $_.StartsWith($ca, [StringComparison]::OrdinalIgnoreCase) })
 $exchangeCheck.WebConfigsChecked = $exWeb.Count
 $exchangeCheck.WebConfigsWithAmsiModule = @($exWeb | Where-Object { $amsiModuleFiles.Contains($_) }).Count
 if ($exWeb.Count -and !$exchangeCheck.WebConfigsWithAmsiModule) { $advisories.Add("Exchange AMSI request filtering module (HttpRequestFilteringModule) is in none of the $($exWeb.Count) Exchange web.config files checked: AMSI request scanning is not working (needs Exchange 2016 CU21 or 2019 CU10 or later).") }
 if (!$amsiProviders.Count) { $advisories.Add('No AMSI provider is registered on this Exchange server, so Exchange AMSI request scanning has no scanner.') }
 $exchangeCheck.Note = "AMSI setting overrides are not checked by this script (they need the Exchange Management Shell); see Microsoft's 'AMSI integration with Exchange Server' page."
 $status.Exchange = "Agents $($agentRows.Count) (non-Microsoft $($exchangeCheck.NonMicrosoftAgents), of which known $($exchangeCheck.KnownAgents)); AMSI module in $($exchangeCheck.WebConfigsWithAmsiModule) of $($exWeb.Count) web.config files"
}
# Cygwin (Huntress: deployed after exploitation to run Linux tooling).
foreach ($cy in @('C:\cygwin64', 'C:\cygwin')) {
 if (Test-Path -LiteralPath $cy) {
  $ci = Get-Item -LiteralPath $cy -Force
  if ($ci.CreationTimeUtc -ge $reviewStart) { AddFinding 'Suspicious' 'FILE-CYGWIN-NEW' 'BuiltIn:Filesystem' $ci.CreationTimeUtc "$cy was created in the review window (Huntress: attackers deployed Cygwin after NemesIIS exploitation)" 'NemesIIS JSON: Advisories' }
  else { $advisories.Add("Cygwin is installed at $cy (created $(ToUtcText $ci.CreationTimeUtc)); confirm it is expected.") }
 }
}

# ===================================================================================
Step 'Files of interest (web content, compiler output, staging and persistence paths)'
$scanRoots = [System.Collections.Generic.List[object]]::new()
foreach ($p in @($webRoots | Select-Object -Unique)) { $scanRoots.Add(@{ Path = $p; Kind = 'WebRoot' }) }
foreach ($p in @("$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files", "$env:WINDIR\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files", 'C:\inetpub\temp')) { $scanRoots.Add(@{ Path = $p; Kind = 'AspNetTemp' }) }
foreach ($p in $customTempDirs) { $scanRoots.Add(@{ Path = $p; Kind = 'AspNetTemp' }) }   # v1.14: custom compilation tempDirectory
if ($exchangePath) { foreach ($p in @((Join-Path $exchangePath 'FrontEnd\HttpProxy'), (Join-Path $exchangePath 'ClientAccess'))) { $scanRoots.Add(@{ Path = $p; Kind = 'ExchangeWeb' }) } }
foreach ($p in @("$env:WINDIR\Temp", 'C:\ProgramData\netsvc', "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp", "$env:WINDIR\System32\config\systemprofile\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup", "$env:WINDIR\System32\config\systemprofile\AppData\Local\Temp")) { $scanRoots.Add(@{ Path = $p; Kind = 'Staging' }) }
foreach ($u in @(Get-ChildItem -LiteralPath 'C:\Users' -Directory -ErrorAction SilentlyContinue)) { foreach ($sub in @('AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup', 'AppData\Local\Temp\EdgeComponentStaging')) { $scanRoots.Add(@{ Path = (Join-Path $u.FullName $sub); Kind = 'Staging' }) } }
$rxBadName = '(?i)^(_vti_[a-f0-9]{6}\.aspx|o_[a-z0-9]{6}\.txt|[a-f0-9]{8}_svc\.cmd|MicrosoftEdgeUpdate\.cmd|m15\.dll|nm-helper\.exe|gp\.exe|netsvc\.exe|netsrv\.exe|GodPotato-NET4\.exe|recovery-stage\.ps1|Administrator_svc\.ps1|install\.ps1|FinalNimAgent\.exe|nw\.exe|tesst\.json|PrintSpoofer(64)?\.exe|cygwin1\.dll)$'
$rxWebExt = '(?i)\.(aspx|ashx|asmx|asax|ascx|asp|cshtml|config|dll|cs|vb|ps1|bat|cmd|exe|js|jsp|php)$'
$fileRows = [System.Collections.Generic.List[object]]::new(); $filesEnumerated = 0; $fileCap = 300000
# v1.17: ASP.NET build records (*.compiled, XML) in the compilation folders name the virtual path ASP.NET compiled. A breakout character
# or exploit marker in that path means an exploit-shaped request was compiled successfully (a failed compile writes no record; seen
# Dec 10 2026, failed with CS1578). The WinSxS aspnet_webadmin carrier path alone needs review.
function Get-CompiledRecordRule([string]$text) {
 $vps = @([regex]::Matches($text, '(?i)\b(?:virtualPath|name)\s*=\s*"([^"]*)"') | ForEach-Object { [regex]::Replace($_.Groups[1].Value, '&#[xX]([0-9a-fA-F]{1,6});|&#([0-9]{1,7});', { param($m) try { if ($m.Groups[1].Success) { [char]::ConvertFromUtf32([Convert]::ToInt32($m.Groups[1].Value, 16)) } else { [char]::ConvertFromUtf32([int]$m.Groups[2].Value) } } catch { $m.Value } }) })
 foreach ($vp in $vps) { if ($vp -match '[\u201C\u201D\u2028\u2029\uFF02]' -or $vp -match '(?i)%E2%80%(9[CD]|A[89])|%EF%BC%82|NEMESIIS|\bNMS:[0-9a-f]{8,}') { return [pscustomobject]@{ Rule = 'FILE-ASPNET-COMPILED-EXPLOIT-PATH'; Tier = 'Strong'; Path = $vp } } }
 foreach ($vp in $vps) { if ($vp -match '(?i)aspnet_webadmin|WinSxS') { return [pscustomobject]@{ Rule = 'FILE-ASPNET-COMPILED-CARRIER-PATH'; Tier = 'Suspicious'; Path = $vp } } }
 return $null
}
$compiled = [ordered]@{ Seen = 0; CheckedInWindow = 0; Flagged = 0 }
$rootsDone = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($sr in $scanRoots) {
 if (!(Test-Path -LiteralPath $sr.Path)) { continue }
 if (!$rootsDone.Add(([string]$sr.Path).TrimEnd('\'))) { continue }
 try {
  foreach ($f in (Get-ChildItem -LiteralPath $sr.Path -File -Recurse -Force -ErrorAction SilentlyContinue)) {
   $filesEnumerated++; if ($filesEnumerated -gt $fileCap) { Note 'Files' "File enumeration cap $fileCap reached"; break }
   $recent = ($f.LastWriteTimeUtc -ge $reviewStart) -or ($f.CreationTimeUtc -ge $reviewStart)
   $artexShell = $f.Name -match '(?i)^sh\.aspx$'   # v1.16: ARTEX web shell name (Microsoft, Server C)
   $badName = $f.Name -match $rxBadName -or $artexShell -or ($sr.Kind -eq 'Staging' -and $f.FullName -match '(?i)\\Windows\\Temp\\(svchost\.exe|KB\d+\.tmp)$')
   $inStaging = $f.FullName -match '(?i)EdgeComponentStaging|\\ProgramData\\netsvc\\'
   $wormLoader = [bool](Get-WormLoaderTier $f.FullName)   # v2.1
   if ($sr.Kind -eq 'AspNetTemp' -and !$badName -and $f.Name -match '(?i)\.compiled$') {
    $compiled.Seen++
    if (!$recent -or $f.Length -gt 1MB) { continue }
    $compiled.CheckedInWindow++
    $cr = $null; try { $cr = Get-CompiledRecordRule (ReadShared $f.FullName) } catch { Note 'Files' "$($f.FullName): $($_.Exception.Message)" }
    if (!$cr) { continue }
    $compiled.Flagged++
    $fileRows.Add([pscustomobject]@{ Path = $f.FullName; Kind = $sr.Kind; Bytes = $f.Length; CreatedUtc = (ToUtcText $f.CreationTimeUtc); ModifiedUtc = (ToUtcText $f.LastWriteTimeUtc); SHA256 = ''; Rule = $cr.Rule; Tier = $cr.Tier })
    AddFinding $cr.Tier $cr.Rule 'BuiltIn:Filesystem' $f.LastWriteTimeUtc "ASP.NET build record $($f.FullName) for virtual path $(Collapse ([regex]::Replace($cr.Path, '[^\x20-\x7E]', { param($m) '<U+{0:X4}>' -f [int][char]$m.Value })) 300)" 'Targeted\Files-Of-Interest.csv'
    continue
   }
   if ($sr.Kind -eq 'AspNetTemp' -and !$badName -and !$wormLoader -and $f.Name -notmatch '(?i)(\.vb|\.cs|\.cmdline|^App_Web_.*\.dll)$') { continue }
   if (!$badName -and !$inStaging -and !$wormLoader -and !($recent -and $f.Name -match $rxWebExt)) { continue }
   $hash = ''; $iocMatch = $false
   if ($iocHashes.Count -and $f.Length -le 100MB) { try { $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant(); $iocMatch = $iocHashes.Contains($hash) } catch {} }
   $rule = 'FILE-RECENT-WEB-CONTENT'; $tier = 'Info'
   $isScript = $f.Name -match '(?i)\.(aspx|ashx|asmx|asp|cshtml|jsp|php)$'
   if ($isScript -and $recent -and ($sr.Kind -eq 'WebRoot' -or $f.FullName -match '(?i)\\(aspnet_client|system_web|Config|App_Start)\\|\\HttpProxy\\(owa|ecp)\\auth\\')) { $rule = 'FILE-NEW-WEB-SCRIPT'; $tier = 'Suspicious' }
   if ($sr.Kind -eq 'AspNetTemp' -and $recent -and $f.Length -le 5MB) {
    try {
     $txt = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($f.FullName)) + [Text.Encoding]::Unicode.GetString([IO.File]::ReadAllBytes($f.FullName))
     if ($txt -match 'NEMESIIS-RCE|X-NemesIIS|NMS:[0-9a-f]{8,}|(?<![a-z0-9])artex[-_:\s]?\d+' -or ($txt -match 'aspnet_webadmin' -and $txt -match 'WinSxS')) { $rule = 'FILE-ASPNET-GENERATED-EXPLOIT'; $tier = 'Strong' }
     elseif ($f.Name -match '(?i)\.vb$') { $rule = 'FILE-ASPNET-VB-SOURCE'; $tier = 'Suspicious' }
    } catch {}
   }
   if ($wormLoader -and $tier -ne 'Strong') { $rule = 'FILE-WORM-LOADER-NAME'; $tier = 'Suspicious' }
   if ($badName -or $inStaging) { $rule = 'FILE-HUNTRESS-NAME-OR-PATH'; $tier = 'Strong' }
   if ($artexShell) { $rule = 'FILE-ARTEX-WEBSHELL-NAME'; $tier = 'Strong' }
   if ($iocMatch) { $rule = 'FILE-IOC-SHA256'; $tier = 'Strong' }
   $fileRows.Add([pscustomobject]@{ Path = $f.FullName; Kind = $sr.Kind; Bytes = $f.Length; CreatedUtc = (ToUtcText $f.CreationTimeUtc); ModifiedUtc = (ToUtcText $f.LastWriteTimeUtc); SHA256 = $hash; Rule = $rule; Tier = $tier })
   if ($tier -ne 'Info') { $src = if ($iocMatch) { "IocFeed:sha256 ($($ioc.Source))" } else { 'BuiltIn:Filesystem' }; AddFinding $tier $rule $src $f.LastWriteTimeUtc $f.FullName 'Targeted\Files-Of-Interest.csv' }
  }
 } catch { Note 'Files' "$($sr.Path): $($_.Exception.Message)" }
}
$status.Files = "Enumerated $filesEnumerated files under $($scanRoots.Count) roots; $($fileRows.Count) listed"
$status.CompiledRecords = "$($compiled.Seen) ASP.NET build records; $($compiled.CheckedInWindow) from the review window checked; $($compiled.Flagged) flagged"

# ===================================================================================
Step 'Scheduled tasks, Defender configuration and network indicators'
$taskRows = [System.Collections.Generic.List[object]]::new()
# v1.17: tasks the site has confirmed as benign (v2.0: ScanConfig KnownScheduledTasks). Matched on exact task path, name and action
# (and, when Decoded is set, the exact decoded -EncodedCommand text); they are listed with a Known note and are not findings.
$knownTasks = @(Get-ConfigValue $ScanConfig 'KnownScheduledTasks' @())
try {
 foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
  $acts = (@($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | ')
  $nameHit = $t.TaskName -match '(?i)^MicrosoftEdgeUpdateTask[0-9a-f]{4}$'
  # v2.1: NemesIIS Autohunt task names, or an action naming a worm indicator or loader file. Never matched by known tasks.
  $wormTask = ($t.TaskName -match $rxWormTaskName) -or ($acts -match $rxWormIndicator) -or @($t.Actions | Where-Object { Get-WormLoaderTier ([string]$_.Execute) }).Count -gt 0
  if ($wormTask) {
   $taskRows.Add([pscustomobject]@{ TaskPath = $t.TaskPath; TaskName = $t.TaskName; State = [string]$t.State; Actions = $acts; Author = $t.Author; Tier = 'Strong'; Known = '' })
   AddFinding 'Strong' 'PERSIST-TASK-WORM' 'BuiltIn:ScheduledTasks' $null "$($t.TaskPath)$($t.TaskName) (NemesIIS Autohunt task name, indicator or loader): $acts" 'Targeted\Scheduled-Tasks-Review.csv'
   continue
  }
  $actHit = $acts -match '(?i)\\Windows\\Temp\\|\\AppData\\Local\\Temp\\|EdgeComponentStaging|ProgramData\\netsvc|pythonw|_svc\.cmd|-enc(odedcommand)?\s|netsvc\.exe|netsrv\.exe'
  if ($nameHit -or $actHit) {
   $known = @($knownTasks | Where-Object { $t.TaskPath -eq $_.TaskPath -and $t.TaskName -eq $_.TaskName -and @($t.Actions).Count -eq 1 -and $acts -match $_.Action -and (!$_.Decoded -or (Get-DecodedCommand $acts) -ceq $_.Decoded) })
   if (!$nameHit -and $known.Count) { $taskRows.Add([pscustomobject]@{ TaskPath = $t.TaskPath; TaskName = $t.TaskName; State = [string]$t.State; Actions = $acts; Author = $t.Author; Tier = 'Info'; Known = $known[0].Note }); continue }
   $tier = if ($nameHit) { 'Strong' } else { 'Suspicious' }
   $taskRows.Add([pscustomobject]@{ TaskPath = $t.TaskPath; TaskName = $t.TaskName; State = [string]$t.State; Actions = $acts; Author = $t.Author; Tier = $tier; Known = '' })
   AddFinding $tier $(if ($nameHit) { 'PERSIST-TASK-HUNTRESS-NAME' } else { 'PERSIST-TASK-SUSPICIOUS-ACTION' }) 'BuiltIn:ScheduledTasks' $null "$($t.TaskPath)$($t.TaskName): $acts" 'Targeted\Scheduled-Tasks-Review.csv'
  }
 }
 $status.ScheduledTasks = 'Collected'
} catch { $status.ScheduledTasks = 'Failed'; Note 'ScheduledTasks' $_.Exception.Message }
$defender = [ordered]@{ Status = 'Unknown'; ExclusionPath = @(); ExclusionProcess = @(); ExclusionExtension = @(); RealTimeProtectionEnabled = ''; AMRunningMode = ''; AspNetTempExcludedBy = @() }
try {
 $pref = Get-MpPreference -ErrorAction Stop; $st = $null; try { $st = Get-MpComputerStatus -ErrorAction Stop } catch {}
 $defender.ExclusionPath = @($pref.ExclusionPath | Where-Object { $_ }); $defender.ExclusionProcess = @($pref.ExclusionProcess | Where-Object { $_ }); $defender.ExclusionExtension = @($pref.ExclusionExtension | Where-Object { $_ })
 if ($st) { $defender.RealTimeProtectionEnabled = [string]$st.RealTimeProtectionEnabled; $defender.AntivirusSignatureVersion = $st.AntivirusSignatureVersion; $defender.AMRunningMode = [string]$st.AMRunningMode }
 $defender.Status = 'Collected'
 foreach ($x in @($defender.ExclusionPath + $defender.ExclusionProcess)) { $wt = Get-WormExclusionTier ([string]$x); if ($wt) { AddFinding $wt 'DEFENDER-EXCLUSION-WORM' 'BuiltIn:Defender' $null "$x (NemesIIS Autohunt loader name or indicator)" 'NemesIIS JSON: Defender' } }
 foreach ($x in @($defender.ExclusionPath + $defender.ExclusionProcess)) { if ([string]$x -match '(?i)netsvc|EdgeComponentStaging') { AddFinding 'Strong' 'DEFENDER-EXCLUSION-HUNTRESS-PATH' 'BuiltIn:Defender' $null $x 'NemesIIS JSON: Defender' } }
 # v1.14 (Microsoft, Dec 11 2026): find and remove exclusions for the ASP.NET compilation folders (both frameworks and any custom tempDirectory).
 foreach ($x in @($defender.ExclusionPath)) {
  $xx = [Environment]::ExpandEnvironmentVariables([string]$x).TrimEnd('\'); if (!$xx) { continue }
  foreach ($tg in $aspTempTargets) { $tt = $tg.TrimEnd('\'); $hit = $false; try { $hit = ($tt -like $xx) -or ($tt -like "$xx\*") -or ($xx -like '*Temporary ASP.NET Files*') } catch {}; if ($hit) { $defender.AspNetTempExcludedBy += [string]$x; break } }
 }
 if (@($defender.AspNetTempExcludedBy).Count) { $advisories.Add("Defender exclusion covers the ASP.NET compilation folder ($(@($defender.AspNetTempExcludedBy) -join '; ')). Microsoft's Dec 11 guidance: find and remove these exclusions.") }
 if ($exchangePath -and $defender.AMRunningMode -and $defender.AMRunningMode -ne 'Normal') { $advisories.Add("Defender is in '$($defender.AMRunningMode)' mode on this Exchange server; Microsoft recommends Defender in active mode as the AMSI provider for Exchange.") }
} catch { $defender.Status = 'Unavailable: ' + $_.Exception.Message }
$netRows = [System.Collections.Generic.List[object]]::new()
try { foreach ($c in @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { $_.RemoteAddress -in $iocIps })) { $netRows.Add([pscustomobject]@{ Kind = 'TCPConnection'; Indicator = $c.RemoteAddress; Detail = "$($c.LocalAddress):$($c.LocalPort) -> $($c.RemoteAddress):$($c.RemotePort) $($c.State) PID $($c.OwningProcess)" }); AddFinding 'Strong' 'NET-IOC-CONNECTION' "IocFeed:ip ($($ioc.Source))" $nowUtc "Live connection to $($c.RemoteAddress):$($c.RemotePort) PID $($c.OwningProcess)" 'Targeted\Network-IOC-Check.csv' } ; $status.NetConnections = 'Checked (point in time)' } catch { $status.NetConnections = 'Failed' }
try { foreach ($d in @(Get-DnsClientCache -ErrorAction Stop)) { foreach ($dom in $iocDomains) { if ([string]$d.Entry -like "*$dom") { $netRows.Add([pscustomobject]@{ Kind = 'DnsCache'; Indicator = $dom; Detail = "$($d.Entry) -> $($d.Data)" }); AddFinding 'Strong' 'NET-IOC-DNS-CACHE' "IocFeed:domain ($($ioc.Source))" $nowUtc "DNS cache holds $($d.Entry)" 'Targeted\Network-IOC-Check.csv' } } }; $status.DnsCache = 'Checked (point in time)' } catch { $status.DnsCache = 'Failed' }
foreach ($h in $iisHits) { if ($h.ClientIP -in $iocIps) { AddFinding 'Suspicious' 'NET-IOC-IIS-CLIENT' "IocFeed:ip ($($ioc.Source))" (ParseUtc $h.TimeUtc) "IOC address $($h.ClientIP) sent an exploit request" 'Targeted\IIS-Exploit-Requests.csv' } }
# v2.1: NemesIIS Autohunt worm checks (Microsoft Security Blog Dec 11 2026, December 15 update; ESET Dec 14 2026 for the account).
$worm = [ordered]@{ Account = 'Unknown'; LiveLoaderProcesses = @(); IpdenyInDnsCache = 'Unknown'; OutboundScanMinAddresses = $OutboundScanMinAddresses; OutboundWeb = @() }
try {
 # Win32_UserAccount, local accounts only (on a domain controller these are the domain's accounts). Read-only.
 $wa = @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True AND Name='$wormAccountName'" -ErrorAction Stop)
 if ($wa.Count) { $worm.Account = 'Found'; foreach ($a in $wa) { AddFinding 'Strong' 'ACCOUNT-WORM-NMSADM' 'BuiltIn:Accounts' $null "Account $($a.Caption) exists (disabled: $($a.Disabled)); NemesIIS Autohunt creates a hidden administrator with this name (ESET)" 'NemesIIS JSON: Worm' } } else { $worm.Account = 'NotFound' }
} catch { $worm.Account = 'CheckFailed'; Note 'Worm' "Account check: $($_.Exception.Message)" }
try {
 $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop)
 $procName = @{}; foreach ($pp in $procs) { $procName[[string]$pp.ProcessId] = [string]$pp.Name }
 foreach ($pp in $procs) {
  $cl = [string]$pp.CommandLine; $exe = [string]$pp.ExecutablePath
  if ($rxSelfPath -and $cl -match $rxSelfPath) { continue }
  $parentName = [string]$procName[[string]$pp.ParentProcessId]
  $tier = ''; $rule = ''
  if ($cl -match $rxWormIndicator) { $tier = 'Strong'; $rule = 'PROC-LIVE-WORM-INDICATOR' }
  elseif (Get-WormLoaderTier $(if ($exe) { $exe } else { [string]$pp.Name })) { $tier = if ($parentName -match '(?i)^w3wp\.exe$') { 'Strong' } else { 'Suspicious' }; $rule = 'PROC-LIVE-WORM-LOADER' }
  if (!$tier) { continue }
  $worm.LiveLoaderProcesses += "PID $($pp.ProcessId) $(if ($exe) { $exe } else { $pp.Name }) parent $($pp.ParentProcessId) $parentName"
  AddFinding $tier $rule 'BuiltIn:Processes' $nowUtc "Running: PID $($pp.ProcessId) $(if ($exe) { $exe } else { $pp.Name }) parent $parentName ($($pp.ParentProcessId)): $(Collapse $cl 300)" 'NemesIIS JSON: Worm'
 }
 $status.Processes = 'Checked (point in time)'
} catch { $status.Processes = 'Failed'; Note 'Worm' "Process check: $($_.Exception.Message)" }
try {
 $worm.IpdenyInDnsCache = 'No'
 foreach ($d in @(Get-DnsClientCache -ErrorAction Stop)) { if ([string]$d.Entry -match '(?i)(^|\.)ipdeny\.com$') { $worm.IpdenyInDnsCache = 'Yes'; $netRows.Add([pscustomobject]@{ Kind = 'DnsCache'; Indicator = 'ipdeny.com'; Detail = "$($d.Entry) -> $($d.Data)" }); AddFinding 'Suspicious' 'NET-WORM-IPDENY-LOOKUP' 'BuiltIn:DnsCache' $nowUtc "DNS cache holds $($d.Entry): the worm downloads country address lists from IPdeny before scanning (legitimate service; check which program used it)" 'Targeted\Network-IOC-Check.csv'; break } }
} catch { $worm.IpdenyInDnsCache = 'CheckFailed' }
try {
 $fan = @(Get-OutboundWebFanout @(Get-NetTCPConnection -ErrorAction Stop) $OutboundScanMinAddresses)
 foreach ($r in @($fan | Select-Object -First 5)) {
  $pn = ''; try { $pn = (Get-Process -Id $r.Pid -ErrorAction Stop).Path; if (!$pn) { $pn = (Get-Process -Id $r.Pid -ErrorAction Stop).ProcessName } } catch { $pn = '(process ended)' }
  $worm.OutboundWeb += "PID $($r.Pid) $pn : $($r.Addresses) public addresses on ports 80/443"
  if ($r.Scanning) { AddFinding 'Suspicious' 'NET-OUTBOUND-WEB-FANOUT' 'BuiltIn:TCP' $nowUtc "PID $($r.Pid) $pn holds connections to $($r.Addresses) public addresses on ports 80/443 (threshold $OutboundScanMinAddresses); the worm scans whole address blocks on these ports" 'NemesIIS JSON: Worm' }
 }
} catch { Note 'Worm' "Outbound connection check: $($_.Exception.Message)" }
$status.Worm = "Account $($worm.Account); ipdeny in DNS cache $($worm.IpdenyInDnsCache); live loader processes $(@($worm.LiveLoaderProcesses).Count); outbound web fan-out checked (point in time)"

# ===================================================================================
Step 'Classification (explicit rules)'
$tierList = @($findings | ForEach-Object Tier)
$applicable = $iisInstalled -and $aspNetInstalled
$dotActive = $patch.DotNetStatus -eq 'ActiveVerified'; $oobActive = $patch.OobStatus -eq 'ActiveVerified'
$activeSince = ParseUtc $patch.DotNetActiveSinceUtc
$attempts = @($findings | Where-Object { $_.Tier -in @('Attempt', 'AttemptRejected', 'Suspicious') })
$attemptsBeforeFix = @($attempts | Where-Object { !$activeSince -or !$_.TimeUtc -or (ParseUtc $_.TimeUtc) -lt $activeSince })
$secInv = @($inventory | Where-Object Key -eq 'Security')[0]
$gaps = [System.Collections.Generic.List[string]]::new()
if (!(ChannelPresent 'Security')) { $gaps.Add('Security log unavailable') } elseif (!$secInv.CoversReviewStart) { $gaps.Add("Security log retention starts $($secInv.OldestEventUtc), after review start") }
if ($iisInstalled -and !$logFiles.Count) { $gaps.Add('No IIS logs in review window') }
if (@($iisFiles | Where-Object { $_.State -ne 'Read' }).Count) { $gaps.Add('Some IIS logs could not be read') }
if ($ioc.Status -notin @('Loaded', 'LoadedWithRejections')) { $gaps.Add("IOC feed $($ioc.Status): IOC assessment incomplete") }
foreach ($fq in $failedQueries) { $gaps.Add("Event log could not be read after one retry: $(Collapse $fq 200)") }
if (@($status.Keys | Where-Object { $_ -like 'Query:*' -and $status[$_] -match '^CapReached' }).Count) { $gaps.Add('One or more event queries hit the event cap (only the newest events were read)') }
foreach ($ir in @($inventory | Where-Object { $_.Error -and $_.Key -ne 'Security' -and $_.Error -notmatch '(?i)There is not an event log|not an event log|no event log|does not exist|could not be found' })) { $gaps.Add("$($ir.Channel) log could not be opened: $(Collapse $ir.Error 160)") }
if ($procTelemetry.Events4688 -eq 'NotRecorded') { $gaps.Add('Process creation auditing (Security 4688) is not recorded: IIS worker child-process and compiler checks are blind') }
elseif ($procTelemetry.Events4688 -eq 'Error') { $gaps.Add('Process creation telemetry could not be checked') }
elseif ($procTelemetry.Events4688 -eq 'StartupOnly') { $gaps.Add("Process creation auditing is off: Security 4688 events exist only from the first minutes after the last restart (newest $($procTelemetry.NewestUtc)). IIS worker child-process and compiler checks are blind") }
elseif ($procTelemetry.CommandLines -eq 'NotRecorded') { $gaps.Add("Security 4688 events lack command lines (policy 'Include command line in process creation events': $($procTelemetry.CmdLinePolicy)): ARTEX, exploit-marker and machine-key command checks cannot match") }
if ($procTelemetry.Events4688 -in @('NotRecorded', 'StartupOnly') -and $procTelemetry.CmdLinePolicy -ne 'Enabled') { $gaps.Add("Command lines would not be recorded once process auditing is on: policy 'Include command line in process creation events' is $($procTelemetry.CmdLinePolicy). Both settings are needed for the ARTEX and exploit-marker command checks") }
$exploitAttempts = @($findings | Where-Object { $_.Tier -in @('Attempt', 'AttemptRejected') -or $_.Rule -like 'APP-ASPNET-EXPLOIT*' })
$lastAttemptUtc = ToUtcText $hitStats['LastUtc']
# v1.17: IIS requests before activation that are beyond the list cap (they have no finding row) still count.
$hitsBeforeFix = @($hitStats['Times'] | Where-Object { !$activeSince -or $_ -lt $activeSince }).Count
$unlistedBeforeFix = [Math]::Max(0, $hitsBeforeFix - @($iisHits | Where-Object { $_.TimeUtc -and (!$activeSince -or (ParseUtc $_.TimeUtc) -lt $activeSince) }).Count)
$reasons = [System.Collections.Generic.List[string]]::new()
if ($tierList -contains 'ConfirmedExecution') { $classification = 'Critical'; $reasons.Add('Confirmed malicious execution indicator (exploit marker in a process command line)') }
elseif ($tierList -contains 'Strong') { $classification = 'Critical'; $reasons.Add('Strong compromise indicator(s); see Findings') }
elseif ($applicable -and $exposedSites.Count -and $patch.DotNetStatus -eq 'NotFound') { $classification = 'Critical'; $reasons.Add("Exposed IIS/ASP.NET and the CVE-2026-142748 fix is not installed (System.Web.dll $($patch.DotNetFileBuild), fixed from $($patch.DotNetFixedBuild))") }
elseif ($applicable -and $exposedSites.Count -and !$dotActive -and $exploitAttempts.Count) { $classification = 'Critical'; $reasons.Add("Exposed IIS/ASP.NET receiving exploit requests ($($exploitAttempts.Count)) while the .NET fix is not active (.NET=$($patch.DotNetStatus)); restart or patch now") }
elseif ($attemptsBeforeFix.Count) {
 # v1.17: attempts and suspicious findings are counted separately, and a server without ASP.NET says the .NET fix does not apply (seen
 # Dec 15 2026: one w3wp child process was reported as an exploit attempt 'before the .NET fix' on a server without ASP.NET).
 $classification = 'High'
 $nAtt = @($attemptsBeforeFix | Where-Object { $_.Tier -in @('Attempt', 'AttemptRejected') }).Count + $unlistedBeforeFix
 $nSus = @($attemptsBeforeFix | Where-Object { $_.Tier -eq 'Suspicious' }).Count
 $fixText = if ($activeSince) { "dated before the .NET fix was verified active ($(ToUtcText $activeSince) UTC)" } else { 'while the .NET fix is not verified active' }
 $why = "$nAtt exploit attempt(s) and $nSus suspicious finding(s) $fixText"
 if (!$applicable) { $why += '. ASP.NET is not installed here, so the .NET fix does not apply: review the suspicious findings on their own' }
 $reasons.Add($why)
}
elseif ($applicable -and (!$dotActive -or !$oobActive)) {
 # v1.17 (Dec 15 2026): a fix that is installed and only waits for its restart gets its own label instead of High, when nothing
 # else is wrong. The fix is still not in effect, so the 'Fix not active' alert is unchanged.
 if (@(@($patch.DotNetStatus, $patch.OobStatus) | Where-Object { $_ -notin @('ActiveVerified', 'InstalledRestartPending') }).Count -eq 0) { $classification = 'Restart pending'; $reasons.Add("Fix installed, waiting for a restart: .NET=$($patch.DotNetStatus), IIS OOB=$($patch.OobStatus). Not in effect until the server restarts; no exploit attempts or suspicious findings before activation") }
 else { $classification = 'High'; $reasons.Add("Patch risk unresolved: .NET=$($patch.DotNetStatus), IIS OOB=$($patch.OobStatus)") }
}
elseif ($attempts.Count) { $classification = 'Review'; $reasons.Add('Attempts or suspicious findings only after verified fix activation') }
elseif (!$applicable) { $classification = 'No applicable exposure identified'; $reasons.Add($(if ($iisInstalled) { 'IIS present without ASP.NET' } else { 'IIS not installed' })) }
elseif ($gaps.Count) { $classification = 'Unknown'; $reasons.Add('Insufficient telemetry to establish status') }
else { $classification = 'Review'; $reasons.Add('Applicable IIS/ASP.NET surface; fixes verified active; no indicators found in reviewed telemetry (this is not proof the server is clean)') }
$n105519 = @($iisHits | Where-Object { $_.Rule -like 'IIS-REQ-105519*' }).Count
if ($n105519) { $reasons.Add("$n105519 CVE-2026-105519 request shape(s) in IIS logs ($crashCoincidences near an IIS worker crash); IIS OOB update status $($patch.OobStatus)") }
foreach ($g in $gaps) { $reasons.Add("Gap: $g") }
# v2.2: in Monitor mode, Auto copies full evidence only when a new compromise alert is raised (decided in the Report step).
$evidenceTriggered = switch ($EvidenceMode) { 'Always' { $true } 'Never' { $false } default { if ($isMonitor) { $false } else { ($classification -in @('Critical', 'High', 'Unknown')) -or ($attempts.Count -gt 0) } } }
Write-Host ("  Classification: {0}" -f $classification) -ForegroundColor Yellow

# ===================================================================================
Step 'Targeted evidence: filtered and attack-window event logs'
$evtxDir = Join-Path $targetDir 'EVTX'; New-Item -ItemType Directory -Force -Path $evtxDir | Out-Null
if ((FreeBytes $targetDir) -ge 2GB -or (FreeBytes $targetDir) -lt 0) {
 if (ChannelPresent 'Security') {
  Export-Evtx 'Targeted' 'Security' (Join-Path $evtxDir 'Filtered-Security-IISChildProcesses.evtx') $xpIisChildren | Out-Null
  Export-Evtx 'Targeted' 'Security' (Join-Path $evtxDir 'Filtered-Security-Compilers.evtx') $xpCompilers | Out-Null
  Export-Evtx 'Targeted' 'Security' (Join-Path $evtxDir 'Filtered-Security-PersistenceAccounts.evtx') $xpSecPersist | Out-Null
 }
 if (ChannelPresent 'System') { Export-Evtx 'Targeted' 'System' (Join-Path $evtxDir 'Filtered-System.evtx') $xpSystem | Out-Null }
 if (ChannelPresent 'Application') { Export-Evtx 'Targeted' 'Application' (Join-Path $evtxDir 'Filtered-Application-ASPNET.evtx') $xpAspNet | Out-Null }
 if (ChannelPresent 'Defender') { Export-Evtx 'Targeted' $channels.Defender (Join-Path $evtxDir 'Filtered-Defender.evtx') $xpDefender | Out-Null }
 if (ChannelPresent 'PowerShell') { Export-Evtx 'Targeted' $channels.PowerShell (Join-Path $evtxDir 'Filtered-PowerShell-4104.evtx') $xpPs4104 | Out-Null }
 if (ChannelPresent 'RDGateway') { Export-Evtx 'Targeted' $channels.RDGateway (Join-Path $evtxDir 'Filtered-RDGateway.evtx') $xpAll | Out-Null }
 if (ChannelPresent 'Setup') { Export-Evtx 'Targeted' 'Setup' (Join-Path $evtxDir 'Filtered-Setup.evtx') $xpAll | Out-Null }
 $wi = 0
 foreach ($w in $focus) {
  $wi++; $q = "*[System[$(TimeClause $w.Start $w.End)]]"
  foreach ($k in @('Security', 'Application', 'System', 'PowerShell', 'Defender', 'RDGateway')) { if (ChannelPresent $k) { Export-Evtx 'Targeted' $channels[$k] (Join-Path $evtxDir ("Window{0}-{1}.evtx" -f $wi, $k)) $q | Out-Null } }
 }
} else { Note 'Targeted' 'Less than 2 GB free; targeted EVTX exports skipped (CSV extracts still written)' }

# ===================================================================================
Step 'Targeted evidence: CSV extracts for review'
function WriteCsv($rows, [string]$name) {
 # Copies rows into a plain ArrayList first: Windows PowerShell 5.1 throws 'Argument types do not match' when @() wraps a
 # New-Object generic List[object] (PowerShell issue 27558; seen on an Exchange server with v1.7, where 8 of 11 CSV extracts failed).
 $p = Join-Path $targetDir $name
 try {
  $arr = [System.Collections.ArrayList]::new()
  if ($null -ne $rows) { foreach ($r in $rows) { [void]$arr.Add($r) } }
  if ($arr.Count) { $arr | Export-Csv -LiteralPath $p -NoTypeInformation -Encoding UTF8 } else { Set-Content -LiteralPath $p -Value "Result`r`nNo rows" -Encoding UTF8 }
  AddExport 'Targeted' $name 'Written' $p
 } catch { AddExport 'Targeted' $name 'Failed' $p $_.Exception.Message; Note 'Targeted' "$name not written: $($_.Exception.Message)" }
}
WriteCsv $findings 'Findings.csv'
WriteCsv (@($events | Sort-Object TimeUtc)) 'Events-Of-Interest.csv'
WriteCsv $iisHits 'IIS-Exploit-Requests.csv'
WriteCsv $ipActivity 'IIS-SourceIP-Activity.csv'
WriteCsv $iisFiles 'IIS-Log-Files.csv'
WriteCsv $iisLow 'IIS-LowTier-Requests.csv'
WriteCsv $mkRows 'MachineKey-Config.csv'
WriteCsv $moduleRows 'IIS-Global-Modules.csv'
WriteCsv $langRows 'Compilation-Language.csv'
WriteCsv $agentRows 'Exchange-Transport-Agents.csv'
WriteCsv $inventory 'Channel-Inventory.csv'
WriteCsv (@($patchRows | Sort-Object TimeUtc)) 'Patch-Timeline.csv'
WriteCsv $fileRows 'Files-Of-Interest.csv'
WriteCsv $taskRows 'Scheduled-Tasks-Review.csv'
WriteCsv $netRows 'Network-IOC-Check.csv'
WriteCsv (@($focus | ForEach-Object { [pscustomobject]@{ StartUtc = (ToUtcText $_.Start); EndUtc = (ToUtcText $_.End); Reason = $_.Reason; Requests = $_.Requests } })) 'Focus-Windows.csv'
$readme = @"
NemesIIS v$ScriptVersion targeted evidence for $hostName, collected $(ToUtcText $nowUtc) UTC.
Review window: $(ToUtcText $reviewStart) to $(ToUtcText $reviewEnd) UTC. All times in these files are UTC.
Classification: $classification
Findings.csv                 Every finding with tier (Attempt, AttemptRejected, Suspicious, Strong, ConfirmedExecution) and source (BuiltIn or IocFeed).
Events-Of-Interest.csv       Structured Windows events: IIS worker starts (PROC-W3WP-START; -ap names the pool) and child processes
                             (match a child's ParentPid to a worker's Pid), compilers, persistence, accounts, ASP.NET errors,
                             Defender, PowerShell script blocks, RD Gateway, restarts and Windows Update events. Rule/Tier columns explain each row.
IIS-Exploit-Requests.csv     IIS and HTTPERR requests matching the exploit request shapes, with status, size, timing, source (IIS or HTTPERR,
                             with the HTTP.sys reason) and source file.
IIS-SourceIP-Activity.csv    Every logged request from the source addresses of those requests (cap 5000).
IIS-Log-Files.csv            Each IIS log and HTTP.sys error log (HTTPERR) scanned, line count, hit count and read status.
IIS-LowTier-Requests.csv     Lower-tier shapes (traversal-only, padding-only paths, 8.3 short names), listed for context; not findings.
MachineKey-Config.csv        Configuration files with a machineKey element: whether keys are explicit (values are never recorded).
IIS-Global-Modules.csv       IIS native modules with signer and file times.
Compilation-Language.csv     Effective ASP.NET compilation defaultLanguage per IIS application (information only; never changes the classification).
Exchange-Transport-Agents.csv  Exchange transport agents (agents.config, fetagents.config) with signer and file times.
EVTX\PowerShell-Operational-AtStart.evtx  The PowerShell log copied at the start of the run (the 4104 analysis reads this copy).
Channel-Inventory.csv        Each event channel: size, maximum size, oldest/newest event; shows whether an empty result means no retention.
Patch-Timeline.csv           Windows Update history, servicing package install times, hotfix dates, restarts.
Files-Of-Interest.csv        Recent web/script/binary files in web roots, ASP.NET temporary folders, Exchange web folders and staging paths, with SHA-256.
Scheduled-Tasks-Review.csv   Tasks matching Huntress names or suspicious actions.
Network-IOC-Check.csv        Live connections and DNS cache entries matching IOC addresses/domains (point in time).
Focus-Windows.csv            Time windows exported with ALL events (EVTX\Window<N>-<Channel>.evtx).
EVTX\Filtered-*.evtx         Event-ID-filtered copies of each channel over the review window.
Export-Status.csv, SHA256.csv  Per-file status and hashes.
Full logs (when collected) are in the matching Evidence_ folder.
"@
Set-Content -LiteralPath (Join-Path $targetDir 'README.txt') -Value $readme -Encoding UTF8

# ===================================================================================
Step 'Targeted manifest and hashes'
function Write-Manifest([string]$dir, [string]$set) {
 if (!(Test-Path -LiteralPath $dir)) { return }
 @($exportStatus | Where-Object { $_.Set -eq $set }) | Export-Csv -LiteralPath (Join-Path $dir 'Export-Status.csv') -NoTypeInformation -Encoding UTF8
 $rows = foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -Recurse | Where-Object { $_.Name -ne 'SHA256.csv' })) {
  $h = ''; try { $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash } catch { $h = 'ERROR: ' + $_.Exception.Message }
  [pscustomobject]@{ Path = $f.FullName; Bytes = $f.Length; LastWriteUtc = (ToUtcText $f.LastWriteTimeUtc); SHA256 = $h }
 }
 @($rows) | Export-Csv -LiteralPath (Join-Path $dir 'SHA256.csv') -NoTypeInformation -Encoding UTF8
}
Write-Manifest $targetDir 'Targeted'
function DirMB([string]$d) { if (!(Test-Path -LiteralPath $d)) { return 0 }; return [Math]::Round(((Get-ChildItem -LiteralPath $d -File -Recurse | Measure-Object Length -Sum).Sum) / 1MB, 1) }

$evidence = [ordered]@{ Mode = $EvidenceMode; Triggered = $evidenceTriggered; Directory = $(if ($evidenceTriggered) { $evidenceDir } else { '' }); Status = $(if ($evidenceTriggered) { 'Pending: full copy runs after Syncro reporting' } else { 'NotTriggered' }); Copied = 0; Skipped = 0; Failed = 0 }

# ===================================================================================
Step 'Report'
$strongFindings = @($findings | Where-Object { $_.Tier -in @('ConfirmedExecution', 'Strong') } | Sort-Object @{ Expression = { if ($_.Tier -eq 'ConfirmedExecution') { 0 } else { 1 } } }, TimeUtc)
$fixNotActive = $applicable -and ($exposedSites.Count -gt 0) -and (!$dotActive -or !$oobActive)
$reportable = $applicable -or ($findings.Count -gt 0) -or ($classification -in @('Critical', 'High', 'Unknown'))
$alertPlan = [System.Collections.Generic.List[object]]::new()
# v2.0: alert names come from ScanConfig Alerts; the reporting adapter decides where alerts go (an RMM alert, an email subject, a ticket).
$catCompromise = [string](Get-ConfigValue $alertCfg 'Compromise' 'NemesIIS - Compromise indicators'); $catExposure = [string](Get-ConfigValue $alertCfg 'FixNotActive' 'NemesIIS - Fix not active'); $catAttempts = [string](Get-ConfigValue $alertCfg 'Attempts' 'NemesIIS - Exploit attempts')
$AlertOnAttempts = [bool](Get-ConfigValue $alertCfg 'RaiseAttemptsAlert' $false)
# v2.2: what this server's earlier runs reported. Every run writes the state file; only Monitor mode uses it to hold back alerts.
$statePath = Join-Path $root ("NemesIIS-State_{0}.json" -f $hostName)
$prevState = $null
if (Test-Path -LiteralPath $statePath) { try { $prevState = Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 | ConvertFrom-Json } catch { Note 'State' "State file unreadable, so every indicator counts as new: $($_.Exception.Message)" } }
$prevKeys = @{}; if ($prevState) { foreach ($k in @($prevState.ReportedIndicators)) { if ($k -and $k.Key) { $prevKeys[[string]$k.Key] = $k } } }
$prevFixNotActive = [bool]($prevState -and $prevState.FixNotActive)
$prevAttemptsBeforeFix = if ($prevState -and $prevState.AttemptsBeforeFix) { [int]$prevState.AttemptsBeforeFix } else { 0 }
$runTimeText = ToUtcText $nowUtc
$newStrong = @($strongFindings | Where-Object { !$prevKeys.ContainsKey((Get-FindingKey $_ $runTimeText)) })
$attemptsBeforeFixTotal = $attemptsBeforeFix.Count + $unlistedBeforeFix
$heldBack = [System.Collections.Generic.List[string]]::new()
$alertStrong = if ($isMonitor) { $newStrong } else { $strongFindings }
if ($alertStrong.Count) {
 $lines = @($alertStrong | Select-Object -First 5 | ForEach-Object { "[$($_.Tier)] $($_.Rule) $($_.TimeUtc) $(Collapse $_.Detail 160)" })
 $alertPlan.Add([pscustomobject]@{ Category = $catCompromise; Kind = 'Compromise'; Body = "$hostName (WAN $wanText) $($alertStrong.Count) $(if ($isMonitor) { 'new ' })strong/confirmed indicator(s)$(if ($strongFindings.Count -gt $alertStrong.Count) { " ($($strongFindings.Count - $alertStrong.Count) more already reported by earlier runs)" }). Isolate-before-reboot decision needed. Targeted evidence: $targetDir`r`n" + ($lines -join "`r`n") })
} elseif ($strongFindings.Count) { $heldBack.Add("$catCompromise ($($strongFindings.Count) indicator(s), all reported by earlier runs)") }
if ($fixNotActive) {
 if ($isMonitor -and $prevFixNotActive) { $heldBack.Add("$catExposure (already reported by the previous run)") }
 else { $alertPlan.Add([pscustomobject]@{ Category = $catExposure; Kind = 'FixNotActive'; Body = "$hostName (WAN $wanText) IIS/ASP.NET with active web bindings ($(@($exposedSites | ForEach-Object Name) -join ', ')). .NET fix $($patch.DotNetExpectedKB)=$($patch.DotNetStatus); IIS OOB $($patch.OobKB)=$($patch.OobStatus); restart pending=$pendingReboot. Exploit requests: $($hitStats['Total'])$(if ($lastAttemptUtc) { ", last $lastAttemptUtc UTC" }).$(if ($patch.DotNetStatus -in @('InstalledActivationUnknown', 'NotMapped', 'Unknown') -or $patch.OobStatus -in @('InstalledActivationUnknown', 'NotMapped', 'Unknown')) { ' Status cannot be verified automatically: restart, then re-run, or check manually.' }) No changes were made by the script." }) }
}
if ($AlertOnAttempts -and $attemptsBeforeFix.Count -and !$strongFindings.Count) {
 if ($isMonitor -and $attemptsBeforeFixTotal -le $prevAttemptsBeforeFix) { $heldBack.Add("$catAttempts (no attempts before fix activation beyond the $prevAttemptsBeforeFix already reported)") }
 else { $alertPlan.Add([pscustomobject]@{ Category = $catAttempts; Kind = 'Attempts'; Body = "$hostName (WAN $wanText) $attemptsBeforeFixTotal exploit attempt(s) or suspicious finding(s) before verified fix activation; no strong indicators. First IIS request $(if ($iisHits.Count) { @($iisHits | Sort-Object TimeUtc)[0].TimeUtc } else { 'n/a' }). Targeted evidence: $targetDir" }) }
}
if ($isMonitor -and $EvidenceMode -eq 'Auto' -and @($alertPlan | Where-Object { $_.Kind -eq 'Compromise' }).Count) { $evidenceTriggered = $true; $evidence.Triggered = $true; $evidence.Directory = $evidenceDir; $evidence.Status = 'Pending: full copy runs after reporting' }
$counts = [ordered]@{}; foreach ($t in @('ConfirmedExecution', 'Strong', 'Suspicious', 'Attempt', 'AttemptRejected')) { $counts[$t] = @($findings | Where-Object Tier -eq $t).Count }
# v1.17: attempt total includes requests past the list cap (seen Dec 15 2026: Attempts=1000 shown beside 1917 requests). Only Attempt-tier
# requests can be unlisted, because Suspicious ones are always listed.
$attemptTotal = $counts.Attempt + $counts.AttemptRejected + [Math]::Max(0, $hitStats['Total'] - $iisHits.Count)
$tierRank = @{ ConfirmedExecution = 0; Strong = 1; Suspicious = 2; AttemptRejected = 3; Attempt = 4 }
$roleList = [System.Collections.Generic.List[string]]::new()
if ($iisInstalled) { $roleList.Add($(if ($aspNetInstalled) { 'IIS with ASP.NET' } else { 'IIS without ASP.NET' })) }
if ($rdgInstalled) { $roleList.Add('RD Gateway') }
if ($exchangePath) { $roleList.Add('Exchange') }
if ($features -contains 'RDS-RD-Server') { $roleList.Add('RD Session Host') }
if ($features -contains 'RDS-Web-Access') { $roleList.Add('RD Web Access') }
$roleText = if ($roleList.Count) { $roleList.ToArray() -join ', ' } else { 'none of IIS, RD Gateway or Exchange' }
$lowText = (@($iisLow | Group-Object Rule | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', ')
$countsBySource = [ordered]@{ BuiltIn = @($findings | Where-Object { $_.Source -like 'BuiltIn:*' }).Count; IocFeed = @($findings | Where-Object { $_.Source -like 'IocFeed:*' }).Count }
# Request breakdown for triage: HTTP status counts (any 200 or 500 deserves the first look; Huntress: status alone proves nothing) and log folders (W3SVC<site id>).
$hitStatusText = (@($hitStats['Status'].GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { "$($_.Key) x$($_.Value)" }) -join ', ')
$hitFolderText = (@($hitStats['Folder'].GetEnumerator() | Sort-Object Name | ForEach-Object { $fid = ($_.Name -replace '^W3SVC', ''); $sn = @($sites | Where-Object { [string]$_.Id -eq $fid } | ForEach-Object { $_.Name }) -join '/'; "$($_.Name)$(if ($sn) { " ($sn)" }) x$($_.Value)" }) -join ', ')
$report = [ordered]@{
 Schema = 'NemesIIS-Assessment-v2.2'; ScriptVersion = $ScriptVersion; Script = $ScriptName; ScriptSHA256 = $scriptSha256; ScriptPath = $scriptPath; Computer = $hostName; CollectedUtc = (ToUtcText $nowUtc)
 ReviewWindow = [ordered]@{ StartUtc = (ToUtcText $reviewStart); EndUtc = (ToUtcText $reviewEnd) }
 Classification = $classification; ClassificationReasons = @($reasons)
 FindingCountsByTier = $counts; FindingCountsBySource = $countsBySource; FindingsTotal = $findings.Count; FindingsListedMax = 100
 Findings = @($findings | Sort-Object @{ Expression = { $tierRank[$_.Tier] } }, TimeUtc | Select-Object -First 100)   # v1.14: most severe first, then the cap
 AttemptsBeforeFixActivation = ($attemptsBeforeFix.Count + $unlistedBeforeFix)
 IISRequests = [ordered]@{ Count = $hitStats['Total']; Listed = $iisHits.Count; ListCap = $MaxIisHits; BeforeFixActivation = $hitsBeforeFix; FirstUtc = (ToUtcText $hitStats['FirstUtc']); LastUtc = $lastAttemptUtc; SourceIPs = @($hitIps); StatusCounts = $hitStatusText; LogFolders = $hitFolderText }
 OS = $os; Roles = [ordered]@{ IIS = $iisInstalled; ASPNET = $aspNetInstalled; RDGateway = $rdgInstalled; Exchange = [bool]$exchangePath; Summary = $roleText; Features = $features }
 Advisories = $advisories.ToArray()
 CVE2026105519 = [ordered]@{ ShapeRequests = $n105519; CrashCoincidences = $crashCoincidences }
 Iis2BleedPattern = [ordered]@{ ShortNameRequests = @($iisLow | Where-Object { $_.Rule -eq 'IIS-REQ-SHORTNAME' }).Count; FollowedBy206 = $bleedCount; Responses206Tracked = $r206Count }
 LowTierRequests = [ordered]@{ Count = $iisLow.Count; ByRule = $lowText; NoUserAgentInExploitRequests = @($iisHits | Where-Object { $_.NoUserAgent }).Count }
 Iis2Bleed = $iis2bleed
 HttpErr = $httpErr
 CompilationLanguage = $langRows.ToArray()
 MachineKeys = [ordered]@{ ConfigFilesRead = $cfgFiles.Count; ExplicitKeyFiles = @($mkExplicit | ForEach-Object File); CustomCompilationFolders = $customTempDirs.ToArray() }
 IISGlobalModules = $moduleRows.ToArray(); Exchange = $exchangeCheck; ExchangeTransportAgents = $agentRows.ToArray()
 PowerShellLogCopiedAtStart = $psEarlyOk
 Sites = $sites; ExposedSites = @($exposedSites | ForEach-Object Name); Services = $services; Firewall = $firewall; ListeningTcpPorts = @($listening | ForEach-Object LocalPort | Sort-Object -Unique)
 Patch = $patch; IOCFeed = $ioc; Defender = $defender; Worm = $worm
 OutboundWAN = [ordered]@{ Address = $wan; Note = 'Outbound address only; not proof of inbound exposure or NAT mapping' }; IISSites = $sites; ListeningTCP = $listening
 Folders = [ordered]@{ Targeted = $targetDir; TargetedMB = (DirMB $targetDir); Evidence = $evidence; EvidenceMB = (DirMB $evidenceDir); Transcript = $transcriptPath }
 AlertPlan = @($alertPlan | ForEach-Object Category)
 Mode = [ordered]@{ Name = $runMode; Source = $modeSource; StateFile = $statePath; EarlierState = [bool]$prevState; NewIndicators = $newStrong.Count; IndicatorsReportedBefore = ($strongFindings.Count - $newStrong.Count); AlertsHeldBack = @($heldBack) }
 ScanConfig = [ordered]@{ Name = [string](Get-ConfigValue $ScanConfig 'Name' ''); Source = $configSource; ReportingAdapter = $reportingAdapter }
 ExportFailures = @($exportStatus | Where-Object { $_.Status -notin @('Exported', 'Written', 'Copied') } | Select-Object Set, Item, Status, Error)
 CollectionStatus = $status; ProcessTelemetry = $procTelemetry; Gaps = @($gaps); Warnings = @($warnings)
 Limitations = @('HTTP status codes do not prove success or failure', 'Absence of indicators is not proof of a clean server', 'Process evidence depends on Security 4688 auditing with command lines and on log retention (see Channel-Inventory.csv)', 'IIS worker children outside focus windows are found by exact parent-path match; unusual path casing is caught only inside focus windows', 'Network IOC checks are point-in-time', 'Outbound WAN address is not proof of inbound exposure; use the external tester', 'Windows Update history times are taken from the Windows Update API and treated as UTC', 'No remediation, machine-key rotation or configuration change is performed')
}
$report | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $reportPath -Encoding UTF8
$summary = "NemesIIS v$ScriptVersion $hostName Mode=$runMode WAN=$wanText Classification=$classification Confirmed=$($counts.ConfirmedExecution) Strong=$($counts.Strong) Suspicious=$($counts.Suspicious) Attempts=$attemptTotal IISRequests=$($hitStats['Total']) LastAttempt=$(if ($lastAttemptUtc) { $lastAttemptUtc } else { 'none' }) .NET=$($patch.DotNetStatus) IIS_OOB=$($patch.OobStatus) Build=$($patch.RunningBuild) RebootPending=$pendingReboot IOCFeed=$($ioc.Status)/$($ioc.RowsLoaded) Evidence=$(if ($evidenceTriggered) { 'Pending' } else { 'NotTriggered' }) TargetedFailures=$(@($exportStatus | Where-Object { $_.Set -eq 'Targeted' -and $_.Status -notin @('Exported', 'Written', 'Copied') }).Count) ProcAudit=$($procTelemetry.Events4688)/$($procTelemetry.CommandLines) Gaps=$($gaps.Count) Warnings=$($warnings.Count)"
Write-Output $summary
Write-Output "Report:   $reportPath"
Write-Output "Targeted: $targetDir"
if ($evidenceTriggered) { Write-Output "Evidence: $evidenceDir" }
# ===================================================================================
Step 'Reporting adapter (ScanConfig Reporting.Adapter), then the local Targeted package if no adapter sent one'
function New-VerifiedZip([string]$sourceDir, [string]$destZip, [bool]$excludeEvtx) {
 # Copies (never moves) the Targeted folder into a ZIP, then re-reads every entry and compares its SHA-256 with the original file.
 Add-Type -AssemblyName System.IO.Compression
 Add-Type -AssemblyName System.IO.Compression.FileSystem
 if (Test-Path -LiteralPath $destZip) { $destZip = $destZip -replace '\.zip$', ("_{0}.zip" -f (Get-Date).ToString('HHmmss')) }
 $base = $sourceDir.TrimEnd('\') + '\'
 $files = @(Get-ChildItem -LiteralPath $sourceDir -File -Recurse | Where-Object { !($excludeEvtx -and $_.FullName.Substring($base.Length) -like 'EVTX\*') })
 $zip = [IO.Compression.ZipFile]::Open($destZip, [IO.Compression.ZipArchiveMode]::Create)
 try { foreach ($f in $files) { [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $f.FullName, $f.FullName.Substring($base.Length).Replace('\', '/'), [IO.Compression.CompressionLevel]::Optimal) } } finally { $zip.Dispose() }
 $bad = 0; $sha = [Security.Cryptography.SHA256]::Create()
 $read = [IO.Compression.ZipFile]::OpenRead($destZip)
 try {
  foreach ($f in $files) {
   $e = $read.GetEntry($f.FullName.Substring($base.Length).Replace('\', '/'))
   if (!$e -or $e.Length -ne $f.Length) { $bad++; continue }
   $s = $e.Open(); try { $h = ([BitConverter]::ToString($sha.ComputeHash($s))).Replace('-', '') } finally { $s.Dispose() }
   if ($h -ne (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash) { $bad++ }
  }
 } finally { $read.Dispose(); $sha.Dispose() }
 $zi = Get-Item -LiteralPath $destZip
 return [pscustomobject]@{ Path = $destZip; Files = $files.Count; Bytes = $zi.Length; Verified = ($bad -eq 0); Mismatches = $bad; SHA256 = (Get-FileHash -LiteralPath $destZip -Algorithm SHA256).Hash; WithoutEvtx = $excludeEvtx }
}
function Get-ReportDigest([string]$packageLine) {
 # v2.0: plain-text digest of the results for any reporting adapter (the Syncro adapter emails it). $packageLine describes the
 # package the adapter sent, for example "Package on the Syncro asset: ...".
 $sb = New-Object System.Text.StringBuilder
 [void]$sb.AppendLine($summary); [void]$sb.AppendLine('')
 [void]$sb.AppendLine("SCRIPT: $ScriptName SHA-256 $scriptSha256")
 [void]$sb.AppendLine("PUBLIC WAN (outbound): $wanText (the address this server goes out on; which public address publishes its services inbound is not verified)")
 [void]$sb.AppendLine("SERVER ROLES: $roleText")
 if (@($sites).Count) { [void]$sb.AppendLine('IIS SITES:'); foreach ($s in @($sites)) { [void]$sb.AppendLine("  $($s.Name) [$($s.State)] $(@($s.Bindings) -join ', ')") } } else { [void]$sb.AppendLine('IIS SITES: none') }
 if ($langRows.Count) { [void]$sb.AppendLine('COMPILATION LANGUAGE (information only; never changes the classification):'); foreach ($lr in @($langRows | Select-Object -First 15)) { [void]$sb.AppendLine("  $($lr.Site) $($lr.Application) = $($lr.DefaultLanguage) (set in $($lr.SetIn))") }; if ($langRows.Count -gt 15) { [void]$sb.AppendLine("  ... $($langRows.Count - 15) more in Compilation-Language.csv") } }
 [void]$sb.AppendLine("Classification: $classification"); foreach ($r in $reasons) { [void]$sb.AppendLine("  - $r") }
 [void]$sb.AppendLine("Alerts raised: $(if ($alertPlan.Count) { (@($alertPlan | ForEach-Object Category) -join '; ') } else { 'none' })")
 [void]$sb.AppendLine("Mode: $runMode ($modeSource)$(if ($heldBack.Count) { "; held back as already reported: $(@($heldBack) -join '; ')" })")
 [void]$sb.AppendLine(''); [void]$sb.AppendLine('PATCH')
 [void]$sb.AppendLine("  .NET: expected $($patch.DotNetExpectedKB) ($($patch.DotNetVersion)) status $($patch.DotNetStatus); installed $($patch.DotNetInstallUtc) [$($patch.DotNetInstallSource)]; active since $($patch.DotNetActiveSinceUtc)$(if ($patch.DotNetActiveSinceSource) { " ($($patch.DotNetActiveSinceSource))" }))")
 [void]$sb.AppendLine("  System.Web.dll: lowest copy $($patch.DotNetFileBuild), fixed from $($patch.DotNetFixedBuild) ($(@($patch.DotNetFileCheck).Count) copies checked); Framework64 copy $($patch.SystemWebVersion)")
 [void]$sb.AppendLine("  IIS OOB: $($patch.OobKB) status $($patch.OobStatus); running build $($patch.RunningBuild), required $($patch.OobRequiredBuild); last boot $($patch.LastBootUtc); restart pending $pendingReboot $($patch.PendingReasons)")
 [void]$sb.AppendLine("  iis2bleed (CVE-2026-145705, HTTP.sys): $($iis2bleed.Status); running build $($iis2bleed.RunningBuild)$(if ($iis2bleed.RequiredBuild) { ", required $($iis2bleed.RequiredBuild)" })")
 [void]$sb.AppendLine(''); [void]$sb.AppendLine("IIS EXPLOIT REQUESTS: $($hitStats['Total'])$(if ($hitStats['Total'] -gt $iisHits.Count) { " (first $($iisHits.Count) listed; -MaxIisHits $MaxIisHits)" }), $hitsBeforeFix before the .NET fix was verified active (source IPs: $(@($hitIps) -join ', '))")
 [void]$sb.AppendLine("  HTTP.sys error log (HTTPERR): $($httpErr.State), $($httpErr.Files) files, $($httpErr.Matches) exploit-shaped requests, $($httpErr.AbandonedByAppPool) requests abandoned by a worker process")
 [void]$sb.AppendLine("  CVE-2026-105519 request shapes: $n105519 ($crashCoincidences near an IIS worker crash); lower-tier requests: $($iisLow.Count)$(if ($lowText) { " ($lowText)" }); iis2bleed short-name then 206: $bleedCount")
 if ($hitStats['Total']) { [void]$sb.AppendLine("  HTTP status: $hitStatusText"); [void]$sb.AppendLine("  Sites: $hitFolderText"); [void]$sb.AppendLine("  First $(ToUtcText $hitStats['FirstUtc']), last $lastAttemptUtc") }
 [void]$sb.AppendLine("PROCESS AUDITING: Security 4688 $($procTelemetry.Events4688), command lines $($procTelemetry.CommandLines) (policy $($procTelemetry.CmdLinePolicy))$(if ($procTelemetry.NewestUtc) { ", newest $($procTelemetry.NewestUtc)" })$(if ($procTelemetry.Note) { ". $($procTelemetry.Note)" })")
 foreach ($h in @($iisHits | Sort-Object TimeUtc | Select-Object -First 25)) { [void]$sb.AppendLine("  $($h.TimeUtc) $($h.ClientIP) status $($h.Status) $($h.Rule) [$($h.Tier)] $(Split-Path $h.File -Leaf)") }
 if ($iisHits.Count -gt 25) { [void]$sb.AppendLine("  ... $($iisHits.Count - 25) more in IIS-Exploit-Requests.csv") }
 [void]$sb.AppendLine(''); [void]$sb.AppendLine("FINDINGS (ConfirmedExecution $($counts.ConfirmedExecution), Strong $($counts.Strong), Suspicious $($counts.Suspicious), Attempt $($counts.Attempt), AttemptRejected $($counts.AttemptRejected))")
 $order = $tierRank
 foreach ($f in @($findings | Where-Object { $_.Rule -notlike 'IIS-REQ-*' } | Sort-Object @{ Expression = { $order[$_.Tier] } }, TimeUtc | Select-Object -First 30)) { [void]$sb.AppendLine("  [$($f.Tier)] $($f.Rule) $($f.TimeUtc) $($f.Source) $(Collapse $f.Detail 220)") }
 if ($advisories.Count) { [void]$sb.AppendLine(''); [void]$sb.AppendLine("CONFIGURATION TO REVIEW ($($advisories.Count); does not change the classification)"); foreach ($a in @($advisories.ToArray() | Select-Object -First 20)) { [void]$sb.AppendLine("  - $(Collapse $a 300)") } }
 if (@($gaps).Count -or $warnings.Count) { [void]$sb.AppendLine(''); [void]$sb.AppendLine('GAPS AND WARNINGS'); foreach ($g in $gaps) { [void]$sb.AppendLine("  - $g") }; foreach ($w in @($warnings | Select-Object -First 15)) { [void]$sb.AppendLine("  - $(Collapse $w 220)") } }
 [void]$sb.AppendLine(''); [void]$sb.AppendLine('EVIDENCE ON THE SERVER')
 [void]$sb.AppendLine("  Targeted: $targetDir ($((DirMB $targetDir)) MB)")
 [void]$sb.AppendLine("  Full: $(if ($evidenceTriggered) { "$evidenceDir (copy starts after this email; its Export-Status.csv and the local JSON record the outcome)" } else { 'not collected' })")
 [void]$sb.AppendLine("  $packageLine")
 [void]$sb.AppendLine("  JSON report: $(Split-Path $reportPath -Leaf)")
 $body = $sb.ToString(); if ($body.Length -gt 20000) { $body = $body.Substring(0, 20000) + "`r`n[truncated]" }
 return $body
}
# v2.0: everything an adapter needs, in one table (src/reporting/README.md). Adapters may add keys; they set Handled = $true when
# they reported, and Package to the verified ZIP result when they built one.
$reportContext = [ordered]@{
 HostName = $hostName; ScriptVersion = $ScriptVersion; ScriptName = $ScriptName; ScriptSHA256 = $scriptSha256; NowUtc = $nowUtc; Inv = $Inv
 Classification = $classification; Reasons = @($reasons); WanText = $wanText; Summary = $summary
 Report = $report; ReportPath = $reportPath; TargetDir = $targetDir; ZipPath = $zipPath
 AlertPlan = $alertPlan.ToArray(); AlertNames = [ordered]@{ Compromise = $catCompromise; FixNotActive = $catExposure; Attempts = $catAttempts }
 Reportable = $reportable; Applicable = $applicable; FixNotActive = $fixNotActive; FixesVerifiedActive = ($dotActive -and $oobActive)
 StrongCount = $strongFindings.Count; AttemptTotal = $attemptTotal; IisRequestCount = $hitStats['Total']; LastAttemptUtc = $lastAttemptUtc
 DotNetStatus = $patch.DotNetStatus; OobStatus = $patch.OobStatus; ProcessAuditing = $procLabel; AdvisoryCount = $advisories.Count
 TargetedFailures = @($exportStatus | Where-Object { $_.Set -eq 'Targeted' -and $_.Status -notin @('Exported', 'Written', 'Copied') }).Count
 Mode = $runMode; AlertsHeldBack = @($heldBack)
 Config = $reportingCfg; Handled = $false; Package = $null
}
if ($reportingAdapter -ne 'None' -and $ReportingAdapters[$reportingAdapter].Report) {
 try { foreach ($o in $ReportingAdapters[$reportingAdapter].Report.Invoke($reportContext)) { Write-Output $o } } catch { Write-Warning "Reporting adapter '$reportingAdapter' failed: $($_.Exception.Message)" }
}
if (!$reportContext.Handled) {
 Write-Output "Local mode: no reporting adapter ran ($reportingAdapter$(if ($NoReporting) { ', -NoReporting' })); results are in the local files only."
 if ($alertPlan.Count) { Write-Output ("Would raise alert(s): " + (@($alertPlan | ForEach-Object Category) -join '; ')) }
 # Local runs build the same verified Targeted package that an adapter would send, ready to hand over for review.
 if (!$reportContext.Package) {
  try {
   $zipResult = New-VerifiedZip $targetDir $zipPath $false
   Write-Output ("Targeted package: {0} ({1} MB, {2} files, verified {3}, SHA-256 {4})" -f $zipResult.Path, [Math]::Round($zipResult.Bytes / 1MB, 1), $zipResult.Files, $zipResult.Verified, $zipResult.SHA256)
  } catch { Write-Warning "Targeted package not created: $($_.Exception.Message)" }
 }
}
# v2.2: record what this run reported, for the next Monitor run. Earlier entries are kept (newest 1000), so an indicator that
# leaves the review window and comes back is still known. Written inside the output folder only.
try {
 $stateRows = [System.Collections.Generic.List[object]]::new(); $seen = @{}
 foreach ($f in $strongFindings) { $k = Get-FindingKey $f $runTimeText; if ($seen.ContainsKey($k)) { continue }; $seen[$k] = $true; $first = if ($prevKeys.ContainsKey($k)) { [string]$prevKeys[$k].FirstReportedUtc } else { $runTimeText }; $stateRows.Add([pscustomobject]@{ Key = $k; Rule = $f.Rule; Tier = $f.Tier; TimeUtc = $f.TimeUtc; FirstReportedUtc = $first; LastSeenUtc = $runTimeText }) }
 foreach ($k in @($prevKeys.Keys)) { if (!$seen.ContainsKey($k)) { $stateRows.Add($prevKeys[$k]) } }
 $stateOut = [ordered]@{ Schema = 'NemesIIS-State-v1'; Computer = $hostName; UpdatedUtc = $runTimeText; LastMode = $runMode; LastScriptVersion = $ScriptVersion; FixNotActive = $fixNotActive; AttemptsBeforeFix = $attemptsBeforeFixTotal; ReportedIndicators = @($stateRows | Sort-Object { [string]$_.LastSeenUtc } -Descending | Select-Object -First 1000) }
 $stateOut | ConvertTo-Json -Depth 4 | Out-File -LiteralPath $statePath -Encoding UTF8
 Write-Output "State: $statePath ($(@($stateOut.ReportedIndicators).Count) indicator(s) recorded; mode $runMode)"
} catch { Write-Warning "State file not written; the next Monitor run treats every indicator as new: $($_.Exception.Message)" }
# ===================================================================================
Step 'Full evidence (complete IIS logs and event channels; after reporting)'
if ($evidenceTriggered) {
 New-Item -ItemType Directory -Force -Path $evidenceDir | Out-Null; $evidence.Directory = $evidenceDir
 $minFree = [long]$MinFreeSpaceGB * 1GB
 $iisOut = Join-Path $evidenceDir 'IIS'; New-Item -ItemType Directory -Force -Path $iisOut | Out-Null
 foreach ($f in $logFiles) {
  $dest = Join-Path $iisOut ((Split-Path (Split-Path $f.FullName -Parent) -Leaf) + '_' + $f.Name)
  if ((FreeBytes $evidenceDir) -ge 0 -and ((FreeBytes $evidenceDir) - $f.Length) -lt $minFree) { AddExport 'Evidence' $f.FullName 'SkippedDiskSpace' '' "Would leave less than $MinFreeSpaceGB GB free"; $evidence.Skipped++; continue }
  try { Copy-Shared $f.FullName $dest; AddExport 'Evidence' $f.FullName 'Copied' $dest; $evidence.Copied++ } catch { AddExport 'Evidence' $f.FullName 'Failed' $dest $_.Exception.Message; $evidence.Failed++ }
 }
 $evtxOut = Join-Path $evidenceDir 'EVTX'; New-Item -ItemType Directory -Force -Path $evtxOut | Out-Null
 # Smallest channels first, so one oversized channel can never block the others.
 foreach ($c in @($inventory | Where-Object { $_.Present } | Sort-Object { [double]$_.FileSizeMB })) {
  $dest = Join-Path $evtxOut (($c.Channel -replace '[^A-Za-z0-9_-]', '_') + '.evtx'); $sizeBytes = [long]([double]$c.FileSizeMB * 1MB)
  if ([double]$c.FileSizeMB -gt $MaxFullChannelMB) { AddExport 'Evidence' $c.Channel 'SkippedTooLarge' '' "$($c.FileSizeMB) MB exceeds -MaxFullChannelMB $MaxFullChannelMB; targeted extract covers it"; $evidence.Skipped++; continue }
  if ((FreeBytes $evidenceDir) -ge 0 -and ((FreeBytes $evidenceDir) - [long]($sizeBytes * 1.1)) -lt $minFree) { AddExport 'Evidence' $c.Channel 'SkippedDiskSpace' '' "Would leave less than $MinFreeSpaceGB GB free"; $evidence.Skipped++; continue }
  Write-Host ("  Full export {0} ({1} MB)" -f $c.Channel, $c.FileSizeMB) -ForegroundColor DarkCyan
  if (Export-Evtx 'Evidence' $c.Channel $dest) { $evidence.Copied++ } else { $evidence.Failed++ }
 }
 if ($evidence.Skipped -or $evidence.Failed) { Note 'Evidence' "Full evidence incomplete: $($evidence.Skipped) skipped, $($evidence.Failed) failed (see Export-Status.csv)" }
} else { Write-Host '  Full evidence not triggered (targeted evidence still written)' }

if ($evidenceTriggered) {
 Write-Manifest $evidenceDir 'Evidence'
 $evidence.Status = if ($evidence.Skipped -or $evidence.Failed) { 'Incomplete (see Export-Status.csv)' } else { 'Complete' }
 $report.Folders.EvidenceMB = (DirMB $evidenceDir)
 $report.ExportFailures = @($exportStatus | Where-Object { $_.Status -notin @('Exported', 'Written', 'Copied') } | Select-Object Set, Item, Status, Error)
 $report.Warnings = @($warnings)
 try { $report | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $reportPath -Encoding UTF8; Write-Output "Local JSON updated with full evidence outcome: $($evidence.Status)" } catch { Write-Warning "Local JSON update failed: $($_.Exception.Message)" }
 Write-Output ("Full evidence: {0} copied, {1} skipped, {2} failed -> {3}" -f $evidence.Copied, $evidence.Skipped, $evidence.Failed, $evidenceDir)
}
if ($transcribing) { try { Stop-Transcript | Out-Null } catch {} }

# Reporting adapters

The collector (`src/Invoke-NemesIISAssessment.ps1`) finds, classifies and writes everything to the output folder on the
server: the JSON report, the Targeted evidence folder, the transcript and, when triggered, the full Evidence folder. A
**reporting adapter** decides what is sent somewhere else, for example an RMM alert, an email or a ticket. The collector
works without one: with `Reporting.Adapter = 'None'` in the scan config (or `-NoReporting` on the command line) the results
stay in the local files, and the verified ZIP of the Targeted folder is still built for hand-over.

`tools/Build-Release.ps1` embeds every `*.ps1` file in this folder into the one script it builds; the scan config picks
which adapter runs. Servers never download anything.

| Adapter | What it does |
|---|---|
| `None` | Not a file: local files only. Also used when the chosen adapter cannot run (for example Syncro settings on a server run by hand). |
| `Syncro.ps1` | Worked example for an RMM: Recent Activity rows, asset custom field, RMM alerts, JSON and ZIP upload, email digest. Settings in `Reporting.Syncro` of the scan config. |

## Writing your own adapter

Create `src/reporting/<Name>.ps1` (plain ASCII, LF, Windows PowerShell 5.1 syntax) and set `Reporting.Adapter = '<Name>'`
in your scan config. Settings for it go in `Reporting.<Name>` of the scan config; read them from `$Context.Config['<Name>']`.
The file defines two functions and registers them on its last line:

```powershell
function Start-MyReporting($Context) { }    # optional; runs at the start of every run
function Invoke-MyReporting($Context) {     # runs after the JSON report is written, before the full evidence copy
    # ... send what you need ...
    $Context.Handled = $true                 # say so when you reported; otherwise the collector falls back to local mode
}
$ReportingAdapters['My'] = [pscustomobject]@{ Start = ${function:Start-MyReporting}; Report = ${function:Invoke-MyReporting} }
```

Text an adapter writes with `Write-Output` goes to the console and the transcript. An error thrown by an adapter is reported
as a warning; the collector carries on with the full evidence copy.

### What the start hook receives

`ScriptVersion`, `HostName`, `NowUtc` (DateTime, UTC) and `Config` (the scan config's `Reporting` table).

### What the report hook receives (`$Context`, an ordered table)

| Key | Meaning |
|---|---|
| `HostName`, `ScriptVersion`, `ScriptName`, `ScriptSHA256`, `NowUtc`, `Inv` | Who ran, which copy, when; `Inv` is the invariant culture for formatting. |
| `Classification`, `Reasons` | The result (Critical, High, Restart pending, Review, Unknown, ...) and why. |
| `Summary` | One-line summary, as printed on the console. |
| `WanText` | Outbound WAN address, or `unknown` (not proof of inbound exposure). |
| `Report` | The whole JSON report as a table (same content as the file). |
| `ReportPath`, `TargetDir`, `ZipPath` | The JSON file, the Targeted folder, and where a Targeted ZIP should go (all inside the output folder). |
| `AlertPlan` | Alerts that are due: objects with `Category` (an alert name from the scan config), `Kind` (`Compromise`, `FixNotActive` or `Attempts`) and `Body`. In Monitor mode only what earlier runs did not report. |
| `Mode`, `AlertsHeldBack` | v2.2: the run mode (`Assessment` or `Monitor`) and, in Monitor mode, the alerts held back because earlier runs reported them. |
| `AlertNames` | `Compromise`, `FixNotActive`, `Attempts`: the alert names from the scan config. |
| `Reportable` | True when the server is worth reporting on (IIS with ASP.NET, any finding, or Critical/High/Unknown). |
| `Applicable`, `FixNotActive`, `FixesVerifiedActive` | Exposure state, for closing an earlier 'fix not active' alert. |
| `StrongCount`, `AttemptTotal`, `IisRequestCount`, `LastAttemptUtc` | Headline counts. |
| `DotNetStatus`, `OobStatus`, `ProcessAuditing`, `AdvisoryCount`, `TargetedFailures` | Patch, telemetry and collection state. |
| `Config` | The scan config's `Reporting` table, with the current mode's `Modes.<mode>.Reporting` settings laid over it. |
| `Handled`, `Package` | Set by the adapter: `Handled = $true` when it reported; `Package` = the result of `New-VerifiedZip` if it built one. |

Collector functions an adapter may call:

- `New-VerifiedZip $targetDir $zipPath $false` builds a ZIP of the Targeted folder (copies, never moves), re-reads every entry
  and compares its SHA-256 with the original. The third argument `$true` leaves out the EVTX files (for size limits).
  Returns `Path`, `Files`, `Bytes`, `Verified`, `Mismatches`, `SHA256`, `WithoutEvtx`.
- `Get-ReportDigest '<package line>'` returns a plain-text digest of the results for an email or ticket body.
- `Collapse '<text>' <max length>` flattens whitespace and shortens text.

### Rules for adapters

The collector is read-only on the server (see `.github/copilot-instructions.md`, rule 2). An adapter may only write inside the
output folder (use `$Context.TargetDir`, `$Context.ZipPath`, `$Context.ReportPath`), and may send data only to the reporting
service it is for. The read-only guard in `tests/` checks the built script, adapters included; a new command that can change
the system must be added to `tests/readonly-allowlist.psd1`, with the reason, in a reviewed pull request.

# Contributing

Thank you for helping. This collector runs on production servers, often unattended as SYSTEM, so every change follows a
few rules. CI checks most of them.

## Rules

1. **Read-only.** The collector must never patch, restart, stop or change services, sites or application pools, change
   audit policy or Defender settings, clear or resize logs, change credentials, or delete anything outside its own output
   folder. Its only writes are under the scan config's `OutputRoot`. `tests/ReadOnlyGuard.ps1` and
   `tests/readonly-allowlist.psd1` enforce this; a change to the allow-list needs a clear reason in the pull request.
2. **No new outbound network calls** beyond the WAN address lookup and the chosen reporting adapter.
3. **Cite sources.** Every new detection names its source (vendor advisory, research write-up). Every new Windows command,
   event ID, registry path, KB or build number links to Microsoft documentation (Microsoft Learn, Microsoft Support or
   MSRC). New indicators go in both `ioc/NemesIIS-IOCs.csv` and the embedded feed, with a row in `ioc/SOURCES.md`.
4. **Never call a server clean.** "No indicators found in the reviewed telemetry" is the strongest wording. HTTP status
   does not prove success or failure, and a request alone does not prove code ran.
5. **Windows PowerShell 5.1** on Windows Server 2016 to 2025. No PowerShell 7-only syntax (`??`, `?.`, ternary,
   `ForEach-Object -Parallel`, `&&` / `||`).
6. **Plain ASCII, LF line endings, no BOM** in `.ps1` and `.psd1` files. Windows PowerShell 5.1 reads BOM-less files in
   the ANSI code page, so one non-ASCII character can break a string or a regex.
7. **Small diffs.** Do not reformat or re-indent the collector. One logical change per commit. When the version changes,
   every version string moves together (the tests list them).
8. **No real evidence in git.** No logs, EVTX files, JSON reports, machine keys, tokens or server names from real systems.
   Test fixtures are synthetic.

## Testing

```powershell
Install-Module Pester -RequiredVersion 5.9.1 -Scope CurrentUser
Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser
Invoke-Pester -Path tests -Output Detailed
```

Static tests are not a test of behaviour. For a detection change, say in the pull request which Windows Server version you
ran it on, how (by hand or RMM), and what changed in the report. Never attach the report or evidence itself.

# NemesIIS Fleet Assessment

A read-only PowerShell collector that tells you, server by server, whether a Windows IIS server is exposed to **NemesIIS
(CVE-2026-142748)** and the related IIS flaws, whether it was attacked, and whether there are signs the attack worked. It
checks patch state from the files on disk, reads IIS and HTTP.sys logs for exploit requests, inspects Windows event logs,
files, configuration, scheduled tasks and network state for compromise indicators, gives each server one plain
classification, and packages the evidence with hashes so it can be reviewed or handed to an incident responder.

One script, no modules, no install. Runs under Windows PowerShell 5.1 on Windows Server 2016, 2019, 2022 and 2025, either by
hand or from an RMM as SYSTEM.

**Built for fleets.** It was designed for managed service providers (MSPs) and IT teams with many Windows servers: run the
same script everywhere from your RMM, get one structured JSON report and one classification per server, and send the
results where you already work (RMM alerts, email, tickets) through a small reporting adapter. It works just as well on a
single server run by hand.

> **Status (December 2026).** NemesIIS is being exploited in the wild and indicators are still changing. The collector
> reports what it finds and what it could not see. It never says a server is clean: "no indicators found in the reviewed
> telemetry" is the strongest result it gives. See [What it cannot see](#what-it-cannot-see).

> [!WARNING]
> **Read [Before you use it](#before-you-use-it) first.** This tool was written largely by an AI model, and what it checks
> for reflects public information from December 11 to 17, 2026. Nobody has independently verified every check against
> every source.

## Contents

- [Before you use it](#before-you-use-it)
- [At a glance](#at-a-glance)
- [Who it is for](#who-it-is-for)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [What it checks](#what-it-checks)
  - [Patch state](#patch-state)
  - [Web request inspection: IIS and HTTP.sys logs](#web-request-inspection-iis-and-httpsys-logs)
  - [Windows event inspection](#windows-event-inspection)
  - [Files, configuration, persistence and network](#files-configuration-persistence-and-network)
  - [IOC feed](#ioc-feed)
- [How a server is classified](#how-a-server-is-classified)
- [Forensic logging and evidence](#forensic-logging-and-evidence)
- [Reading the results](#reading-the-results)
- [Configuration](#configuration)
- [Parameters](#parameters)
- [Running it from an RMM](#running-it-from-an-rmm)
- [Reporting adapters](#reporting-adapters)
- [Read-only promise](#read-only-promise)
- [What it cannot see](#what-it-cannot-see)
- [Repository layout](#repository-layout)
- [Testing and contributing](#testing-and-contributing)
- [Sources](#sources)
- [License](#license)

## Before you use it

Please read this section before you run the collector or rely on its results.

**It was written with AI.** Most of the code, the detection rules and this documentation were written by Claude, an AI
model made by Anthropic, at the direction of the maintainer during a live incident. The maintainer runs Windows servers for
a living, but is not a software developer and has not reviewed every line of the code. The design choices, test runs and
release decisions were made by a person; the bulk of the implementation was not.

**What it looks for is a snapshot in time.** The request patterns, event IDs, file paths, indicators (IOCs), fixed build
numbers and classification rules were built from what was publicly known on **December 11, 2026**, with updates made
through **December 17, 2026** as new information appeared. NemesIIS was still being actively exploited and studied at that
time. Attackers change their methods, vendors publish new indicators and corrected guidance, and later Microsoft updates
change build numbers. Anything published after those dates is not in this version unless a later release says so.

**It has not been independently verified.** The sources behind each check are cited in the code and in `ioc/SOURCES.md`,
but no person has had the time to confirm that every check matches its source, that the list of checks is complete, or
that it is still the right list to check. Treat it as one source of leads, not as the final word.

**What has been tested.** Each release is run on a small number of real Windows servers (Server 2016 and 2022, with IIS,
Exchange and RD Gateway) before it is published, and its static checks run in CI on every change. That shows it runs and
gives consistent results on those servers. It does not prove that every detection catches what it is meant to catch, or
that it behaves the same on every configuration.

What this means for you:

- Check current guidance from Microsoft and your security vendors, and compare it with [What it checks](#what-it-checks).
- Read the code before you run it on servers you are responsible for. It is one PowerShell file, and the
  [read-only promise](#read-only-promise) is enforced by a CI test you can read.
- Try it on one server before a fleet.
- A quiet result is not an all-clear. See [What it cannot see](#what-it-cannot-see).
- If you find a check that is wrong, missing or out of date, please open an issue with the source.

The software is provided as is, without warranty of any kind (see [License](#license)).

## At a glance

| Item | Detail |
| --- | --- |
| Covers | CVE-2026-142748 (NemesIIS, ASP.NET runtime compilation), CVE-2026-105519 (IIS, out-of-band fix), CVE-2026-145705 (iis2bleed, HTTP.sys) |
| Runs on | Windows Server 2016, 2019, 2022, 2025. Windows PowerShell 5.1. Elevated, or SYSTEM under an RMM |
| Needs | Nothing installed. The IOC feed and your scan config are built into the one script |
| Changes on the server | Nothing. It only writes inside its own output folder ([read-only promise](#read-only-promise)) |
| Network calls | One outbound WAN address lookup. Your reporting adapter, if you use one |
| Output | JSON report, targeted evidence folder and verified ZIP, optional full evidence, console transcript |
| Result | One classification per server: `Critical`, `High`, `Restart pending`, `Review`, `Unknown` or `No applicable exposure identified` |
| Run time | Minutes on most servers; longer with very large Security logs or full evidence copies |

## Who it is for

| You are | How you would use it |
| --- | --- |
| An MSP | Build one script per client (or one for all) with your own scan config, push it from your RMM to every Windows server, and let the reporting adapter raise alerts and collect the JSON and evidence ZIP centrally. Sort the fleet by classification and work the `Critical` and `High` servers first. |
| An IT team with many servers | Same as an MSP, from your own RMM or software deployment tool. Compare runs over time with the compare tool. |
| An admin with a few servers | Run it by hand, elevated, and read the JSON report and the Targeted folder. No adapter needed. |
| An incident responder | Use `-FocusStartUtc` / `-FocusEndUtc` and `-EvidenceMode Always` to collect a complete, hashed evidence set from a server you are investigating. |

Everything a site needs to change (output folder, alert names, reporting, approved items) lives in one data-only scan
config, so the detection code is the same for everyone.

## How it works

```mermaid
flowchart LR
    A[Inventory<br/>OS, roles, IIS sites] --> B[Patch state<br/>from file builds]
    B --> C[IIS + HTTPERR logs<br/>exploit requests]
    C --> D[Event logs<br/>Security, System,<br/>Application, PowerShell,<br/>Defender, RD Gateway]
    D --> E[Files, config,<br/>tasks, network,<br/>IOC matches]
    E --> F{Classify}
    F --> G[JSON report +<br/>Targeted evidence]
    G --> H[Reporting adapter<br/>optional]
    H --> I[Full evidence<br/>when triggered]
```

The repository keeps three parts apart, and a build step joins them into the single file that runs on a server:

| Part | Where | What it holds |
| --- | --- | --- |
| Detection | `src/Invoke-NemesIISAssessment.ps1` | Every check, the classification, the JSON report and the evidence collection. Names no site and no product. |
| Scan config | `config/ScanConfig.example.psd1` (template) | Your output folder, parameter defaults, alert names, reporting choice and the items you have checked and approved. Data only. |
| Reporting | `src/reporting/` | Optional adapters that send the result somewhere (an RMM, email, a ticket). `None` = local files only. |

## Quick start

All commands run in Windows PowerShell 5.1. Set the two folders first; every example below uses them.

```powershell
$Repo   = 'C:\Path\To\nemesiis'          # where you cloned or unzipped this repository (your workstation)
$Deploy = 'C:\Path\On\Server'            # where you copy the built script on the server
```

**1. Create your scan config** (once, on your workstation). It asks a few questions and writes a `.psd1` file. You can
also copy `config\ScanConfig.example.psd1` and edit it by hand.

```powershell
powershell.exe -ExecutionPolicy Bypass -File "$Repo\tools\New-NemesIISScanConfig.ps1" -OutFile "$Repo\config\ScanConfig.MySite.psd1"
```

**2. Build the script** with your config embedded. The result is one file plus its SHA-256, in `dist\<config Name>\`.

```powershell
powershell.exe -ExecutionPolicy Bypass -File "$Repo\tools\Build-Release.ps1" -ConfigPath "$Repo\config\ScanConfig.MySite.psd1"
```

**3. Run it on the server** from an elevated prompt, after copying the built file to `$Deploy`:

```powershell
powershell.exe -ExecutionPolicy Bypass -File "$Deploy\Invoke-NemesIISAssessment-v2.0.ps1"
```

Results go to the `OutputRoot` folder named in your config (the template uses `C:\ProgramData\NemesIIS`).

Want to try it without building? Run the source file with a config passed in. No reporting adapter is loaded this way, so
the results stay in local files:

```powershell
powershell.exe -ExecutionPolicy Bypass -File "$Repo\src\Invoke-NemesIISAssessment.ps1" -ConfigPath "$Repo\config\ScanConfig.MySite.psd1"
```

Without any config the collector stops before writing anything and tells you to run `New-NemesIISScanConfig.ps1`. It
never prompts, because it usually runs unattended.

Common variations:

```powershell
# Fleet triage: report and targeted evidence only, never the full log copy
powershell.exe -ExecutionPolicy Bypass -File "$Deploy\Invoke-NemesIISAssessment-v2.0.ps1" -EvidenceMode Never

# You already know the attack window: export every event inside it
powershell.exe -ExecutionPolicy Bypass -File "$Deploy\Invoke-NemesIISAssessment-v2.0.ps1" -FocusStartUtc 2026-12-10T14:45:00Z -FocusEndUtc 2026-12-10T20:15:00Z

# Local files only, whatever adapter the config names
powershell.exe -ExecutionPolicy Bypass -File "$Deploy\Invoke-NemesIISAssessment-v2.0.ps1" -NoReporting
```

## What it checks

The collector runs 16 stages in a fixed order. The console shows each one as `[n/16]`.

| # | Stage |
| --- | --- |
| 1 | OS, roles, services and IIS sites |
| 2 | Patch inventory, install times and activation |
| 3 | IIS logs: exploit requests, file by file |
| 4 | Event-log inventory: retention and coverage |
| 5 | Windows events of interest: structured extract |
| 6 | IOC feed (embedded or supplied) and validation |
| 7 | Configuration: machine keys, compilation folders, IIS modules, Exchange agents and AMSI, iis2bleed build |
| 8 | Files of interest: web content, compiler output, staging and persistence paths |
| 9 | Scheduled tasks, Defender configuration and network indicators |
| 10 | Classification (explicit rules) |
| 11 | Targeted evidence: filtered and attack-window event logs |
| 12 | Targeted evidence: CSV extracts for review |
| 13 | Targeted manifest and hashes |
| 14 | Report |
| 15 | Reporting adapter, then the local Targeted ZIP if no adapter sent one |
| 16 | Full evidence: complete IIS logs and event channels (after reporting) |

### Patch state

A fix only protects a server once it is installed **and** the server has restarted. The collector checks both.

| Check | How |
| --- | --- |
| .NET Framework fix (CVE-2026-142748) | Reads the file build of every `System.Web.dll` copy (GAC_64, GAC_32, Framework64, Framework) and compares it with the first fixed build of its servicing branch: 4.8.1 = `4.8.9366.0`, 4.8 = `4.8.4813.0`. A later cumulative update keeps the same or a higher build, so a superseding update never turns a patched server into "not found". |
| IIS out-of-band fix (CVE-2026-105519) | Running build revision (UBR) against the first fixed build for the OS. |
| iis2bleed (CVE-2026-145705) | Running build against the fixed HTTP.sys build for the OS. |
| Install time | Windows Update history, `Get-HotFix`, Component Based Servicing records and Setup log events 1 to 4. Only a successful install counts. |
| Activation | A fix is active from the first restart after its install. Pending-restart flags (CBS, Windows Update, pending file renames) are read too. |

Each fix gets one status: `ActiveVerified` means done. Anything else (`InstalledRestartPending`, `InstalledActivationUnknown`,
`NotActive`, `NotFound`, `NotMapped`, `Unknown`) means the fix is still needed, and the status says why.

### Web request inspection: IIS and HTTP.sys logs

Every W3C log file of every IIS site in the review window is read line by line (up to `-MaxIisLogFiles`), plus the HTTP.sys
error logs (`HTTPERR`), which are often the only web record when sites are stopped but another service (such as RD Gateway)
still listens on 443.

| Request pattern | Rule | Tier |
| --- | --- | --- |
| Exploit marker text in the request | `IIS-REQ-NEMESIIS-MARKER` | Attempt |
| NemesIIS shape: a quote or line-separator breakout (raw, UTF-8 and `%u` encoded, including U+201C/D, U+2028, U+2029 and the fullwidth quote U+FF02) together with the WinSxS carrier page or a long multi-dot path | `IIS-REQ-NEMESIIS-SHAPE` | Attempt |
| Paths named in published indicators | `IIS-REQ-HUNTRESS-PATH` | Attempt |
| Exchange certificate export | `IIS-REQ-EXCHANGE-CERT-EXPORT` | Attempt |
| Read-back of exploit output files | `IIS-REQ-OUTPUT-READBACK` | Suspicious |
| CVE-2026-105519 shape (cookieless session token) | `IIS-REQ-105519-SHAPE` | Attempt |
| Traversal to `WebResource.axd` | `IIS-REQ-105519-TRAVERSAL-AXD` | Suspicious |
| CVE-2026-105519 shape within `-CrashWindowSeconds` of an IIS worker crash | `IIS-105519-SHAPE-NEAR-W3WP-CRASH` | Suspicious |
| iis2bleed: 8.3 short-name probing followed by a `206` response | `IIS-IIS2BLEED-SHORTNAME-THEN-206` | Suspicious |
| Client IP address in the IOC feed | `NET-IOC-IIS-CLIENT` | Suspicious |

An exploit-shaped request answered `200` is raised from Attempt to Suspicious, because it deserves a look; the status alone
proves nothing either way. Plain traversal, short-name and padding-only requests are counted separately as low-tier
requests (`LowTierRequests`), not as findings.

The collector **counts every** exploit-shaped request and lists up to `-MaxIisHits` of them. Requests are grouped into
clusters, and the busiest clusters become **focus windows** (`-MaxFocusWindows`, padded by `-FocusPadBeforeMinutes` and
`-FocusPadAfterMinutes`) for the event export. The HTTP status is recorded, but never taken as proof that an attack failed
or worked.

### Windows event inspection

Before reading events, the collector records each channel's size, retention mode, oldest and newest event, and whether it
reaches back to the start of the review window. A channel that does not is a **gap**, and gaps are reported.

| Channel | What it looks for |
| --- | --- |
| Security 4688 | Anything `w3wp.exe` starts, the VB compiler (`vbc.exe`) started by `w3wp.exe`, rated Strong when it follows an exploit request, shells and discovery tools, machine-key access, exploit markers in command lines (encoded PowerShell is decoded first). All 4688 events inside focus windows. |
| Security | Services and tasks created (4697, 4698, 4699), audit policy changed (4719), accounts created, enabled, reset or added to groups (4720, 4722, 4724, 4728, 4732, 4756), log cleared (1102). |
| System | New services (7045), log cleared (104), restarts and shutdowns (41, 12, 13, 1074, 6005, 6006, 6008), update installs (19, 20, 43), WAS worker-process failures. |
| Application | ASP.NET 4 events: compile errors and rejected requests carrying exploit text, compiles reached by an exploit. Application crashes (1000), IIS worker crashes. |
| PowerShell Operational 4104 | Script blocks with download, decoding or suspicious terms. A copy of this channel is taken at the start of the run so the collector's own activity cannot push older blocks out. |
| Defender Operational | Detections, actions and failures (1006 to 1008, 1015, 1116 to 1119), protection turned off or changed (5001, 5004, 5007, 5010, 5012, 5013). |
| RD Gateway Operational, Setup | Full extract inside the review window. |

Process auditing is checked as well: whether 4688 is recorded at all, whether command lines are included, and whether it
only records at startup. Without command lines, much of the process evidence above is not available, and the report says so.

### Files, configuration, persistence and network

| Area | What it looks at |
| --- | --- |
| ASP.NET compiler output | `Temporary ASP.NET Files` (both frameworks, plus any custom `tempDirectory`): generated source with exploit text, VB source, compiled-page records whose path holds an exploit or the WinSxS carrier page. |
| Web content | Site roots and Exchange web folders: new or changed web scripts in the review window, and web-shell names from published indicators. |
| Staging and persistence paths | Windows Temp, the SYSTEM profile, Startup folders, user AppData, and paths named in published indicators. |
| Configuration | Whether `machine.config` and `web.config` files hold explicit machine keys (the key values are never recorded), IIS global modules not signed by Microsoft, Exchange transport agents, AMSI, ASP.NET compilation default language per application. |
| Scheduled tasks | New tasks in the window, tasks named in published indicators, actions from temp folders or with encoded commands. |
| Defender | Real-time protection state, and exclusions that cover the ASP.NET compilation folders or published indicator paths. |
| Network | Live TCP connections and the DNS client cache against the IOC feed (point in time). |
| NemesIIS Autohunt worm (v2.1) | The worm's scheduled tasks (`WinDefUpd`, `WinDefUpdBoot`), loader file names in the folders above and in running processes, its domains and paths in command lines, script blocks and task actions, Defender exclusions naming the loader, its loader detections, the `nmsadm` account, and signs of this server scanning others: `ipdeny.com` in the DNS cache, or one process holding connections to many public addresses on ports 80 and 443 (point in time, threshold `OutboundScanMinAddresses`). |

Items you have checked and approved (a known transport agent, a known scheduled task, a known product's script blocks) go
in the scan config and are listed with your note instead of as findings. A task whose name matches a published indicator is
never treated as known.

### IOC feed

The collector carries an embedded IOC feed (SHA-256 hashes, IP addresses, domains). The same list is in
`ioc/NemesIIS-IOCs.csv`, with the source of every row in `ioc/SOURCES.md`; CI fails if the two copies differ.

**It never downloads indicators at run time.** The feed travels inside the script, so a scan works the same on a server with
no internet access or strict outbound rules, and a source that goes offline or publishes a bad update cannot break a scan.
Its integrity is checked against a fixed hash on every run and reported as `IOCFeed.IntegrityCheck`.

To use a newer list before a new release ships:

1. Copy `ioc/NemesIIS-IOCs.csv` and add rows in the same format: `Type,Value,Context,Verified`, where `Type` is `sha256`,
   `ip` or `domain`.
2. Put the file on your servers (your RMM can push it, or it can sit on a share the servers can read).
3. Point the scan at it with `-IocCsvPath <file>`, or set `Parameters.IocCsvPath` in your scan config and rebuild.

The report records the file name, its SHA-256 and the row counts. If the file is missing, the run reports a gap; the
embedded feed is not silently swapped in, so you always know which list was used. Invalid rows are rejected and counted.

## How a server is classified

Every finding has a tier:

| Tier | Meaning |
| --- | --- |
| `ConfirmedExecution` | Proof that injected code ran: an exploit marker in a process command line. |
| `Strong` | Strong compromise indicator: `w3wp.exe` starting shells or discovery tools, machine-key access from `w3wp.exe`, IOC hashes, names or paths, exploit text in generated ASP.NET files. |
| `Suspicious` | Needs a person to look at it. May be benign. |
| `AttemptRejected` | ASP.NET recorded rejecting an exploit request. |
| `Attempt` | An exploit request reached the server. |

The classification uses explicit rules; the **first one that matches wins**:

| # | Condition | Classification |
| --- | --- | --- |
| 1 | Any `ConfirmedExecution` | **Critical** |
| 2 | Any `Strong` | **Critical** |
| 3 | IIS with ASP.NET, a site exposed, and the .NET fix not installed | **Critical** |
| 4 | IIS with ASP.NET, a site exposed, the .NET fix not active, and exploit attempts | **Critical** |
| 5 | Attempts or suspicious findings before the .NET fix was verified active | **High** |
| 6 | A fix not verified active | **Restart pending** if every such fix only waits for a restart, otherwise **High** |
| 7 | Attempts or suspicious findings only after the fix was verified active | **Review** |
| 8 | No IIS, or IIS without ASP.NET | **No applicable exposure identified** |
| 9 | Any telemetry gap | **Unknown** |
| 10 | Otherwise | **Review**: no indicators found in the reviewed telemetry. Not proof the server is clean. |

"Exposed" means an IIS site in the Started state with an http or https binding not limited to `127.0.0.1`. Every reason
that led to the result is written to `ClassificationReasons`.

## Forensic logging and evidence

Everything is written under the one `OutputRoot` folder from your config. Each run uses the host name and a UTC time stamp,
so runs never overwrite each other.

| Output | What it is | When |
| --- | --- | --- |
| `NemesIIS_<HOST>_<UTC>.json` | The structured report (schema `NemesIIS-Assessment-v2.0`) | Always |
| `Targeted_<HOST>_<UTC>\` | Filtered evidence: CSV extracts, filtered and attack-window EVTX files, inventories, a README and a manifest with the SHA-256 of every file | Always |
| `Targeted_<HOST>_<UTC>.zip` | Verified copy of the Targeted folder: every entry is re-read and hash-compared; originals are never moved or deleted | Always, unless an adapter already built it |
| `Evidence_<HOST>_<UTC>\` | Full evidence: complete IIS logs and complete event-log channels | When `-EvidenceMode` triggers it |
| `Run_<HOST>_<UTC>.log` | Console transcript | Always |

**Targeted evidence** is small enough to send: the events and requests that matter, plus an **attack-window EVTX** with
every event from each focus window, so you can see what happened around an exploit request even when the event itself
matched no rule.

**Full evidence** is the complete record for an incident responder. With `-EvidenceMode Auto` (the default) it is copied
when the server is `Critical`, `High` or `Unknown`, or had any attempt. `Always` and `Never` do what they say. Channels
larger than `-MaxFullChannelMB` are skipped (the targeted extract still covers them), and the copy stops before the drive
drops below `-MinFreeSpaceGB` free.

The report is written and sent **before** the full evidence copy starts, so an RMM run-time limit reached during a large
copy never loses the result. Every report carries the SHA-256 of the script that produced it, so you can match it to a
release's `SHA256SUMS.txt`.

## Reading the results

Start with these fields in the JSON report:

| Field | What it tells you |
| --- | --- |
| `Classification`, `ClassificationReasons` | The result and every rule that led to it |
| `FindingCountsByTier`, `Findings` | What was found (up to 100 listed, most severe first), each with its rule, source, time and evidence reference |
| `Patch` | Status, build and install evidence for each fix |
| `IISRequests`, `AttemptsBeforeFixActivation` | Total exploit-shaped requests, how many are listed, how many arrived before the fix was active |
| `ExposedSites`, `Sites`, `ListeningTcpPorts` | What the server offers to the network |
| `ProcessTelemetry` | Whether process auditing and command lines were available |
| `Gaps`, `Warnings`, `Limitations` | What could not be checked. Read these before trusting a quiet result |
| `Advisories` | Configuration worth acting on (for example a Defender exclusion on the compilation folder); never changes the classification |
| `ScriptSHA256`, `ScanConfig` | Which copy and which config produced the report |

To compare two runs on the same server (for example before and after an upgrade of the collector), use the compare tool. It
reads both files and writes nothing:

```powershell
powershell.exe -ExecutionPolicy Bypass -File "$Repo\tools\Compare-NemesIISReport.ps1" -Before "<first report>.json" -After "<second report>.json"
```

## Configuration

The scan config is a data-only PowerShell data file (`.psd1`). `config\ScanConfig.example.psd1` explains every setting.

| Setting | Purpose |
| --- | --- |
| `Name` | Short name for this config; shown in the report and used for the build folder. |
| `OutputRoot` | The **only** folder the collector writes to. A full local path below a drive root, such as `C:\ProgramData\NemesIIS`. |
| `SelfPathPrefixes` | Folders your own tooling runs from (for example your RMM's script folder). Command lines under them are never flagged. Keep it short. |
| `SelfScriptMarkers` | Text that marks your own wrapper scripts in PowerShell logs. The collector's own marker is always included. |
| `Parameters` | Defaults for the script parameters. A value given on the command line wins. |
| `Mode`, `Modes` | Run mode (`Assessment` or `Monitor`) and settings laid over the others for one mode. See [Scheduled monitoring](#scheduled-monitoring). |
| `Alerts` | Alert names, and whether exploit attempts alone raise an alert. The collector decides when an alert is due; the adapter decides where it goes. |
| `Reporting` | `Adapter` (`None` or an adapter name) and that adapter's settings. |
| `KnownTransportAgents`, `KnownScheduledTasks`, `KnownScriptBlocks` | Items you have checked and approved. The template has commented-out examples (Windows Admin Center, Windows Server Essentials); turn one on only after confirming it on your own servers. |

Keep your filled-in config out of any public repository if it names your folders, alert names or mail addresses.

## Parameters

| Parameter | Default | Purpose |
| --- | --- | --- |
| `ReviewStartUtc` | `2026-12-08T00:00:00Z` | Start of the review window (capped at `MaxReviewDays`) |
| `ReviewEndUtc` | now | End of the review window |
| `MaxReviewDays` | 45 | Longest review window |
| `FocusStartUtc`, `FocusEndUtc` | none | A window you choose; every event inside it is exported |
| `FocusPadBeforeMinutes`, `FocusPadAfterMinutes` | 15, 120 | Padding around request clusters for the event export |
| `MaxFocusWindows` | 5 | Most focus windows built from request clusters |
| `EvidenceMode` | `Auto` | `Auto`, `Always` or `Never` for the full evidence copy |
| `MaxFullChannelMB` | 8192 | Larger channels are not copied in full |
| `MinFreeSpaceGB` | 10 | Free space that must remain after each full copy |
| `MaxIisLogFiles` | 400 | IIS log files read |
| `MaxIisHits` | 1000 | Exploit-shaped requests listed (all are counted) |
| `CrashWindowSeconds` | 60 | Window for matching a CVE-2026-105519 request to an IIS worker crash |
| `OutboundScanMinAddresses` | 100 | Public addresses on ports 80/443 one process must hold open at run time to be reported as possible worm scanning |
| `MaxEventsPerQuery` | 200000 | Events per query; reaching the cap is reported as a gap |
| `IocCsvPath` | embedded feed | A different IOC feed |
| `NoReporting` | off | Local files only, whatever adapter the config names |
| `ConfigPath` | embedded config | Use this `.psd1` instead of the config built into the script |
| `Mode` | from the config (`Assessment`) | `Assessment` reports everything; `Monitor` alerts only on what earlier runs did not report |

Times are UTC everywhere: parameters, report fields and file names.

## Running it from an RMM

Paste the **built** file into your RMM as a PowerShell script that runs as SYSTEM. Servers never download anything: the
script, the IOC feed and your config travel as one file. Give it a generous run-time limit for the first runs (large
Security logs and full evidence copies take longer); the report is safe either way, because it is written before the full
copy.

Use `-EvidenceMode Never` for a fast first pass across a fleet, then run again with the default on the servers that come
back `Critical`, `High` or `Unknown`.

Tips for a fleet:

- Build one script per scan config. An MSP can keep one config per client (different alert names, approved items or
  output folders) and build each with `tools\Build-Release.ps1 -ConfigPath <config>`. The build folder is named after the
  config's `Name`.
- Each built file has a `SHA256SUMS.txt`, and every report carries the SHA-256 of the script that produced it. Some RMMs
  rewrite the script before running it, so the hash in the report can differ from the build; compare the build's hash with
  the copy you pasted into the RMM instead.
- Collect the JSON reports in one place (your adapter can upload them) and sort by `Classification`.

### Scheduled monitoring

A one-off assessment should report everything. A daily scheduled run should not: the review window reaches back weeks, so
yesterday's findings would alert again every day. Run scheduled jobs with `-Mode Monitor`:

- An alert is raised only for something this server's earlier runs did not report: a new strong or confirmed indicator, a
  fix that was active and is not any more, or (with `RaiseAttemptsAlert`) more exploit attempts before the fix. Exploit
  attempts alone never alert, in either mode.
- `EvidenceMode Auto` copies the full evidence only for a new compromise alert, so daily runs do not fill the disk.
- `Modes.Monitor` in the config holds settings for Monitor runs only; the example sends email and uploads only when an alert
  is raised.
- Every run, in either mode, records what it reported in `NemesIIS-State_<computer>.json` in the output folder. Run one
  Assessment first, review it, then schedule Monitor: items you have already looked at stay quiet. Delete the file to start
  over.
- If your RMM can pass parameters, add `-Mode Monitor` to the scheduled job. If it cannot, build a second copy with
  `tools\Build-Release.ps1 -ConfigPath <config> -Mode Monitor` (written to `dist\<config name>-Monitor\`) and keep it as
  its own RMM script. Do not use RMM script variables that are added as the script's first line (Syncro does this): the
  script starts with a param block, which must come first.

## Reporting adapters

Without an adapter, results stay in the output folder. An adapter sends them somewhere: an RMM alert, an email, a ticket.
`src/reporting/Syncro.ps1` is a complete worked example for one RMM (activity rows, an asset field, alerts, uploads and an
email digest).

To write your own, add `src/reporting/<Name>.ps1`, set `Reporting.Adapter = '<Name>'` in your config, and rebuild. The
adapter receives the classification, reasons, counts, alert plan, the full report and the file paths; the contract is in
[`src/reporting/README.md`](src/reporting/README.md). An adapter that fails is reported as a warning, and the collector
carries on.

## Read-only promise

The collector never patches, restarts, stops or changes services, sites or application pools, never changes audit policy or
Defender settings, never clears or resizes logs, never changes credentials and never deletes anything outside its own output
folder. Its only writes are under `OutputRoot`. Its only outbound calls are the WAN address lookup
(`https://api.ipify.org`, falling back to `https://checkip.amazonaws.com`) and whatever your reporting adapter sends.

This is enforced in CI: `tests/ReadOnlyGuard.ps1` fails the build if a change-making command appears outside the allowed
list.

## What it cannot see

Say these out loud whenever you summarise a result:

- Absence of indicators is not proof a server is clean. HTTP status does not prove an attack succeeded or failed, and a
  request alone does not prove code ran.
- Process evidence depends on Security 4688 auditing **with command lines**, and on how far back the logs reach. Where
  auditing is off, your EDR is the only process record.
- IIS logs hold no POST bodies or request headers. HTTP.sys error logs give the URL and reason only.
- The compilation-language check reads application root `web.config` files only.
- Attacks that run only in memory, and in-process AMSI or ETW tampering, are not visible.
- Network checks (connections, DNS cache) are a snapshot of the moment the script ran.

## Repository layout

```text
src/
  Invoke-NemesIISAssessment.ps1    Detection: every check, classification, report, evidence
  reporting/                       Reporting adapters and the contract for writing one
config/
  ScanConfig.example.psd1          Scan config template (copy it, or use the setup tool)
tools/
  New-NemesIISScanConfig.ps1       First-run setup: asks the questions, writes a config
  Build-Release.ps1                Joins detection, config and adapters into one script + SHA256SUMS
  Compare-NemesIISReport.ps1       Compares two JSON reports field by field
ioc/
  NemesIIS-IOCs.csv                IOC feed (same as the embedded copy)
  SOURCES.md                       Source of every indicator
tests/                             Pester and PSScriptAnalyzer checks, read-only guard
CHANGELOG.md, CONTRIBUTING.md, LICENSE
```

## Testing and contributing

Static tests run on any machine with PowerShell; CI runs them under Windows PowerShell 5.1.

```powershell
Install-Module Pester -RequiredVersion 5.9.1 -Scope CurrentUser
Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser
Invoke-Pester -Path "$Repo\tests" -Output Detailed
```

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). A few rules keep the collector safe to run on
production servers:

- It stays read-only. Any new command that could change a server fails CI.
- Windows PowerShell 5.1 syntax only. Plain ASCII, LF line endings, no BOM in `.ps1` files.
- Every new detection cites its source (vendor advisory or research write-up), and every new Windows event ID, registry path,
  KB or build number cites Microsoft documentation.
- No real evidence in the repository: no logs, EVTX files, reports or keys from real servers.

## Sources

- Microsoft Security Response Center: CVE-2026-142748, CVE-2026-105519, CVE-2026-145705
- Microsoft Security Blog, December 11, 2026, and its December 15, 2026 update on the NemesIIS Autohunt worm
- ESET research, December 14, 2026 (worm account name, as reported by Security Affairs and The Hacker News)
- Huntress: [NemesIIS exploitation blog](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) and [published indicators](https://github.com/huntresslabs/threat-intel/blob/main/2026/2026-12/20261210_IoC_NemesIIS.csv) (IOC feed source)
- Microsoft Learn: Windows event, auditing, IIS and ASP.NET configuration references cited in the code

Per-indicator sources are in `ioc/SOURCES.md`.

## License

[MIT](LICENSE). Provided as is, without warranty of any kind.

# Changelog

## v2.2 (2026-12-18): Monitor mode for scheduled runs

- `-Mode Monitor` for scheduled runs: alerts only for what the server's earlier runs did not report (a new strong or
  confirmed indicator, a lost fix, or more attempts before the fix). `-Mode Assessment` (default) reports everything.
- Each run records what it reported in `NemesIIS-State_<computer>.json` in the output folder.
- Config: `Mode` and `Modes.<mode>` settings. `tools\Build-Release.ps1 -Mode Monitor` builds a copy for RMMs that cannot pass
  parameters.
- Syncro example adapter: `UploadMode AlertsOnly`.
- Tested before release through an RMM on Windows Server 2019 and 2022: a Monitor run alerted once, a second run on the
  same findings stayed quiet, and an Assessment run gave the same results as v2.1.

## v2.1 (2026-12-17): NemesIIS Autohunt worm checks

- Checks for the self-spreading worm that Microsoft described on December 15, 2026: its scheduled tasks, loader files and
  running processes, its domains and paths in command lines and script blocks, Defender exclusions and detections for the
  loader, the `nmsadm` account (ESET), and signs that the server is scanning others (point in time).
- Embedded IOC feed v1.8: the worm's 4 SHA-256 values, 5 domains and 2 IP addresses from Microsoft.
- New parameter `OutboundScanMinAddresses` (default 100).
- Tested before release on Windows Server 2016 and 2022 (IIS, Exchange, RD Gateway): no worm findings on those servers
  and results otherwise the same as v2.0.

## v2.0 (2026-12-17): first public release

- One generic collector, `Invoke-NemesIISAssessment.ps1`, for NemesIIS (CVE-2026-142748), CVE-2026-105519 and iis2bleed
  (CVE-2026-145705) on Windows Server 2016 to 2025.
- Detection, scan config and reporting adapters are separate source files; `tools/Build-Release.ps1` joins them into one
  script per scan config. `tools/New-NemesIISScanConfig.ps1` writes a config by asking a few questions.
- Reporting adapters: `None` (local files only) and `Syncro` (worked example for an RMM). Contract for writing your own in
  `src/reporting/README.md`.
- Embedded IOC feed v1.7 (Huntress, December 10, 2026), also in `ioc/NemesIIS-IOCs.csv`.
- Tested before release on Windows Server 2016 and 2022 (IIS, Exchange, RD Gateway), run by hand and under an RMM. Results
  matched the previous internal version on every compared field.

The collector was developed privately from December 10, 2026 (versions 1.x). The version notes in the script header
summarise what each of those versions changed.

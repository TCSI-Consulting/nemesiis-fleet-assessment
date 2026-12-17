# Changelog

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

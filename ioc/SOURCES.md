# IOC sources

Every indicator in `NemesIIS-IOCs.csv` with its source. The CSV must stay identical (after normalizing
line endings) to the feed embedded in the collector; CI checks this. Columns: `Type,Value,Context,Verified`.

## Feed v1.8 (current; embedded in collector v2.1)

Feed v1.7 plus 11 rows (4 sha256, 5 domain, 2 ip): 43 rows in all.

| Source | Date | Rows | Notes |
|---|---|---|---|
| Microsoft Security Blog, "Critical ASP.NET and IIS vulnerabilities", section "December 15, 2026, update" (NemesIIS Autohunt worm) | Dec 15, 2026 (reviewed Dec 17) | 4 sha256, 5 domain, 2 ip | https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/ . Microsoft lists the domains defanged; they are stored here plain so the collector can match them. |

Worm file names, task names, paths, the account name and Defender detection names are built-in rules in the collector (v2.1),
not CSV rows.

## Feed v1.7 (superseded; embedded in collector v1.14 to v2.0)

32 rows: 17 sha256, 11 ip, 4 domain.

| Source | Date | Rows | Notes |
|---|---|---|---|
| Huntress blog and support advisory on NemesIIS exploitation | Dec 10, 2026 (reviewed Dec 11) | 15 sha256, 11 ip, 4 domain | Matched against the saved Huntress page on Dec 11. Blog: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet. Huntress also publishes the indicators as CSV: https://github.com/huntresslabs/threat-intel/blob/main/2026/2026-12/20261210_IoC_NemesIIS.csv (link found Dec 17, 2026 in that CSV's description row). |
| Carried from feed v1.6 | | 2 sha256 (`a07b4c8c...`, `f004643f...` nw.exe) | Not found on the Huntress page on Dec 11; kept and labelled unverified in the `Verified` column. Both are in the Huntress CSV above (checked Dec 17, 2026); the `Verified` column is unchanged until the next feed version. |
| Microsoft Security Blog | Dec 11, 2026 | none | Reviewed Dec 11: no new hash, IP or domain indicators. |

Huntress deliberately omits its changing list of attacking IP addresses, so attacker addresses seen in your own logs
may not be in any feed.

File-name, path and command patterns are not in the CSV: they are built-in rules in the collector and are reported
with a `BuiltIn:<area>` source.

Audit of the v1.6 feed (truncated hash fixed, researcher domain removed, port corrected, `un.info.np` added):
`docs/history/script-audit-v1.6-to-v1.16.md`, section 3.

## Feed v1.6 (superseded)

In git history (`git log -p --follow -- ioc/NemesIIS-IOCs.csv`).

## Candidates for feed v1.8 (not yet reviewed)

Beazley Security advisory BSL-A1259 (updated Dec 14, 2026, citing ESET): https://labs.beazley.security/advisories/BSL-A1259
NCSC-NL alert (updated Dec 15, 2026): https://www.ncsc.nl/en/alerts/update-active-exploitation-of-a-vulnerability-in-microsoft-net-framework-nemesiis
Verify against the source before adding. Note that 38.242.137.130 and 134.255.225.217 are already in feed v1.7.

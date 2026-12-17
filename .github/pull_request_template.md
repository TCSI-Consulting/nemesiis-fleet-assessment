## What changed and why

<!-- Plain language, outcome first. One logical change. Link the issue. -->

## Sources

<!-- A link for each new detection or indicator, and Microsoft documentation for each new command, event ID, registry
path, KB or build number. Write "n/a" if none. -->

## Read-only check

- [ ] No new writes outside the scan config's `OutputRoot`
- [ ] No new network calls
- [ ] `tests/readonly-allowlist.psd1` unchanged (or the change and its reason are explained here)

## Version strings

- [ ] Unchanged, or every version string moved together (header, `$ScriptVersion`, `$ScriptName`, JSON `Schema`, usage
      lines, IOC `FeedVersion`, new notes block)

## Windows test

<!-- Windows Server version, by hand or RMM, result. Do not attach reports or evidence from real servers. -->

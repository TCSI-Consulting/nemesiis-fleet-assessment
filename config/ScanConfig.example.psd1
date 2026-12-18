# NemesIIS scan configuration (template). Data only: strings, numbers, $true/$false, @() lists and @{} tables.
# Copy this file, fill it in for your site (or run New-NemesIISScanConfig.ps1, which asks the questions and writes the copy),
# then either build one script with it:
#   powershell.exe -ExecutionPolicy Bypass -File tools\Build-Release.ps1 -ConfigPath <your file>.psd1
# or run the unbuilt collector with -ConfigPath <your file>.psd1. The collector never prompts and never edits this file.
@{
    # Short name for this configuration; shown in the JSON report (ScanConfig.Name).
    Name = 'Example'

    # The ONLY folder the scan writes to: JSON report, Targeted and Evidence folders, transcript, ZIP. Full local path below a
    # drive root. Make sure the drive has room for full evidence (see MinFreeSpaceGB).
    OutputRoot = 'C:\ProgramData\NemesIIS'

    # Process command lines that contain any of these folder paths are your own tooling (for example where your RMM keeps
    # scripts) and are never flagged. Keep this list short: anything under these folders is trusted.
    SelfPathPrefixes = @()

    # PowerShell script blocks containing any of these texts are treated as the collector's own (the built-in marker is always
    # included). Only add text that appears in your own wrapper scripts.
    SelfScriptMarkers = @()

    # Run mode (v2.2). Assessment reports everything the scan finds. Monitor is for scheduled runs: it raises alerts (and, with
    # the Monitor reporting settings below, sends email and uploads) only for compromise indicators, lost fixes and attempt
    # increases that this server's earlier runs have not reported. Every run records what it reported in
    # NemesIIS-State_<computer>.json in OutputRoot. In Monitor mode, EvidenceMode Auto copies full evidence only for a new
    # compromise alert. The mode is taken from -Mode, else from Mode here. For an RMM that cannot pass parameters (Syncro),
    # build one copy per mode: tools\Build-Release.ps1 -ConfigPath <file> -Mode Monitor.
    Mode = 'Assessment'


    # Settings laid over the ones in this file for one mode only: Parameters, Alerts and Reporting tables, same keys as below.
    Modes = @{
        Monitor = @{
            Reporting = @{
                Syncro = @{ EmailMode = 'AlertsOnly'; UploadMode = 'AlertsOnly' }
            }
        }
    }

    # Defaults for the script parameters. A value given on the command line wins. Leave a line out to use the built-in default.
    Parameters = @{
        ReviewStartUtc        = ''        # Start of the review window ('' = 2026-12-08T00:00:00Z, capped at MaxReviewDays)
        MaxReviewDays         = 45
        FocusPadBeforeMinutes = 15        # Padding around suspicious IIS requests for the all-event export
        FocusPadAfterMinutes  = 120
        MaxFocusWindows       = 5
        EvidenceMode          = 'Auto'    # Auto, Always or Never (full IIS logs and channels)
        MaxFullChannelMB      = 8192      # Larger channels are not copied in full (the targeted extract still covers them)
        MinFreeSpaceGB        = 10        # Free space that must remain on the evidence drive after each full copy
        MaxIisLogFiles        = 400
        MaxIisHits            = 1000      # Rows listed; totals always count every request
        CrashWindowSeconds    = 60
        OutboundScanMinAddresses = 100   # v2.1: public addresses on ports 80/443 one process must hold open to count as scanning
        MaxEventsPerQuery     = 200000
        IocCsvPath            = ''        # '' = the IOC feed embedded in the script
    }

    # Alert names. The collector decides WHEN an alert is due; the reporting adapter decides where it goes.
    Alerts = @{
        Compromise         = 'NemesIIS - Compromise indicators'   # any Strong or ConfirmedExecution finding
        FixNotActive       = 'NemesIIS - Fix not active'          # IIS/ASP.NET with active web bindings and a fix missing or awaiting restart
        Attempts           = 'NemesIIS - Exploit attempts'        # attempts before verified fix activation, only when RaiseAttemptsAlert
        RaiseAttemptsAlert = $false
    }

    # Reporting. Adapter 'None' = local files only (the verified Targeted ZIP is still built). Other adapters are in
    # src/reporting/ (see README.md there to write your own).
    Reporting = @{
        Adapter = 'None'
        # Settings for the Syncro adapter, used only when Adapter = 'Syncro'.
        Syncro = @{
            ActivityName           = 'NemesIIS'          # Recent Activity event name prefix ('NemesIIS: High')
            AssetFieldName         = 'NemesIIS Status'   # asset custom field; create it in Syncro first; '' = do not set
            NotifyEmail            = ''                  # digest recipient; '' = no email
            EmailMode              = 'Applicable'        # Applicable, All, AlertsOnly or None
            EmailSubjectPrefix     = 'NemesIIS'
            UploadMode             = 'Applicable'        # Applicable, All, AlertsOnly or None (JSON and verified ZIP of the Targeted folder)
            MaxUploadMB            = 50                  # larger packages are rebuilt without EVTX; still too large = not uploaded
            AutoCloseExposureAlert = $false              # close 'fix not active' when both fixes are verified active
        }
    }

    # Items you have checked and approved. Each is listed with its Note instead of being reported as a finding. Turn an
    # example on only after you have confirmed it on your own servers.

    # Exchange transport agents (agents.config / fetagents.config). A known agent whose file changed in the review window is
    # still flagged.
    KnownTransportAgents = @(
        # @{ Name = 'Exchange DkimSigner'; PathLike = '*\Exchange DkimSigner\ExchangeDkimSigner.dll'; Note = 'Known: DKIM signing agent for on-premises Exchange' }
    )

    # Scheduled tasks that would otherwise be Suspicious (temp-folder or encoded-command actions). Matched on exact TaskPath and
    # TaskName, the single action against the Action regex, and (when Decoded is set) the exact decoded -EncodedCommand text.
    # A task whose NAME matches a published indicator is never treated as known.
    KnownScheduledTasks = @(
        # @{ TaskPath = '\Microsoft\Windows\Windows Server Essentials\'; TaskName = 'BPA Scheduled Scan'; Action = '(?i)^C:\\Windows\\system32\\WindowsPowerShell\\v1\.0\\powershell\.exe -EncodedCommand [A-Za-z0-9+/=]+ '; Decoded = 'Invoke-WssBpaScan'; Note = 'Known: Windows Server Essentials Best Practices Analyzer scan' }
        # @{ TaskPath = '\'; TaskName = 'WACInstallUpdates'; Action = '(?i)^powershell\.exe -WindowStyle Hidden -File "C:\\Users\\[^\\"]+\\AppData\\Local\\Temp\\WACInstall-Updates\.ps1"$'; Decoded = ''; Note = 'Known: Windows Admin Center update task' }
    )

    # PowerShell script blocks (event 4104) that match a suspicious term but belong to a known product. A block counts as known
    # when any part (same ScriptBlockId) matches TextPattern or its Path matches PathPattern, and it carries no hard indicator.
    KnownScriptBlocks = @(
        # @{ Name = 'Windows Admin Center'; TextPattern = '(?i)using module \.\.\\Sme\.VmExtension\.|Set-WACHttpsPorts|Remove-WACSideLoadSite'; PathPattern = '(?i)\\WindowsAdminCenter\\' }
    )
}

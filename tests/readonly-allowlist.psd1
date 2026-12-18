@{
    # Read-only guard allow-list one entry per script in src/.
    # Every entry widens what a script may write or call. Any change to this file needs the maintainer's approval, recorded
    # in the pull request with the reason.
    #
    # DestinationVariables: variable name = scope where it holds an output-folder path.
    #   '*'            script-wide variable, allowed in any scope; every assignment anywhere is checked
    #   'TopLevel'     allowed only outside functions; assignments outside functions are checked
    #   '<function>'   allowed only inside that function; assignments inside it are checked
    # Every checked assignment must be built from another destination variable (or be the root literal), so a path
    # outside the output folder is caught.

    'Invoke-NemesIISAssessment.ps1' = @{
        # v2.0: checked as built (detection + scan config + every reporting adapter). The output folder comes from the scan
        # config, so $root must be assigned exactly RootExpression (the collector validates OutputRoot before that line).
        RootLiteral          = ''
        RootExpression       = '[string]$ScanConfig.OutputRoot'
        # Expressions that carry an output-folder path into a reporting adapter (set by the collector from $reportPath,
        # $targetDir and $zipPath). An assignment whose right side is exactly one of these is accepted.
        TrustedExpressions   = @('$Context.ReportPath', '$Context.TargetDir', '$Context.ZipPath')
        DestinationVariables = @{
            'root' = '*'; 'targetDir' = '*'; 'evidenceDir' = '*'; 'reportPath' = '*'; 'transcriptPath' = '*'; 'zipPath' = '*'
            'evtxDir' = '*'; 'iisOut' = '*'; 'evtxOut' = '*'; 'psEarlyCopy' = '*'
            # v2.2: NemesIIS-State_<computer>.json in the output folder (what earlier runs reported).
            'statePath' = '*'
            'dest' = 'TopLevel'
            'p' = 'WriteCsv'
        }
        # Collector functions that write to a path passed as an argument. Value = zero-based positional index of that
        # argument inside the function is trusted; every call must pass an output-folder path at that position.
        FunctionSinks        = @{
            'Export-Evtx'     = @{ Position = 2; Parameter = 'dest' }
            'Write-Manifest'  = @{ Position = 0; Parameter = 'dir' }
            'New-VerifiedZip' = @{ Position = 1; Parameter = 'destZip' }
            'Copy-Shared'     = @{ Position = 1; Parameter = 'dest' }
        }
        # The only functions allowed to use .NET file-writing APIs (streams opened for writing, ZIP creation, file times).
        DotNetWriteFunctions = @('Copy-Shared', 'New-VerifiedZip')
        AllowedNetworkObjects = @()
        # Native programs and the first arguments allowed (read-only or export).
        AllowedNative        = @{ 'wevtutil' = @('epl', 'export-log', 'qe', 'query-events', 'gl', 'get-log', 'el', 'enum-logs', 'gli', 'get-loginfo') }
        # Outbound network calls (rule 2): the WAN address lookup only. Syncro reporting goes through the Syncro module.
        NetworkUris          = @('https://api.ipify.org', 'https://checkip.amazonaws.com')
        # Known guard findings in the released baseline, accepted until a separate approved change fixes them. Each entry
        # is text the violation message must contain. The tests fail if an entry no longer matches, so fixed items are removed.
        KnownExceptions      = @(
            # v1.16 stage 7 reuses $root as the loop variable over web configuration folders (foreach ($root in @($cfgRoots ...).
            # After that loop $root no longer holds the output folder. No write uses $root after line 906 in v1.16, so there
            # is no effect today, but a later change that writes to $root after stage 7 would write into a web folder.
            # Recorded Dec 15, 2026 as an open item; not fixed yet.
            'destination variable $root used as a loop variable: foreach ($root in @($cfgRoots'
        )
    }


    # Shared by all scripts: commands whose verb can change a system but which are allowed
    # (file writes are destination-checked separately).
    Common = @{
        AllowedChangingCommands = @(
            'New-Item', 'New-Object', 'New-TimeSpan', 'Set-Content', 'Add-Content', 'Add-Type', 'Add-Member',
            'Export-Csv', 'Copy-Item', 'Start-Transcript', 'Stop-Transcript', 'Start-Sleep', 'Import-Module',
            'Import-Csv', 'Set-StrictMode', 'Set-Variable', 'Out-File',
            # Syncro module; reporting to Syncro is allowed by rule 2.
            'Log-Activity', 'Set-Asset-Field', 'Rmm-Alert', 'Close-Rmm-Alert', 'Upload-File', 'Send-Email'
        )
    }
}

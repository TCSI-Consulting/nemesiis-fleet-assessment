# First-run setup for the NemesIIS collector (v2.0): asks a few questions and writes a scan config (.psd1) for your site.
# Run it once on your own workstation, not on the servers to be scanned. The collector itself never prompts, because it
# usually runs unattended under an RMM as SYSTEM, where a prompt would wait forever.
#   powershell.exe -ExecutionPolicy Bypass -File tools\New-NemesIISScanConfig.ps1 [-OutFile <path>.psd1] [-Force]
# Then build one script with it (tools\Build-Release.ps1 -ConfigPath <file>) or run the collector with -ConfigPath <file>.
# Every answer can be changed later by editing the file; config\ScanConfig.example.psd1 explains each setting.
# Windows PowerShell 5.1 compatible. Plain ASCII, LF.
[CmdletBinding()]
param(
    [string]$OutFile = '',
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'CollectorBuild.ps1')

function Ask([string]$question, [string]$default) {
    while ($true) {
        $a = Read-Host ("{0} [{1}]" -f $question, $default)
        if ([string]::IsNullOrWhiteSpace($a)) { $a = $default }
        $a = $a.Trim()
        if ($a -match '[^\x20-\x7E]') { Write-Warning 'Please use plain ASCII characters only.'; continue }
        return $a
    }
}
function AskYesNo([string]$question, [bool]$default) {
    $d = if ($default) { 'Y' } else { 'N' }
    while ($true) {
        $a = (Ask "$question (Y/N)" $d).ToUpperInvariant()
        if ($a -in @('Y', 'YES')) { return $true }
        if ($a -in @('N', 'NO')) { return $false }
    }
}
function Q([string]$text) { return "'" + $text.Replace("'", "''") + "'" }
function QList([string]$csv) {
    $items = @($csv -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if (!$items.Count) { return '@()' }
    return '@(' + ((@($items | ForEach-Object { Q $_ })) -join ', ') + ')'
}

Write-Host 'NemesIIS scan config setup. Press Enter to keep the value in brackets.' -ForegroundColor Cyan
$name = ''
while ($name -notmatch '^[A-Za-z0-9_-]+$') { $name = Ask 'Short name for this configuration (letters, digits, - or _), for example your company' 'MySite' }
$outRoot = ''
while ($outRoot -notmatch '^(?i)[A-Z]:\\[^\\]+' -or $outRoot -match '[*?"<>|]') { $outRoot = Ask 'Folder on each server where the scan writes its reports and evidence (the only folder it writes to)' 'C:\ProgramData\NemesIIS' }
$selfPaths = Ask 'Folders that hold your own tooling, never flagged when they appear in a command line (comma-separated, blank for none)' ''
$alertPrefix = Ask 'Prefix for alert names' 'NemesIIS'
$adapter = ''
while ($adapter -notin @('None', 'Syncro')) { $adapter = Ask 'Reporting: None (local files only) or Syncro' 'None' }
$email = ''; $assetField = 'NemesIIS Status'; $activity = $alertPrefix
if ($adapter -eq 'Syncro') {
    $email = Ask 'Email address for the results digest (blank for no email)' ''
    $assetField = Ask 'Syncro asset custom field for the status line (create it in Syncro first; blank for none)' 'NemesIIS Status'
    $activity = Ask 'Name shown on Syncro Recent Activity rows' $alertPrefix
}
Write-Host 'Known items: turn one on only after you have confirmed it on your own servers.' -ForegroundColor Cyan
$wac = AskYesNo 'Windows Admin Center (update task and module script blocks) is used on your servers' $false
$bpa = AskYesNo 'Windows Server Essentials Best Practices Analyzer task is expected on your servers' $false
$dkim = AskYesNo 'Exchange DkimSigner transport agent is installed on purpose' $false
function On([bool]$on) { if ($on) { return '' } else { return '# ' } }

if (!$OutFile) { $OutFile = Join-Path (Get-Location) "ScanConfig.$name.psd1" }
if ((Test-Path -LiteralPath $OutFile) -and -not $Force) { throw "$OutFile exists. Use -Force to replace it, or -OutFile to choose another name." }

$text = @"
# NemesIIS scan configuration for $name, written by tools\New-NemesIISScanConfig.ps1 on $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')) UTC.
# Data only. config\ScanConfig.example.psd1 explains every setting.
@{
    Name = $(Q $name)
    OutputRoot = $(Q $outRoot)
    SelfPathPrefixes = $(QList $selfPaths)
    SelfScriptMarkers = @()

    # v2.2: Assessment reports everything; Monitor (scheduled runs) alerts only on what earlier runs did not report.
    Mode = 'Assessment'
    Modes = @{
        Monitor = @{
            Reporting = @{
                Syncro = @{ EmailMode = 'AlertsOnly'; UploadMode = 'AlertsOnly' }
            }
        }
    }

    Parameters = @{
        ReviewStartUtc        = ''
        MaxReviewDays         = 45
        FocusPadBeforeMinutes = 15
        FocusPadAfterMinutes  = 120
        MaxFocusWindows       = 5
        EvidenceMode          = 'Auto'
        MaxFullChannelMB      = 8192
        MinFreeSpaceGB        = 10
        MaxIisLogFiles        = 400
        MaxIisHits            = 1000
        CrashWindowSeconds    = 60
        OutboundScanMinAddresses = 100
        MaxEventsPerQuery     = 200000
        IocCsvPath            = ''
    }

    Alerts = @{
        Compromise         = $(Q "$alertPrefix - Compromise indicators")
        FixNotActive       = $(Q "$alertPrefix - Fix not active")
        Attempts           = $(Q "$alertPrefix - Exploit attempts")
        RaiseAttemptsAlert = `$false
    }

    Reporting = @{
        Adapter = $(Q $adapter)
        Syncro = @{
            ActivityName           = $(Q $activity)
            AssetFieldName         = $(Q $assetField)
            NotifyEmail            = $(Q $email)
            EmailMode              = 'Applicable'
            EmailSubjectPrefix     = $(Q $alertPrefix)
            UploadMode             = 'Applicable'
            MaxUploadMB            = 50
            AutoCloseExposureAlert = `$false
        }
    }

    KnownTransportAgents = @(
        $(On $dkim)@{ Name = 'Exchange DkimSigner'; PathLike = '*\Exchange DkimSigner\ExchangeDkimSigner.dll'; Note = 'Known: DKIM signing agent for on-premises Exchange' }
    )

    KnownScheduledTasks = @(
        $(On $bpa)@{ TaskPath = '\Microsoft\Windows\Windows Server Essentials\'; TaskName = 'BPA Scheduled Scan'; Action = '(?i)^C:\\Windows\\system32\\WindowsPowerShell\\v1\.0\\powershell\.exe -EncodedCommand [A-Za-z0-9+/=]+ '; Decoded = 'Invoke-WssBpaScan'; Note = 'Known: Windows Server Essentials Best Practices Analyzer scan' }
        $(On $wac)@{ TaskPath = '\'; TaskName = 'WACInstallUpdates'; Action = '(?i)^powershell\.exe -WindowStyle Hidden -File "C:\\Users\\[^\\"]+\\AppData\\Local\\Temp\\WACInstall-Updates\.ps1"$'; Decoded = ''; Note = 'Known: Windows Admin Center update task' }
    )

    KnownScriptBlocks = @(
        $(On $wac)@{ Name = 'Windows Admin Center'; TextPattern = '(?i)using module \.\.\\Sme\.VmExtension\.|Set-WACHttpsPorts|Remove-WACSideLoadSite'; PathPattern = '(?i)\\WindowsAdminCenter\\' }
    )
}
"@
$text = ($text -replace "`r`n", "`n").TrimEnd("`n") + "`n"
[IO.File]::WriteAllText($OutFile, $text, (New-Object System.Text.UTF8Encoding($false)))
$problems = Test-NemesIISScanConfig -Path $OutFile -AdapterNames @(Get-ReportingAdapterFile (Split-Path -Parent $PSScriptRoot) | ForEach-Object { $_.BaseName })
if ($problems.Count) { Write-Warning ("The file was written but needs attention:`n - " + ($problems -join "`n - ")) } else { Write-Host "Written and checked: $OutFile" -ForegroundColor Green }
Write-Host "Next: tools\Build-Release.ps1 -ConfigPath `"$OutFile`" -AllowNonMain (test build), or run the collector with -ConfigPath `"$OutFile`"."

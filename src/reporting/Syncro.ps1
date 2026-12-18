# NemesIIS reporting adapter: Syncro RMM (worked example). Windows PowerShell 5.1. Plain ASCII, LF.
# tools/Build-Release.ps1 embeds this file in the collector; it is not run on its own. See src/reporting/README.md.
#
# What it does, when the script runs under Syncro (the Syncro agent sets $env:SyncroModule); otherwise the collector falls back
# to local files only:
#   Start          'started' Recent Activity row, so a run stopped before reporting is visible.
#   Every run      Recent Activity row with the result, and the asset custom field named by Reporting.Syncro.AssetFieldName
#                  (create that field in Syncro first; a missing field is reported, nothing else is affected).
#   RMM alerts     one per entry of the collector's alert plan (names from ScanConfig Alerts). Syncro de-duplicates alerts per
#                  asset and category. Compromise alerts are never closed by this adapter; the 'fix not active' alert is closed
#                  only with AutoCloseExposureAlert = $true and both fixes verified active.
#   Upload         JSON report and, for applicable servers, a verified ZIP of the Targeted folder (UploadMode, MaxUploadMB).
#                  UploadMode AlertsOnly (v2.2, for scheduled Monitor runs) uploads both only when an alert is raised.
#   Email          the collector's digest to NotifyEmail for applicable servers (EmailMode). Syncro Send-Email carries no
#                  attachments; the evidence package is the ZIP attached to the asset.
# Settings (ScanConfig Reporting.Syncro, and Modes.<mode>.Reporting.Syncro for one run mode): ActivityName, AssetFieldName,
# NotifyEmail, EmailMode (Applicable, All, AlertsOnly, None), EmailSubjectPrefix, UploadMode (Applicable, All, AlertsOnly, None),
# MaxUploadMB, AutoCloseExposureAlert.
# Do not define Syncro script variables for the collector: Syncro adds them as the script's first line, which breaks the param
# block (seen Dec 18 2026). Change the scan config and rebuild instead; for Monitor runs build a second copy with
# tools/Build-Release.ps1 -Mode Monitor and keep it as its own Syncro script.

function Start-SyncroReporting($Context) {
 if (!$env:SyncroModule) { return }
 $cfg = $Context.Config['Syncro']; if ($cfg -isnot [Collections.IDictionary]) { $cfg = @{} }
 $name = if ($cfg['ActivityName']) { [string]$cfg['ActivityName'] } else { 'NemesIIS' }
 try { Import-Module $env:SyncroModule -ErrorAction Stop; Log-Activity -Message "Collection started (v$($Context.ScriptVersion)) at $($Context.NowUtc.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)) UTC; a result row follows when reporting completes" -EventName "$($name): started" } catch { Write-Warning "Syncro start row not written: $($_.Exception.Message)" }
}

function Invoke-SyncroReporting($Context) {
 if (!$env:SyncroModule) { Write-Output 'Syncro: not running under Syncro ($env:SyncroModule is not set)'; return }
 $cfg = $Context.Config['Syncro']; if ($cfg -isnot [Collections.IDictionary]) { $cfg = @{} }
 $activityName = if ($cfg['ActivityName']) { [string]$cfg['ActivityName'] } else { 'NemesIIS' }
 $AssetFieldName = [string]$cfg['AssetFieldName']
 $NotifyEmail = [string]$cfg['NotifyEmail']
 $EmailMode = if ($cfg['EmailMode']) { [string]$cfg['EmailMode'] } else { 'Applicable' }
 $subjectPrefix = if ($cfg['EmailSubjectPrefix']) { [string]$cfg['EmailSubjectPrefix'] } else { 'NemesIIS' }
 $UploadMode = if ($cfg['UploadMode']) { [string]$cfg['UploadMode'] } else { 'Applicable' }
 $MaxUploadMB = if ($cfg['MaxUploadMB']) { [int]$cfg['MaxUploadMB'] } else { 50 }
 $AutoCloseExposureAlert = [bool]$cfg['AutoCloseExposureAlert']
 $c = $Context; $Inv = $c.Inv
 $reportPath = $Context.ReportPath; $targetDir = $Context.TargetDir; $zipPath = $Context.ZipPath
 $zipResult = $null; $uploadState = 'not attempted'
 $syncroLoaded = $false
 try { Import-Module $env:SyncroModule -ErrorAction Stop; $syncroLoaded = $true; Write-Output 'Syncro: module loaded' } catch { Write-Output "Syncro: module not loaded: $($_.Exception.Message)" }
 if (!$syncroLoaded) { return }
 $c.Handled = $true
 # 1. Recent Activity row (every run)
 $activity = "$($c.Classification) | WAN $($c.WanText) | Strong/Confirmed $($c.StrongCount) | Attempts $($c.AttemptTotal) | IIS requests $($c.IisRequestCount)$(if ($c.LastAttemptUtc) { " (last $($c.LastAttemptUtc))" }) | .NET $($c.DotNetStatus) | OOB $($c.OobStatus) | Mode $($c.Mode) | Alerts $(@($c.AlertPlan).Count)$(if (@($c.AlertsHeldBack).Count) { " ($(@($c.AlertsHeldBack).Count) held back as already reported)" }) | Process auditing $($c.ProcessAuditing) | Advisories $($c.AdvisoryCount) | Targeted failures $($c.TargetedFailures) | v$($c.ScriptVersion)"
 try { Log-Activity -Message $activity -EventName "$($activityName): $($c.Classification)"; Write-Output 'Syncro: Recent Activity row added' } catch { Write-Output "Syncro: Log-Activity failed: $($_.Exception.Message)" }
 # 2. Asset custom field (every run; the field must exist in Syncro)
 if ($AssetFieldName) {
  $fieldValue = "$($c.Classification) | $($c.NowUtc.ToString('yyyy-MM-dd HH:mm', $Inv))Z | WAN $($c.WanText) | Strong $($c.StrongCount) | Attempts $($c.AttemptTotal)$(if ($c.LastAttemptUtc) { " (last $($c.LastAttemptUtc))" }) | .NET $($c.DotNetStatus) | OOB $($c.OobStatus) | v$($c.ScriptVersion) $($c.Mode)"
  try { Set-Asset-Field -Name $AssetFieldName -Value $fieldValue; Write-Output "Syncro: asset field '$AssetFieldName' set" } catch { Write-Output "Syncro: Set-Asset-Field '$AssetFieldName' failed (create the asset custom field in Syncro): $($_.Exception.Message)" }
 }
 # 3. RMM alerts
 foreach ($a in @($c.AlertPlan)) { try { Rmm-Alert -Category $a.Category -Body (Collapse $a.Body 1800); Write-Output "Syncro: RMM alert raised: $($a.Category)" } catch { Write-Output "Syncro: Rmm-Alert '$($a.Category)' failed: $($_.Exception.Message)" } }
 if ($AutoCloseExposureAlert -and $c.Applicable -and !$c.FixNotActive -and $c.FixesVerifiedActive) { try { Close-Rmm-Alert -Category $c.AlertNames.FixNotActive -CloseAlertTicket 'false'; Write-Output "Syncro: closed '$($c.AlertNames.FixNotActive)' if open (fixes verified active)" } catch { Write-Output "Syncro: Close-Rmm-Alert failed: $($_.Exception.Message)" } }
 # 4. Uploads: JSON (every run, or with UploadMode AlertsOnly only when an alert is raised); verified ZIP of the Targeted folder
 $hasAlert = @($c.AlertPlan).Count -gt 0
 if ($UploadMode -ne 'AlertsOnly' -or $hasAlert) { try { Upload-File -FilePath $reportPath; Write-Output "Syncro: JSON uploaded: $(Split-Path $reportPath -Leaf)" } catch { Write-Output "Syncro: JSON upload failed: $($_.Exception.Message)" } }
 else { Write-Output 'Syncro: JSON not uploaded (UploadMode AlertsOnly, no alert); it stays in the output folder' }
 $wantZip = ($UploadMode -eq 'All') -or ($UploadMode -eq 'Applicable' -and $c.Reportable) -or ($UploadMode -eq 'AlertsOnly' -and $hasAlert)
 if ($wantZip) {
  try {
   $zipResult = New-VerifiedZip $targetDir $zipPath $false
   if ($zipResult.Bytes -gt ([long]$MaxUploadMB * 1MB)) { Write-Output "Syncro: package $([Math]::Round($zipResult.Bytes / 1MB, 1)) MB exceeds $MaxUploadMB MB; rebuilding without EVTX (full set stays on the server)"; $zipResult = New-VerifiedZip $targetDir ($zipPath -replace '\.zip$', '_NoEVTX.zip') $true }
   if (!$zipResult.Verified) { $uploadState = "not uploaded: ZIP verification failed ($($zipResult.Mismatches) mismatches)" }
   elseif ($zipResult.Bytes -gt ([long]$MaxUploadMB * 1MB)) { $uploadState = "not uploaded: still over $MaxUploadMB MB" }
   else { try { Upload-File -FilePath $zipResult.Path; $uploadState = 'requested' } catch { $uploadState = "failed: $($_.Exception.Message)" } }
   Write-Output "Syncro: Targeted package $(Split-Path $zipResult.Path -Leaf): $([Math]::Round($zipResult.Bytes / 1MB, 1)) MB, $($zipResult.Files) files, verified $($zipResult.Verified), SHA-256 $($zipResult.SHA256), upload $uploadState"
  } catch { $uploadState = "failed: $($_.Exception.Message)"; Write-Output "Syncro: package failed: $($_.Exception.Message)" }
 } else { $uploadState = "skipped (UploadMode $UploadMode)" }
 $c.Package = $zipResult
 # 5. Email digest
 $wantEmail = switch ($EmailMode) { 'All' { $true } 'None' { $false } 'AlertsOnly' { @($c.AlertPlan).Count -gt 0 } default { $c.Reportable } }
 if ($wantEmail -and $NotifyEmail) {
  $prefix = if (@($c.AlertPlan).Count) { 'ALERT ' } else { '' }
  $packageLine = "Package on the Syncro asset: $(if ($zipResult) { "$(Split-Path $zipResult.Path -Leaf) $([Math]::Round($zipResult.Bytes / 1MB, 1)) MB, verified $($zipResult.Verified), SHA-256 $($zipResult.SHA256), upload $uploadState$(if ($zipResult.WithoutEvtx) { ', EVTX excluded for size' })" } else { "none ($uploadState)" })"
  try { Send-Email -To $NotifyEmail -Subject "$($prefix)$subjectPrefix v$($c.ScriptVersion) $($c.HostName) $($c.Classification) WAN $($c.WanText)" -Body (Get-ReportDigest $packageLine); Write-Output "Syncro: email requested to $NotifyEmail" } catch { Write-Output "Syncro: Send-Email failed: $($_.Exception.Message)" }
 } else { Write-Output "Syncro: email skipped (EmailMode $EmailMode, reportable $($c.Reportable))" }
}

$ReportingAdapters['Syncro'] = [pscustomobject]@{ Start = ${function:Start-SyncroReporting}; Report = ${function:Invoke-SyncroReporting} }

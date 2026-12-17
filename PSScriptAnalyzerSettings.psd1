@{
    # PSScriptAnalyzer settings for this repository.
    # Existing findings in the released scripts are recorded in tests/PSScriptAnalyzer.baseline.csv; only new findings
    # fail CI. Do not change a script to silence an existing finding without a separate, approved pull request.
    Severity     = @('Error', 'Warning')
    ExcludeRules = @(
        # Console output is intended: the collector reports progress to the Syncro transcript.
        'PSAvoidUsingWriteHost'
    )
    Rules        = @{
        # Windows PowerShell 5.1 is the target.
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('5.1')
        }
    }
}

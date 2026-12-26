# This integration test only touches a disposable directory on a Windows test runner.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('AclAuditTest-' + [guid]::NewGuid())
$shared = Join-Path $root 'Shared'
[IO.Directory]::CreateDirectory($shared) | Out-Null
try {
    & icacls $shared /grant '*S-1-5-32-545:(OI)(CI)RX'
    if ($LASTEXITCODE -ne 0) { throw 'Could not set the test folder ACL.' }
    $before = (Get-Acl -LiteralPath $shared).Sddl
    $output = Join-Path $root 'snapshot.json'
    & (Join-Path $PSScriptRoot '..\Export-FolderAcl.ps1') -Root $root -Folders Shared,Missing -Output $output
    $data = Get-Content -LiteralPath $output -Raw | ConvertFrom-Json
    if ($data.schema -ne 1 -or $data.folders.Count -ne 2) { throw 'Invalid export structure.' }
    $record = $data.folders | Where-Object name -eq Shared
    $missing = $data.folders | Where-Object name -eq Missing
    if ($record.status -ne 'ok' -or $missing.status -ne 'error' -or $missing.entries.Count -ne 0) {
        throw 'Collector did not distinguish the real and missing folder.'
    }
    $rx = $record.entries | Where-Object {
        $_.sid -eq 'S-1-5-32-545' -and $_.type -eq 'Allow' -and
        -not $_.inherited -and -not $_.inherit_only -and ($_.mask -band 131241) -eq 131241
    }
    if (-not $rx) { throw 'The expected explicit read and execute entry was not exported.' }
    if ((Get-Acl -LiteralPath $shared).Sddl -ne $before) {
        throw 'The read-only collector unexpectedly changed the ACL.'
    }
    $policy = @{
        schema = 1
        folders = @(
            @{name='Shared';rules=@(@{sid='S-1-5-32-545';label='Users';minimum='ReadAndExecute';maximum='FullControl'})}
            @{name='Missing';rules=@(@{sid='S-1-5-32-545';label='Users';minimum='ReadAndExecute';maximum='FullControl'})}
        )
    }
    $policyPath = Join-Path $root 'policy.json'
    $policy | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $policyPath -Encoding utf8
    $project = Split-Path -Parent $PSScriptRoot
    $reports = Join-Path $root 'reports'
    $summary = & python (Join-Path $project 'audit.py') $output $policyPath --output-dir $reports
    if ($LASTEXITCODE -ne 2) { throw 'Missing folder should produce exit code 2.' }
    $rows = Import-Csv -LiteralPath (Join-Path $reports 'audit.csv')
    if ($rows | Where-Object { $_.Folder -eq 'Shared' -and $_.Code -eq 'MISSING_ALLOW' }) {
        throw 'Exported Users entry should satisfy the minimum policy.'
    }
    if (-not ($rows | Where-Object { $_.Folder -eq 'Missing' -and $_.Code -eq 'UNREADABLE' })) {
        throw 'Missing directory should produce an unreadable finding.'
    }
    if (-not (Test-Path -LiteralPath (Join-Path $reports 'audit.html'))) {
        throw 'The HTML report was not created.'
    }
    Write-Output 'Windows ACL collection and real-snapshot audit passed.'
}
finally {
    # The path is constructed by this test, never supplied by the caller.
    Remove-Item -LiteralPath $root -Recurse -Force
}

# The audit intentionally returned 2 for an unreadable folder; assertions passed.
exit 0

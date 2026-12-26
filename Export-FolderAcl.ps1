# Collect ACL entries without changing permissions or expanding into child folders.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][string[]]$Folders,
    [Parameter(Mandatory)][string]$Output
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    throw 'The ACL collector requires Windows.'
}
$rootItem = Get-Item -LiteralPath $Root
if ($rootItem.PSProvider.Name -ne 'FileSystem' -or
    $rootItem.FullName.StartsWith('\\') -or -not $rootItem.PSIsContainer -or
    ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Root must be a normal local directory.'
}
if (Test-Path -LiteralPath $Output) {
    throw 'Output already exists. Choose a new JSON file.'
}
$seen = @{}
$result = @()
foreach ($name in $Folders) {
    if ($name -notmatch '^[A-Za-z0-9][A-Za-z0-9_. -]{0,63}$' -or
        $name.EndsWith('.') -or $name.EndsWith(' ') -or $seen.ContainsKey($name)) {
        throw "Invalid or repeated folder name: $name"
    }
    $seen[$name] = $true
    $path = Join-Path $rootItem.FullName $name
    try {
        $item = Get-Item -LiteralPath $path
        if (-not $item.PSIsContainer -or
            ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Not a normal folder'
        }
        $acl = Get-Acl -LiteralPath $item.FullName
        # SIDs are stable across Windows display languages. Never publish real account SIDs.
        $entries = @(
            foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                @{
                    sid = $rule.IdentityReference.Value
                    mask = ([int64]$rule.FileSystemRights -band 4294967295L)
                    type = $rule.AccessControlType.ToString()
                    inherited = [bool]$rule.IsInherited
                    inherit_only = [bool]($rule.PropagationFlags -band
                        [System.Security.AccessControl.PropagationFlags]::InheritOnly)
                }
            }
        )
        $result += @{name = $name; status = 'ok'; entries = $entries}
    }
    catch {
        # Don't embed machine paths or exception details in the export.
        $result += @{name = $name; status = 'error'; entries = @()}
        Write-Warning "Could not collect ACL for $name"
    }
}
@{schema = 1; folders = @($result)} | ConvertTo-Json -Depth 8 |
    Out-File -LiteralPath $Output -Encoding utf8 -NoClobber

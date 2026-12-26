# Windows Permissions Audit

A small read-only tool for checking Windows folder permissions against a defined access policy. The project started with a simulated service desk ticket about a folder missing after a permissions change. Rather than inspecting each ACL by hand, the tool compares snapshots and produces an exception report.

It is a graduate learning project. The original guided exercise is documented in [the lab notes](docs/original-lab.md); the audit implementation was developed with AI assistance for further practice.

## What it does

- Collects ACL entries from specified Windows folders using PowerShell.
- Compares the permissions recorded for selected security groups with a JSON policy.
- Reports missing or overly broad allow entries, overlapping deny entries, unlisted trustees and incomplete collection.
- Exports a local HTML dashboard and CSV report without changing ACLs.

![Example audit report generated from fictional data](docs/demo/report.png)

## Run the demo

Requires Python 3.10 or newer. No third-party Python packages or Windows installation are required for the sample data.

```sh
python audit.py samples/acl-snapshot.json samples/policy.json --output-dir reports
python -m unittest discover -s tests -v
```

Open `reports/audit.html` in a browser or `reports/audit.csv` in a spreadsheet. Use a new output directory for each run; existing reports are not overwritten. The demo is deliberately not a pass-only scenario.

| Folder | Result | Reason |
| --- | --- | --- |
| Shared | Review | Users' required read and execute entry is missing |
| Finance | Review | Everyone has access beyond policy |
| Public | Pass | Configured ACL-entry rules match |
| Archive | Review | A deny entry overlaps the required access bits |
| Training | Pass | Inherited read and execute entry matches |
| Restricted | Error | ACL collection failed |

The sample is fictional. Its expected total is **2 pass, 3 review, 1 error**. Exit code 0 means no policy exceptions, 1 means at least one review, and 2 means the audit could not fully complete (including the deliberately unreadable sample folder). See the [generated CSV report](docs/demo/audit.csv).

## Collect a local Windows snapshot

Use Windows PowerShell 5.1 or newer, ordinary access to your own folders, and Python. Start in a new disposable lab directory. The script does not recurse nor grant permissions.

```powershell
$root = Join-Path $env:TEMP ('AclAudit-' + (Get-Random))
New-Item -ItemType Directory -Path (Join-Path $root 'Shared')
New-Item -ItemType Directory -Path (Join-Path $root 'Training')
New-Item -ItemType Directory -Path private -Force
.\Export-FolderAcl.ps1 -Root $root -Folders Shared,Training -Output private\snapshot.json
```

Make a local copy of `samples/policy.json` containing just the chosen folder names, and change the required groups to match the lab. For example, `Shared` requires local Users to have ReadAndExecute and permits Administrators and SYSTEM to have FullControl. This is a made-up policy for practice, not a universal Windows baseline.

```powershell
python audit.py private\snapshot.json private\policy.json --output-dir reports\local
```

Keep real ACL exports in `private/` and do not commit them: real user and domain SIDs can identify accounts. The script only exports folder names and access entries, not machine names, file contents or absolute paths. The Windows integration test runs in a disposable folder on the hosted Windows CI runner; see [test notes](docs/testing.md).

## How the project works

```text
Windows folders --> PowerShell collector --> JSON snapshot
                                                |
JSON policy --------------------------------> audit.py
                                                |
                                           report.py
                                           /       \
                                          HTML     CSV
```

| File | Purpose |
| --- | --- |
| Export-FolderAcl.ps1 | Read access rules on explicitly selected directories |
| audit.py | Validate input, compare allow/deny masks and determine status |
| report.py | Format audit results as HTML and CSV |
| samples/ | Fictional ACL snapshot and example policy |
| tests/ | Rule and CLI integration tests |
| docs/ | Original exercise, design notes, generated demo and test evidence |

The implementation compares bit masks rather than permission labels. This matters because permissions can be combined across access entries. Inherited entries count, but inherit-only entries are ignored for the folder itself. Synchronize is permitted where Windows adds it to ordinary allow entries. A deny that overlaps required bits is a review finding, not a calculation of effective access.

See [design decisions](docs/design.md) for the schema and limits.

## References

- [Get-Acl](https://learn.microsoft.com/powershell/module/microsoft.powershell.security/get-acl)
- [FileSystemRights](https://learn.microsoft.com/dotnet/api/system.security.accesscontrol.filesystemrights)
- [GetAccessRules](https://learn.microsoft.com/dotnet/api/system.security.accesscontrol.directoryobjectsecurity.getaccessrules)
- [PropagationFlags](https://learn.microsoft.com/dotnet/api/system.security.accesscontrol.propagationflags)

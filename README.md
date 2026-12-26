# Windows Folder Permissions Lab

A small Windows service desk exercise based on a simulated ticket about a folder disappearing after a permissions change. I practised checking NTFS access, making a limited permission change and verifying the result using PowerShell.

**Lab date:** 26 December 2026  
**Tools:** Windows PowerShell, Get-Acl and icacls

## Scenario

The folder should be readable by the local Users group. Before changing anything, I wanted to check whether the folder still existed and what access was already configured. I worked on a new temporary folder rather than a real shared drive, with guidance during the exercise.

## 1. Create the practice folder

Run the commands below in Windows PowerShell in a disposable local environment. Do not substitute a system directory, personal folder or production share.

```powershell
$lab = Join-Path $env:TEMP ('ServiceDesk-INC0009-' + (Get-Random))
New-Item -ItemType Directory -Path "$lab\Shared"
```

## 2. Check the folder and its permissions

```powershell
Test-Path "$lab\Shared"
(Get-Acl "$lab\Shared").Access | Format-Table IdentityReference, FileSystemRights, AccessControlType, IsInherited -AutoSize
```

The folder existed. The permissions below are a redacted summary of the table I inspected, with local machine and account identifiers omitted.

| Account or group | Access | Type | Inherited |
| --- | --- | --- | --- |
| Local sandbox group | Modify, Synchronize | Allow | True |
| Local security identifier | Modify, Synchronize | Allow | True |
| SYSTEM | FullControl | Allow | True |
| Administrators | FullControl | Allow | True |
| Local administrator | FullControl | Allow | True |

There was no separate Users group entry. This was a useful clue for the simulated ticket, but it did not prove that an actual user had been denied access. Group membership and other permissions can affect effective access.

## 3. Apply a limited fix

```powershell
if ($lab -notlike "$env:TEMP\ServiceDesk-INC0009-*") {
    throw 'Not the practice folder'
}

# Save the existing ACL before changing it.
$before = Get-Acl "$lab\Shared"
icacls "$lab\Shared" /grant '*S-1-5-32-545:(OI)(CI)RX'
```

I used read and execute (RX) rather than Full Control because the scenario only required read access. The SID identifies the built-in Users group regardless of the Windows display language. OI and CI allow the entry to be inherited by files and subfolders. The existing inherited entries were not deliberately removed.

The command reported one file successfully processed and zero failures.

## 4. Verify the change

I repeated the checks in step 2 and confirmed the new entry:

| Identity | Access | Type | Inherited |
| --- | --- | --- | --- |
| BUILTIN\Users | ReadAndExecute | Allow | False |

The explicit Allow entry confirms that the requested permission was added to the practice folder. It does not confirm that another user can open the folder or that an SMB share works. A separate standard-user access test would be the next verification step in a real ticket.

## Rollback and next steps

While the original PowerShell session and saved ACL are available, the following command can restore the original folder ACL. This is a documented recovery step, not a rollback test completed during the exercise.

```powershell
Set-Acl -Path "$lab\Shared" -AclObject $before
```

Repeat the permissions check after restoring it. The temporary folder can then be removed once no longer needed. I would next practise testing read access and denied write access from a separate standard-user account in an isolated Windows VM.

## References

- [Get-Acl (Microsoft Learn)](https://learn.microsoft.com/powershell/module/microsoft.powershell.security/get-acl)
- [icacls (Microsoft Learn)](https://learn.microsoft.com/windows-server/administration/windows-commands/icacls)
- [Set-Acl (Microsoft Learn)](https://learn.microsoft.com/powershell/module/microsoft.powershell.security/set-acl)

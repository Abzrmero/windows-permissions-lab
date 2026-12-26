# Design decisions

The aim is to answer a simple IT support question: does the recorded folder ACL match the policy that was supplied for this audit?

## Input contracts

Both JSON documents use schema version 1. The snapshot is a list of folder records with a unique name, a collection status of ok/error and access entries. Each access entry stores a SID, 32-bit access mask, Allow/Deny type and inheritance flags. The policy maps the same folder names to one or more SID-based rules. Each rule defines a minimum and maximum rights level, and a short label used in reports. Folder names are aliases with case-sensitive policy matching; duplicate names ignoring case are rejected. Only the provided names are audited.

An empty policy, duplicate folder or trustee, unknown rights level, incompatible minimum and maximum, invalid mask or partial error export is rejected before producing any report. A folder missing from a snapshot is an error, not a pass.

## Permission comparison

For a given SID, combine applicable Allow masks by bitwise OR and combine Deny masks separately. Then:

- Missing bits = minimum AND NOT observed Allow.
- Excess bits = observed Allow AND NOT maximum (with Synchronize allowed on nonzero maxima).
- Deny overlap = minimum AND observed Deny.

The comparison is deliberately not the Windows access-check algorithm. It does not account for access-token group membership, owner privileges, generic-rights mapping, ACE ordering, conditional ACEs, remote share permissions or access to parent directories. Unexpected trustees are flagged rather than assumed malicious. A PASS concerns only the configured ACL-entry rules.

The collector avoids recursion and reparse-point directories and keeps error descriptions generic. Real exports may still include account identifiers, so they are kept outside the published repository. It does not request elevation, change access rights or make network requests.

## Why files are separated

The audit engine returns a small list of dictionaries and has no HTML or spreadsheet dependencies. The report module is separate because the same findings should appear in both outputs. The CLI is the link between them. The tests check rule behaviour and invoke the real CLI in isolated temporary folders.

## Next improvements

On Windows, collect from a fresh test root, verify the exact exported masks against Get-Acl, and exercise a standard-user account to compare recorded entries to actual access. Check behaviour with domain group membership separately. Do not add automated remediation until the read-only audit methods and effective access boundaries are understood.

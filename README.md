# WhoCan

Read-only LDAPS scanner for DACL entries on users, groups and computers under one Active Directory OU. An optional group SID selects a focused password-reset delegation review on users.

## Run

Requires Python 3, an AD domain controller with LDAPS, and a bind account with permission to read the target DACLs.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python ou_audit.py --host dc01.example.test --base 'OU=Support,DC=example,DC=test' --user auditor@example.test
```

The default output lists one line per ACE in directory order within each object: trustee SID, allow/deny, rights, object DN, inheritance and applicable scope GUIDs. Rights describe individual entries. Exact mapped GenericAll and GenericWrite masks receive their generic names. Unreadable descriptors and unsupported ACE types count as unchecked objects. Coverage totals follow the entries. Use `--json` for all visible objects. Add `--trustee S-1-5-21-100-200-300-1105` with your group SID to run the existing user delegation check and print its JSON report. Enter the bind password at the prompt. Use `--ca-file path/to/ca.pem` for an internal CA outside your system trust store.

The search explicitly requests `nTSecurityDescriptor` with the critical SD Flags control set to `0x04` (DACL only). The bind account needs `READ_CONTROL` on each target for DACL access. A missing descriptor counts as unchecked. Its absence alone does not identify the cause. [Microsoft SD Flags specification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/3888c2b7-35b9-45b7-afeb-b772aa932dd0)

## Reading the report

In trustee mode, for each visible user the report lists matching explicit or inherited object-specific Allow entries for the exact Reset Password right and trustee SID. It also shows whether the object's DACL is protected from inheritance. An empty match list means that specific delegation was absent. Broader grants, nested memberships and Deny entries are outside this check, so this report cannot establish effective access.

`checked` and `unchecked` count returned entries. Objects invisible to the bind account cannot be counted. Missing or unsupported descriptors are marked individually. Exit codes are 0 for a completed query with all returned descriptors checked, 2 for incomplete descriptor coverage or invalid arguments, and 1 for a connection or search error.

## Local verification

```sh
python -m unittest -v
```

Tests use binary descriptor fixtures and a simulated directory response. Live domain verification requires a configured test directory.

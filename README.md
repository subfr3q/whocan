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

Use `--no-builtin` to hide Allow and Deny entries for BUILTIN groups (`S-1-5-32-*`) in text or JSON. The summary counts hidden ACEs in `hidden_builtin`. SYSTEM, Authenticated Users and domain trustees remain visible. This filter selects by trustee SID and makes no judgment about whether a delegation is expected.

Use `--allocated-sids` to show entries whose trustee SID has the account-domain form `S-1-5-21-A-B-C-RID` with RID 1000 or higher. Both output formats report the number of omitted ACEs in `hidden_by_rid_filter`. The filter accepts any matching domain prefix, including external domains. It does not resolve account types or classify delegations as anomalous.

Use `--resolve` to display names such as `CORP\Helpdesk (S-1-5-21-…-1105)`. JSON adds `trustee_name` where available. Well-known names are local; each other visible SID is looked up at most once per run in the connected domain. The lookup uses the directory's qualified name, falling back to `sAMAccountName`. If lookup fails, the original SID remains visible. [Microsoft attribute specification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/808ac90e-e80d-4ce4-ad24-cb462dd06820)

Use `--risk` for concise review labels. HIGH marks an Allow entry with GenericAll, WriteDacl or WriteOwner and no object-type restriction. REVIEW marks scoped versions and write, validated-write or password-reset permissions. Deny and inherit-only entries receive no label. These labels describe individual ACEs. Effective access depends on the full access check. JSON stores the label in `risk`. In trustee mode the label applies to each matching object.

## Reading the report

In trustee mode, for each visible user the report lists matching explicit or inherited object-specific Allow entries for the exact Reset Password right and trustee SID. It also shows whether the object's DACL is protected from inheritance. An empty match list means that specific delegation was absent. Broader grants, nested memberships and Deny entries are outside this check, so this report cannot establish effective access.

`checked` and `unchecked` count returned entries. Objects invisible to the bind account cannot be counted. Missing or unsupported descriptors are marked individually. Exit codes are 0 for a completed query with all returned descriptors checked, 2 for incomplete descriptor coverage or invalid arguments, and 1 for a connection or search error.

## Local verification

```sh
python -m unittest -v
```

Tests use binary descriptor fixtures and a simulated directory response. Live domain verification requires a configured test directory.

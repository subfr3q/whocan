# WhoCan

Read-only LDAP scanner for DACL entries on users, groups and computers under one Active Directory OU. Attribute- and generic-right ACEs are tagged with the attack technique they enable (shadow credentials, targeted Kerberoasting, RBCD, group self-add, password reset, full takeover). An optional trustee SID switches to a focused "can this principal reset passwords on these users" check.

## Why not just read raw ACEs

Most AD ACL dumps stop at the permission name: `GenericWrite`, `WriteProperty`, `Self`. Turning that into "what can an attacker actually do with it" means knowing which scoped attribute GUIDs map to which technique, and knowing that `GenericAll`/`GenericWrite` silently imply all of those scoped rights at once. WhoCan does that expansion and prints the technique name directly, instead of requiring someone to cross-reference a GUID table by hand.

## Run

Requires Python 3, network access to a domain controller, and a bind account with permission to read the target DACLs.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python ou_audit.py --host dc01.example.test --base 'OU=Support,DC=example,DC=test' --user auditor@example.test
```

By default the connection uses LDAPS (port 636) with certificate validation. Enter the bind password at the prompt. Use `--ca-file path/to/ca.pem` for an internal CA outside your system trust store.

### Plain LDAP and pass-the-hash

```sh
python ou_audit.py --host dc01.example.test --base 'OU=Support,DC=example,DC=test' \
  --user 'CORP\auditor' --no-ssl --hashes aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0
```

`--no-ssl` binds on plain LDAP (port 389 by default, override with `--port`). **Without `--hashes`, this sends the bind password without transport encryption — lab use only, never against a production domain controller.** `--hashes LM:NT` authenticates over NTLM with a 32-hex-character LM:NT pair instead of a password, which avoids sending a cleartext credential even over plain LDAP. The two flags are independent and can be combined or used separately.

## Reading the default output

One line per ACE, in directory order within each object: attack-vector tags (if any), trustee, allow/deny, rights, object DN, inheritance, and applicable scope GUIDs. Exact mapped `GenericAll`/`GenericWrite` masks receive their generic names rather than a raw hex remainder. Unreadable descriptors and unsupported ACE types count as unchecked objects; coverage totals follow the entries. Use `--json` to print the full structured report for all visible objects.

The search explicitly requests `nTSecurityDescriptor` with the critical SD Flags control set to `0x04` (DACL only). The bind account needs `READ_CONTROL` on each target for DACL access. A missing descriptor counts as unchecked; its absence alone does not identify the cause. [Microsoft SD Flags specification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/3888c2b7-35b9-45b7-afeb-b772aa932dd0)

### Attack-vector tags

Allow entries that are not inherit-only get zero or more tags in `attack_vectors` (JSON) or a `[TAG,TAG]` prefix (text):

| Tag | What it means |
|---|---|
| `FULL_TAKEOVER` | Unscoped `GenericAll`, `WriteDacl` or `WriteOwner` — the trustee can grant itself anything else on this object. |
| `FORCE_PASSWORD_RESET` | `ForceChangePassword`, or an unscoped `ControlAccess` ACE (All Extended Rights), or `GenericAll`. |
| `SHADOW_CREDENTIALS` | Write access to `msDS-KeyCredentialLink` — lets the trustee add an attacker-controlled certificate for passwordless authentication as the target. |
| `TARGETED_KERBEROASTING` | Write access to `servicePrincipalName` — lets the trustee give the target a fake SPN and request a crackable service ticket for it. |
| `RBCD_DELEGATION` | Write access to `msDS-AllowedToActOnBehalfOfOtherIdentity` — lets the trustee configure resource-based constrained delegation to impersonate other users against the target. |
| `ADD_SELF_TO_GROUP` | Self-Membership right (or an unscoped `Self`/`GenericWrite`/`GenericAll`) — relevant when the object is a group. |

`GenericAll` implies every tag above (it includes every property, every extended right, and `Self`). `GenericWrite` implies every tag except `FORCE_PASSWORD_RESET` (it does not include extended rights). These tags describe individual ACEs; effective access still depends on the full access check, nested group membership and any Deny entries, none of which this report evaluates.

### Other filters

Use `--no-builtin` to hide Allow and Deny entries for BUILTIN groups (`S-1-5-32-*`) in text or JSON. The summary counts hidden ACEs in `hidden_builtin`. SYSTEM, Authenticated Users and domain trustees remain visible. This filter selects by trustee SID and makes no judgment about whether a delegation is expected.

Use `--allocated-sids` to show entries whose trustee SID has the account-domain form `S-1-5-21-A-B-C-RID` with RID 1000 or higher. Both output formats report the number of omitted ACEs in `hidden_by_rid_filter`. The filter accepts any matching domain prefix, including external domains. It does not resolve account types or classify delegations as anomalous.

### Name resolution and raw output

Name resolution (`CORP\Helpdesk (S-1-5-21-…-1105)`) and attack-vector tagging now run by default. JSON adds `trustee_name` where a SID resolved. Well-known names are local; each other visible SID is looked up at most once per run in the connected domain, using the directory's qualified name and falling back to `sAMAccountName`. If lookup fails, the original SID remains visible. [Microsoft attribute specification](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/808ac90e-e80d-4ce4-ad24-cb462dd06820)

Pass `--raw` to skip both and print ACEs exactly as read — useful on a large OU where resolving every unique trustee SID (one extra LDAP query each) measurably slows the scan.

## Trustee mode (`--trustee SID`)

```sh
python ou_audit.py --host dc01.example.test --base 'OU=Support,DC=example,DC=test' \
  --user auditor@example.test --trustee S-1-5-21-100-200-300-1105
```

For each visible user, the JSON report lists every independent way the given SID could reset that user's password, split into `reset_password_via.explicit` and `reset_password_via.inherited`:

- `ForceChangePassword` — a scoped Allow ACE for exactly the Reset Password extended right.
- `GenericAll` — implies every extended right, including Reset Password.
- `AllExtendedRights` — an unscoped `ControlAccess` Allow ACE, which covers every extended right including Reset Password.

`can_reset_password` is `true` if any of the three is present in either scope. An earlier version of this check only matched `ForceChangePassword`, so a `GenericAll` or unscoped `ControlAccess` grant was reported as "no delegation found" when the trustee could reset the password anyway — this is the one bug in this tool worth knowing about if you compare against an older report. Deny entries, nested memberships and broader grants elsewhere in the domain are outside this check, so it cannot establish effective access on its own.

`checked` and `unchecked` count returned entries. Objects invisible to the bind account cannot be counted. Missing or unsupported descriptors are marked individually. Exit codes are 0 for a completed query with all returned descriptors checked, 2 for incomplete descriptor coverage or invalid arguments, and 1 for a connection or search error.

## Local verification

```sh
python -m unittest -v
```

Tests use binary descriptor fixtures and a simulated directory response — no live domain required. Live domain verification needs a configured test directory; see `lab/` (if present) for a disposable AD setup used to validate findings end to end.

## Known limitations

- Deny ACEs are not evaluated anywhere in this tool, including trustee mode.
- Object-ACE scope is read from `ObjectType` directly rather than checking the `ACE_OBJECT_TYPE_PRESENT` flag first, matching how the underlying decoder exposes it.
- Attack-vector tags describe individual ACEs, not effective access: nested group membership, Deny entries and other ACLs in the domain are out of scope.
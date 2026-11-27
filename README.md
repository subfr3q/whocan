# OU Audit

Read-only Python CLI for reviewing an approved group's password-reset delegation on user objects under one Active Directory OU. Queries the directory over LDAPS and writes a JSON report to stdout.

## Run

Requires Python 3, an AD domain controller with LDAPS, and a bind account with permission to read the target DACLs.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python ou_audit.py --host dc01.example.test --base 'OU=Support,DC=example,DC=test' --user auditor@example.test --trustee S-1-5-21-100-200-300-1105
```

Replace the example values with the OU and group SID from your directory. Enter the bind password at the prompt. Use `--ca-file path/to/ca.pem` for an internal CA outside your system trust store.

## Reading the report

For each visible user the report lists matching explicit or inherited object-specific Allow entries for the exact Reset Password right and trustee SID. It also shows whether the object's DACL is protected from inheritance. An empty match list means that specific delegation was absent. Broader grants, nested memberships and Deny entries are outside this check, so this report cannot establish effective access.

`checked` and `unchecked` count returned entries. Objects invisible to the bind account cannot be counted. Missing or unsupported descriptors are marked individually. Exit codes are 0 for a completed query with all returned descriptors checked, 2 for incomplete descriptor coverage or invalid arguments, and 1 for a connection or search error.

## Local verification

```sh
python -m unittest -v
```

Tests use binary descriptor fixtures and a simulated directory response. Live domain verification requires a configured test directory.

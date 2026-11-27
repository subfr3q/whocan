"""Review password-reset delegation for one trustee in a user OU."""
import argparse
import getpass
import json
import re
import ssl
import sys
from uuid import UUID

from impacket.ldap.ldaptypes import ACCESS_ALLOWED_OBJECT_ACE, SR_SECURITY_DESCRIPTOR
from ldap3 import Connection, NONE, Server, SUBTREE, Tls
from ldap3.core.exceptions import LDAPException
from ldap3.protocol.microsoft import security_descriptor_control

RESET_PASSWORD = UUID("00299570-246d-11d0-a768-00aa006e0529").bytes_le
INHERIT_ONLY = 0x08
INHERITED = 0x10
DACL_PRESENT = 0x04
DACL_PROTECTED = 0x1000


def inspect_descriptor(raw, trustee):
    descriptor = SR_SECURITY_DESCRIPTOR(data=raw)
    control = descriptor["Control"]
    if not control & DACL_PRESENT or not descriptor["OffsetDacl"]:
        raise ValueError("DACL unavailable")
    sources = set()
    for entry in descriptor["Dacl"].aces:
        flags = entry["AceFlags"]
        if entry["AceType"] != ACCESS_ALLOWED_OBJECT_ACE.ACE_TYPE or flags & INHERIT_ONLY:
            continue
        ace = entry["Ace"]
        if (ace["ObjectType"] == RESET_PASSWORD
                and ace["Mask"]["Mask"] & ACCESS_ALLOWED_OBJECT_ACE.ADS_RIGHT_DS_CONTROL_ACCESS
                and ace["Sid"].formatCanonical() == trustee):
            sources.add("inherited" if flags & INHERITED else "explicit")
    return {"matching_allow_ace": sorted(sources), "inheritance_protected": bool(control & DACL_PROTECTED)}


def scan(connection, base, trustee):
    rows = []
    entries = connection.extend.standard.paged_search(
        base, "(&(objectCategory=person)(objectClass=user))", SUBTREE,
        attributes=["nTSecurityDescriptor"], paged_size=200, paged_criticality=True,
        controls=security_descriptor_control(criticality=True, sdflags=DACL_PRESENT),
    )
    for entry in entries:
        if entry["type"] != "searchResEntry":
            raise ValueError("Incomplete search: directory returned a referral")
        row = {"dn": entry["dn"]}
        values = entry["raw_attributes"].get("nTSecurityDescriptor", [])
        if values:
            try:
                row.update(inspect_descriptor(values[0], trustee))
            except Exception:
                # The binary decoder raises several exception types for unsupported ACEs.
                row["unchecked"] = "descriptor unreadable or unsupported"
        else:
            row["unchecked"] = "descriptor unavailable"
        rows.append(row)
    if connection.result["result"] != 0:
        raise ValueError(connection.result["description"])
    unchecked = sum("unchecked" in row for row in rows)
    return {"base": base, "trustee": trustee, "checked": len(rows) - unchecked,
            "unchecked": unchecked, "objects": sorted(rows, key=lambda row: row["dn"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="Domain controller DNS name (LDAPS)")
    parser.add_argument("--base", required=True, help="Base OU distinguished name")
    parser.add_argument("--user", required=True, help="Read-only bind account UPN")
    parser.add_argument("--trustee", required=True, help="SID of the approved delegation group")
    parser.add_argument("--ca-file", help="PEM CA bundle (default: system trust store)")
    args = parser.parse_args()
    if not re.fullmatch(r"S-1-\d+(?:-\d+)+", args.trustee):
        parser.error("--trustee requires a SID")
    try:
        tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=args.ca_file)
        server = Server(args.host, port=636, use_ssl=True, tls=tls, get_info=NONE, connect_timeout=10)
        password = getpass.getpass("LDAP password: ")
        if not password:
            parser.error("A bind password is required")
        with Connection(server, user=args.user, password=password, auto_referrals=False,
                        read_only=True, raise_exceptions=True, receive_timeout=30) as connection:
            report = scan(connection, args.base, args.trustee)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 2 if report["unchecked"] else 0
    except (LDAPException, OSError, ValueError) as error:
        print(f"Audit failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

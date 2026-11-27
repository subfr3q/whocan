"""Inventory DACL entries on AD users, groups and computers, or review one group delegation."""
import argparse
import getpass
import json
import re
import ssl
import sys
from uuid import UUID

from impacket.ldap.ldaptypes import ACCESS_ALLOWED_OBJECT_ACE, SR_SECURITY_DESCRIPTOR
from ldap3 import BASE, Connection, NONE, Server, SUBTREE, Tls
from ldap3.utils.conv import escape_bytes
from ldap3.core.exceptions import LDAPException
from ldap3.protocol.microsoft import security_descriptor_control

RESET_PASSWORD = UUID("00299570-246d-11d0-a768-00aa006e0529").bytes_le
INHERIT_ONLY = 0x08
INHERITED = 0x10
DACL_SECURITY_INFORMATION = 0x04  # LDAP SD Flags request
DACL_PRESENT = 0x04  # Control field in the returned descriptor
DACL_PROTECTED = 0x1000


# AD may store generic permissions as their directory-specific mask.
EXACT_MASKS = {
    0x000F01FF: "GenericAll", 0x10000000: "GenericAll",
    0x00020028: "GenericWrite", 0x40000000: "GenericWrite",
}
RIGHT_BITS = {
    1: "CreateChild", 2: "DeleteChild", 4: "ListChildren", 8: "Self",
    0x10: "ReadProperty", 0x20: "WriteProperty", 0x40: "DeleteTree",
    0x80: "ListObject", 0x100: "ControlAccess", 0x10000: "Delete",
    0x20000: "ReadControl", 0x40000: "WriteDacl", 0x80000: "WriteOwner",
    0x100000: "Synchronize", 0x80000000: "GenericRead", 0x20000000: "GenericExecute",
    0x10000000: "GenericAll", 0x40000000: "GenericWrite",
}


def describe_entry(entry):
    kind = entry["AceType"]
    if kind not in (0, 1, 5, 6):
        raise ValueError(f"Unsupported DACL entry type {kind}")
    ace = entry["Ace"]
    mask = ace["Mask"]["Mask"]
    flags = entry["AceFlags"]
    object_guid = ace["ObjectType"] if kind in (5, 6) else b""
    child_guid = ace["InheritedObjectType"] if kind in (5, 6) else b""
    rights = []
    if mask in EXACT_MASKS:
        rights.append(EXACT_MASKS[mask])
    else:
        remaining = mask
        for bit, label in RIGHT_BITS.items():
            if mask & bit:
                rights.append("ForceChangePassword" if bit == 0x100 and object_guid == RESET_PASSWORD else label)
                remaining &= ~bit
        if remaining or not rights:
            rights.append(hex(remaining))
    return {
        "trustee": ace["Sid"].formatCanonical(), "effect": "allow" if kind in (0, 5) else "deny",
        "rights": rights, "mask": hex(mask), "flags": flags,
        "origin": "inherited" if flags & INHERITED else "explicit",
        "object_type": str(UUID(bytes_le=object_guid)) if object_guid else None,
        "inherited_object_type": str(UUID(bytes_le=child_guid)) if child_guid else None,
    }


def annotate_risk(report):
    for row in report["objects"]:
        if row.get("matching_allow_ace"):
            row["risk"] = "REVIEW"
        for ace in row.get("entries", []):
            if ace["effect"] != "allow" or ace["flags"] & INHERIT_ONLY:
                continue
            rights = set(ace["rights"])
            if not ace["object_type"] and rights.intersection({"GenericAll", "WriteDacl", "WriteOwner"}):
                ace["risk"] = "HIGH"
            elif rights.intersection({"GenericAll", "WriteDacl", "WriteOwner", "GenericWrite",
                                      "WriteProperty", "Self", "ForceChangePassword"}):
                ace["risk"] = "REVIEW"


def format_entry(dn, ace):
    scope = []
    if ace["object_type"]:
        scope.append("scope=" + ace["object_type"])
    if ace["inherited_object_type"]:
        scope.append("child-class=" + ace["inherited_object_type"])
    if ace["flags"] & INHERIT_ONLY:
        scope.append("inherit-only")
    trustee = ace["trustee"]
    if ace.get("trustee_name"):
        trustee = f"{ace['trustee_name']} ({trustee})"
    prefix = [f"[{ace['risk']}]"] if "risk" in ace else []
    return "  ".join([*prefix, trustee, ace["effect"], ",".join(ace["rights"]),
                      dn, ace["origin"], *scope])


def inspect_descriptor(raw, trustee):
    descriptor = SR_SECURITY_DESCRIPTOR(data=raw)
    control = descriptor["Control"]
    if not control & DACL_PRESENT or not descriptor["OffsetDacl"]:
        raise ValueError("DACL unavailable")
    result = {"inheritance_protected": bool(control & DACL_PROTECTED)}
    if trustee is None:
        result["entries"] = [describe_entry(entry) for entry in descriptor["Dacl"].aces]
        return result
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
    result["matching_allow_ace"] = sorted(sources)
    return result


def scan(connection, base, trustee=None):
    rows = []
    search_filter = "(&(objectCategory=person)(objectClass=user))"
    if trustee is None:
        search_filter = f"(|{search_filter}(objectCategory=computer)(objectCategory=group))"
    entries = connection.extend.standard.paged_search(
        base, search_filter, SUBTREE,
        attributes=["nTSecurityDescriptor"], paged_size=200, paged_criticality=True,
        controls=security_descriptor_control(criticality=True, sdflags=DACL_SECURITY_INFORMATION),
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
    report = {"base": base, "trustee": trustee, "checked": len(rows) - unchecked,
              "unchecked": unchecked, "objects": sorted(rows, key=lambda row: row["dn"])}
    if trustee is None:
        report["inheritance_protected_count"] = sum(row.get("inheritance_protected", False) for row in rows)
    return report


def has_allocated_rid(sid):
    match = re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}([0-9]+)", sid)
    return match is not None and int(match.group(1)) >= 1000


def filter_entries(report, keep, counter):
    hidden = 0
    for row in report["objects"]:
        if "entries" in row:
            original = row["entries"]
            row["entries"] = [ace for ace in original if keep(ace["trustee"])]
            hidden += len(original) - len(row["entries"])
    report[counter] = hidden


WELL_KNOWN_NAMES = {
    "S-1-1-0": "Everyone", "S-1-5-10": "SELF", "S-1-5-11": "Authenticated Users",
    "S-1-5-18": "SYSTEM", "S-1-5-19": "LOCAL SERVICE", "S-1-5-20": "NETWORK SERVICE",
    "S-1-5-32-544": r"BUILTIN\Administrators", "S-1-5-32-545": r"BUILTIN\Users",
    "S-1-5-32-548": r"BUILTIN\Account Operators", "S-1-5-32-550": r"BUILTIN\Print Operators",
}


def lookup_attributes(connection, base, query, scope, attributes):
    try:
        connection.search(base, query, scope, attributes=attributes)
    except (LDAPException, OSError):
        return {}
    if connection.result["result"] != 0:
        return {}
    entries = [item["raw_attributes"] for item in connection.response if item["type"] == "searchResEntry"]
    if len(entries) != 1:
        return {}
    return {key: values[0].decode("utf-8") for key, values in entries[0].items() if values}


def sid_filter(sid):
    revision, authority, *parts = map(int, sid[2:].split("-"))
    binary = bytes((revision, len(parts))) + authority.to_bytes(6, "big")
    binary += b"".join(part.to_bytes(4, "little") for part in parts)
    return "(objectSid=" + escape_bytes(binary) + ")"


def resolve_names(connection, report):
    records = [report] if report["trustee"] else (
        ace for row in report["objects"] for ace in row.get("entries", [])
    )
    names = WELL_KNOWN_NAMES.copy()
    base = None
    for record in records:
        sid = record["trustee"]
        if sid not in names:
            if base is None:
                root = lookup_attributes(connection, "", "(objectClass=*)", BASE, ["defaultNamingContext"])
                base = root.get("defaultNamingContext", "")
            names[sid] = None
            if base:
                try:
                    query = sid_filter(sid)
                except (ValueError, OverflowError):
                    continue
                attrs = lookup_attributes(connection, base, query, SUBTREE, ["msDS-PrincipalName", "sAMAccountName"])
                principal = attrs.get("msDS-PrincipalName")
                names[sid] = principal if principal and principal != sid else attrs.get("sAMAccountName")
        if names[sid]:
            record["trustee_name"] = names[sid]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="Domain controller DNS name (LDAPS)")
    parser.add_argument("--base", required=True, help="Base OU distinguished name")
    parser.add_argument("--user", required=True, help="Read-only bind account UPN")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--no-builtin", action="store_true", help="Hide ACEs for BUILTIN group SIDs (S-1-5-32-*)")
    mode.add_argument("--allocated-sids", action="store_true", help="Show account-domain SID entries with RID >= 1000")
    mode.add_argument("--trustee", help="Check Reset Password delegation for this SID on users only")
    parser.add_argument("--risk", action="store_true", help="Label ACEs for permission review")
    parser.add_argument("--resolve", action="store_true", help="Look up names for visible trustee SIDs")
    parser.add_argument("--json", action="store_true", help="Print the report as JSON")
    parser.add_argument("--ca-file", help="PEM CA bundle (default: system trust store)")
    args = parser.parse_args()
    if args.trustee is not None and not re.fullmatch(r"S-1-\d+(?:-\d+)+", args.trustee):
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
            counter = None
            if args.allocated_sids:
                counter = "hidden_by_rid_filter"
                filter_entries(report, has_allocated_rid, counter)
            elif args.no_builtin:
                counter = "hidden_builtin"
                filter_entries(report, lambda sid: not sid.startswith("S-1-5-32-"), counter)
            if args.resolve:
                resolve_names(connection, report)
        if args.risk:
            annotate_risk(report)
        if args.trustee or args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            for row in report["objects"]:
                if "unchecked" in row:
                    print(f"unchecked  {row['dn']}  {row['unchecked']}")
                else:
                    for ace in row["entries"]:
                        print(format_entry(row["dn"], ace))
            extra = f"  {counter}={report[counter]}" if counter else ""
            print(f"checked={report['checked']}  protected={report['inheritance_protected_count']}  "
                  f"unchecked={report['unchecked']}{extra}")
        return 2 if report["unchecked"] else 0
    except (LDAPException, OSError, ValueError) as error:
        print(f"Audit failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

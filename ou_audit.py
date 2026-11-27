"""Inventory DACL entries on AD users, groups and computers, or review one group delegation."""
import argparse
import getpass
import json
import re
import ssl
import sys
from uuid import UUID

from impacket.ldap.ldaptypes import ACCESS_ALLOWED_OBJECT_ACE, SR_SECURITY_DESCRIPTOR
from ldap3 import BASE, NTLM, Connection, NONE, Server, SUBTREE, Tls
from ldap3.utils.conv import escape_bytes
from ldap3.core.exceptions import LDAPException
from ldap3.protocol.microsoft import security_descriptor_control

RESET_PASSWORD_RIGHT_GUID = UUID("00299570-246d-11d0-a768-00aa006e0529").bytes_le
INHERIT_ONLY_ACE_FLAG = 0x08
INHERITED_ACE_FLAG = 0x10
REQUEST_DACL_ONLY = 0x04
DACL_PRESENT_CONTROL_BIT = 0x04
DACL_PROTECTED_CONTROL_BIT = 0x1000
GENERIC_ALL_MASKS = (0x000F01FF, 0x10000000)

# AD exposes GenericAll/GenericWrite either as the raw generic bit or as the
# directory-specific mask the DC resolves it to; both must map to the same label.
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

# Attribute GUIDs with a named attack technique attached.
ATTACK_PROPERTY_GUIDS = {
    "5b47d60f-6090-40b2-9f37-2a4de88f3063": "SHADOW_CREDENTIALS",       # msDS-KeyCredentialLink
    "f3a64788-5306-11d1-a9c5-0000f80367c1": "TARGETED_KERBEROASTING",   # servicePrincipalName
    "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79": "RBCD_DELEGATION",          # msDS-AllowedToActOnBehalfOfOtherIdentity
}
ATTACK_SELF_GUIDS = {
    "bf9679c0-0de6-11d0-a285-00aa003049e2": "ADD_SELF_TO_GROUP",        # Self-Membership
}


def describe_entry(raw_ace):
    ace_type = raw_ace["AceType"]
    if ace_type not in (0, 1, 5, 6):
        raise ValueError(f"Unsupported DACL entry type {ace_type}")
    ace_body = raw_ace["Ace"]
    mask = ace_body["Mask"]["Mask"]
    ace_flags = raw_ace["AceFlags"]
    object_type_guid = ace_body["ObjectType"] if ace_type in (5, 6) else b""
    inherited_object_type_guid = ace_body["InheritedObjectType"] if ace_type in (5, 6) else b""
    rights = []
    if mask in EXACT_MASKS:
        rights.append(EXACT_MASKS[mask])
    else:
        remaining_bits = mask
        for bit, label in RIGHT_BITS.items():
            if mask & bit:
                is_reset_password = bit == 0x100 and object_type_guid == RESET_PASSWORD_RIGHT_GUID
                rights.append("ForceChangePassword" if is_reset_password else label)
                remaining_bits &= ~bit
        if remaining_bits or not rights:
            rights.append(hex(remaining_bits))
    return {
        "trustee": ace_body["Sid"].formatCanonical(), "effect": "allow" if ace_type in (0, 5) else "deny",
        "rights": rights, "mask": hex(mask), "flags": ace_flags,
        "origin": "inherited" if ace_flags & INHERITED_ACE_FLAG else "explicit",
        "object_type": str(UUID(bytes_le=object_type_guid)) if object_type_guid else None,
        "inherited_object_type": str(UUID(bytes_le=inherited_object_type_guid)) if inherited_object_type_guid else None,
    }


def attack_vectors_for(rights, object_type_guid):
    """Map a normalized rights list + scope GUID to named attack techniques.

    Generic rights are expanded to what they imply (per the AD generic-rights
    mapping) before matching, so a GenericAll/GenericWrite grant with no scope
    is tagged exactly like the equivalent set of narrow, attribute-specific
    ACEs would be, instead of falling through every GUID-specific check below.
    """
    rights = set(rights)
    tags = set()
    if object_type_guid is None and rights & {"GenericAll", "WriteDacl", "WriteOwner"}:
        tags.add("FULL_TAKEOVER")
    # GenericAll = every property + Self + every extended right.
    # GenericWrite = every property + Self, but NOT extended rights.
    # A plain WriteProperty/Self/ControlAccess ACE with no ObjectType is a
    # non-object ACE, which already applies to every attribute by definition.
    covers_every_property = (
        "GenericAll" in rights or "GenericWrite" in rights
        or ("WriteProperty" in rights and object_type_guid is None)
    )
    covers_every_extended_right = "GenericAll" in rights or (
        "ControlAccess" in rights and object_type_guid is None
    )
    covers_every_self_right = "GenericAll" in rights or "GenericWrite" in rights or (
        "Self" in rights and object_type_guid is None
    )
    if "ForceChangePassword" in rights or covers_every_extended_right:
        tags.add("FORCE_PASSWORD_RESET")
    for guid, tag in ATTACK_PROPERTY_GUIDS.items():
        if covers_every_property or (object_type_guid == guid and "WriteProperty" in rights):
            tags.add(tag)
    for guid, tag in ATTACK_SELF_GUIDS.items():
        if covers_every_self_right or (object_type_guid == guid and "Self" in rights):
            tags.add(tag)
    return sorted(tags)


def annotate_attack_vectors(report):
    for object_row in report["objects"]:
        for ace in object_row.get("entries", []):
            if ace["effect"] != "allow" or ace["flags"] & INHERIT_ONLY_ACE_FLAG:
                continue
            tags = attack_vectors_for(ace["rights"], ace["object_type"])
            if tags:
                ace["attack_vectors"] = tags


def format_entry(dn, ace):
    scope_labels = []
    if ace["object_type"]:
        scope_labels.append("scope=" + ace["object_type"])
    if ace["inherited_object_type"]:
        scope_labels.append("child-class=" + ace["inherited_object_type"])
    if ace["flags"] & INHERIT_ONLY_ACE_FLAG:
        scope_labels.append("inherit-only")
    trustee = ace["trustee"]
    if ace.get("trustee_name"):
        trustee = f"{ace['trustee_name']} ({trustee})"
    tag_prefix = [f"[{','.join(ace['attack_vectors'])}]"] if ace.get("attack_vectors") else []
    return "  ".join([*tag_prefix, trustee, ace["effect"], ",".join(ace["rights"]),
                      dn, ace["origin"], *scope_labels])


def inspect_descriptor(raw_descriptor, trustee):
    descriptor = SR_SECURITY_DESCRIPTOR(data=raw_descriptor)
    control = descriptor["Control"]
    if not control & DACL_PRESENT_CONTROL_BIT or not descriptor["OffsetDacl"]:
        raise ValueError("DACL unavailable")
    result = {"inheritance_protected": bool(control & DACL_PROTECTED_CONTROL_BIT)}
    if trustee is None:
        result["entries"] = [describe_entry(raw_ace) for raw_ace in descriptor["Dacl"].aces]
        return result
    # Three independent grants let `trustee` reset the target's password: a
    # scoped ForceChangePassword ACE, GenericAll (which includes every
    # extended right), or an unscoped ControlAccess ACE (All Extended
    # Rights). Matching only the first one misses the other two and reports
    # a delegation as absent when it is not. Deny ACEs are not evaluated.
    reset_password_paths = {"explicit": set(), "inherited": set()}
    for raw_ace in descriptor["Dacl"].aces:
        ace_flags = raw_ace["AceFlags"]
        ace_type = raw_ace["AceType"]
        if ace_type not in (0, 5) or ace_flags & INHERIT_ONLY_ACE_FLAG:
            continue
        ace_body = raw_ace["Ace"]
        if ace_body["Sid"].formatCanonical() != trustee:
            continue
        mask = ace_body["Mask"]["Mask"]
        origin = "inherited" if ace_flags & INHERITED_ACE_FLAG else "explicit"
        object_type_guid = ace_body["ObjectType"] if ace_type == 5 else b""
        grants_reset_password = (
            object_type_guid == RESET_PASSWORD_RIGHT_GUID
            and mask & ACCESS_ALLOWED_OBJECT_ACE.ADS_RIGHT_DS_CONTROL_ACCESS
        )
        if grants_reset_password:
            reset_password_paths[origin].add("ForceChangePassword")
        elif mask in GENERIC_ALL_MASKS or mask & 0x10000000:
            reset_password_paths[origin].add("GenericAll")
        elif not object_type_guid and mask & ACCESS_ALLOWED_OBJECT_ACE.ADS_RIGHT_DS_CONTROL_ACCESS:
            reset_password_paths[origin].add("AllExtendedRights")
    result["reset_password_via"] = {origin: sorted(paths) for origin, paths in reset_password_paths.items()}
    result["can_reset_password"] = any(reset_password_paths.values())
    return result


def scan(connection, base, trustee=None):
    object_rows = []
    search_filter = "(&(objectCategory=person)(objectClass=user))"
    if trustee is None:
        search_filter = f"(|{search_filter}(objectCategory=computer)(objectCategory=group))"
    search_results = connection.extend.standard.paged_search(
        base, search_filter, SUBTREE,
        attributes=["nTSecurityDescriptor"], paged_size=200, paged_criticality=True,
        controls=security_descriptor_control(criticality=True, sdflags=REQUEST_DACL_ONLY),
    )
    for result_entry in search_results:
        if result_entry["type"] != "searchResEntry":
            raise ValueError("Incomplete search: directory returned a referral")
        object_row = {"dn": result_entry["dn"]}
        descriptor_values = result_entry["raw_attributes"].get("nTSecurityDescriptor", [])
        if descriptor_values:
            try:
                object_row.update(inspect_descriptor(descriptor_values[0], trustee))
            except Exception:
                # impacket's binary decoder raises several distinct exception
                # types for truncated or unsupported descriptors/ACEs.
                object_row["unchecked"] = "descriptor unreadable or unsupported"
        else:
            object_row["unchecked"] = "descriptor unavailable"
        object_rows.append(object_row)
    if connection.result["result"] != 0:
        raise ValueError(connection.result["description"])
    unchecked_count = sum("unchecked" in row for row in object_rows)
    report = {"base": base, "trustee": trustee, "checked": len(object_rows) - unchecked_count,
              "unchecked": unchecked_count, "objects": sorted(object_rows, key=lambda row: row["dn"])}
    if trustee is None:
        report["inheritance_protected_count"] = sum(row.get("inheritance_protected", False) for row in object_rows)
    return report


def has_allocated_rid(sid):
    match = re.fullmatch(r"S-1-5-21-(?:[0-9]+-){3}([0-9]+)", sid)
    return match is not None and int(match.group(1)) >= 1000


def filter_entries(report, keep_trustee, hidden_count_key):
    hidden_count = 0
    for object_row in report["objects"]:
        if "entries" in object_row:
            original_entries = object_row["entries"]
            object_row["entries"] = [ace for ace in original_entries if keep_trustee(ace["trustee"])]
            hidden_count += len(original_entries) - len(object_row["entries"])
    report[hidden_count_key] = hidden_count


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
    matches = [item["raw_attributes"] for item in connection.response if item["type"] == "searchResEntry"]
    if len(matches) != 1:
        return {}
    return {key: values[0].decode("utf-8") for key, values in matches[0].items() if values}


def sid_filter(sid):
    revision, authority, *sub_authorities = map(int, sid[2:].split("-"))
    binary_sid = bytes((revision, len(sub_authorities))) + authority.to_bytes(6, "big")
    binary_sid += b"".join(part.to_bytes(4, "little") for part in sub_authorities)
    return "(objectSid=" + escape_bytes(binary_sid) + ")"


def resolve_names(connection, report):
    aces_to_resolve = [report] if report["trustee"] else (
        ace for object_row in report["objects"] for ace in object_row.get("entries", [])
    )
    resolved_names = WELL_KNOWN_NAMES.copy()
    naming_context = None
    for record in aces_to_resolve:
        sid = record["trustee"]
        if sid not in resolved_names:
            if naming_context is None:
                root_dse = lookup_attributes(connection, "", "(objectClass=*)", BASE, ["defaultNamingContext"])
                naming_context = root_dse.get("defaultNamingContext", "")
            resolved_names[sid] = None
            if naming_context:
                try:
                    query = sid_filter(sid)
                except (ValueError, OverflowError):
                    continue
                attributes = lookup_attributes(connection, naming_context, query, SUBTREE,
                                               ["msDS-PrincipalName", "sAMAccountName"])
                principal_name = attributes.get("msDS-PrincipalName")
                resolved_names[sid] = (principal_name if principal_name and principal_name != sid
                                       else attributes.get("sAMAccountName"))
        if resolved_names[sid]:
            record["trustee_name"] = resolved_names[sid]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, help="Domain controller DNS name")
    parser.add_argument("--base", required=True, help="Base OU distinguished name")
    parser.add_argument("--user", required=True, help="Bind account UPN (or DOMAIN\\\\user with --hashes)")
    parser.add_argument("--port", type=int, help="Override the default port (636 for LDAPS, 389 with --no-ssl)")
    parser.add_argument("--no-ssl", action="store_true",
                         help="Bind on plain LDAP (port 389 by default) instead of LDAPS. Lab use only: "
                              "without --hashes this sends your password without transport encryption.")
    parser.add_argument("--hashes", metavar="LM:NT",
                         help="Authenticate over NTLM with an LM:NT hash pair instead of a password")
    target_mode = parser.add_mutually_exclusive_group()
    target_mode.add_argument("--no-builtin", action="store_true", help="Hide ACEs for BUILTIN group SIDs (S-1-5-32-*)")
    target_mode.add_argument("--allocated-sids", action="store_true", help="Show account-domain SID entries with RID >= 1000")
    target_mode.add_argument("--trustee", help="Check reset-password delegation for this SID on users only")
    parser.add_argument("--raw", action="store_true",
                         help="Skip name resolution and attack-vector tagging; print ACEs exactly as read")
    parser.add_argument("--json", action="store_true", help="Print the report as JSON")
    parser.add_argument("--ca-file", help="PEM CA bundle (default: system trust store)")
    args = parser.parse_args()
    if args.trustee is not None and not re.fullmatch(r"S-1-\d+(?:-\d+)+", args.trustee):
        parser.error("--trustee requires a SID")
    if args.hashes is not None and not re.fullmatch(r"[0-9a-fA-F]{32}:[0-9a-fA-F]{32}", args.hashes):
        parser.error("--hashes requires LM:NT, 32 hex characters each")
    if args.no_ssl and not args.hashes:
        print("Warning: --no-ssl without --hashes sends your bind password without transport "
              "encryption. Lab use only.", file=sys.stderr)
    port = args.port or (389 if args.no_ssl else 636)
    try:
        if args.no_ssl:
            server = Server(args.host, port=port, use_ssl=False, get_info=NONE, connect_timeout=10)
        else:
            tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=args.ca_file)
            server = Server(args.host, port=port, use_ssl=True, tls=tls, get_info=NONE, connect_timeout=10)
        if args.hashes:
            bind_password = args.hashes
            bind_kwargs = {"authentication": NTLM}
        else:
            bind_password = getpass.getpass("LDAP password: ")
            if not bind_password:
                parser.error("A bind password is required")
            bind_kwargs = {}
        with Connection(server, user=args.user, password=bind_password, auto_referrals=False,
                        read_only=True, raise_exceptions=True, receive_timeout=30,
                        **bind_kwargs) as connection:
            report = scan(connection, args.base, args.trustee)
            hidden_count_key = None
            if args.allocated_sids:
                hidden_count_key = "hidden_by_rid_filter"
                filter_entries(report, has_allocated_rid, hidden_count_key)
            elif args.no_builtin:
                hidden_count_key = "hidden_builtin"
                filter_entries(report, lambda sid: not sid.startswith("S-1-5-32-"), hidden_count_key)
            if not args.raw:
                resolve_names(connection, report)
        if not args.raw:
            annotate_attack_vectors(report)
        if args.trustee or args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            for object_row in report["objects"]:
                if "unchecked" in object_row:
                    print(f"unchecked  {object_row['dn']}  {object_row['unchecked']}")
                else:
                    for ace in object_row["entries"]:
                        print(format_entry(object_row["dn"], ace))
            extra = f"  {hidden_count_key}={report[hidden_count_key]}" if hidden_count_key else ""
            print(f"checked={report['checked']}  protected={report['inheritance_protected_count']}  "
                  f"unchecked={report['unchecked']}{extra}")
        return 2 if report["unchecked"] else 0
    except (LDAPException, OSError, ValueError) as error:
        print(f"Audit failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
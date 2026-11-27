import struct
import unittest
from unittest.mock import Mock

from ou_audit import (
    annotate_attack_vectors, attack_vectors_for, filter_entries, format_entry,
    has_allocated_rid, inspect_descriptor, resolve_names, scan, sid_filter,
)

SID = "S-1-5-32-555"
KEY_CREDENTIAL_LINK = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
SPN = "f3a64788-5306-11d1-a9c5-0000f80367c1"
RBCD = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"
SELF_MEMBERSHIP = "bf9679c0-0de6-11d0-a285-00aa003049e2"


def descriptor(flags=0, right=bytes.fromhex("709529006d24d011a76800aa006e0529"), kind=5, mask=0x100):
    sid = bytes.fromhex("0102000000000005200000002b020000")
    if kind in (5, 6):
        body = struct.pack("<II", mask, 1) + right + sid
    else:
        body = struct.pack("<I", mask) + sid
    ace = struct.pack("<BBH", kind, flags, len(body) + 4) + body
    acl = struct.pack("<BBHHH", 4, 0, len(ace) + 8, 1, 0) + ace
    return struct.pack("<BBHIIII", 1, 0, 0x8004, 0, 0, 0, 20) + acl


class AttackVectorTests(unittest.TestCase):
    def test_generic_all_without_scope_implies_every_technique(self):
        tags = attack_vectors_for(["GenericAll"], None)
        self.assertEqual(tags, sorted([
            "ADD_SELF_TO_GROUP", "FORCE_PASSWORD_RESET", "FULL_TAKEOVER",
            "RBCD_DELEGATION", "SHADOW_CREDENTIALS", "TARGETED_KERBEROASTING",
        ]))

    def test_generic_write_implies_property_and_self_writes_but_not_extended_rights(self):
        # GenericWrite = ReadControl | Self | WriteProperty (DS generic mapping), so it
        # covers every property- and self-right attack but NOT ControlAccess-gated ones.
        tags = attack_vectors_for(["GenericWrite"], None)
        self.assertEqual(tags, sorted([
            "ADD_SELF_TO_GROUP", "RBCD_DELEGATION", "SHADOW_CREDENTIALS", "TARGETED_KERBEROASTING",
        ]))
        self.assertNotIn("FORCE_PASSWORD_RESET", tags)
        self.assertNotIn("FULL_TAKEOVER", tags)

    def test_scoped_write_property_matches_only_its_own_guid(self):
        self.assertEqual(attack_vectors_for(["WriteProperty"], KEY_CREDENTIAL_LINK), ["SHADOW_CREDENTIALS"])
        self.assertEqual(attack_vectors_for(["WriteProperty"], SPN), ["TARGETED_KERBEROASTING"])
        self.assertEqual(attack_vectors_for(["WriteProperty"], RBCD), ["RBCD_DELEGATION"])
        self.assertEqual(attack_vectors_for(["ReadProperty"], KEY_CREDENTIAL_LINK), [])

    def test_unscoped_control_access_is_all_extended_rights(self):
        self.assertEqual(attack_vectors_for(["ControlAccess"], None), ["FORCE_PASSWORD_RESET"])
        # Scoped to a specific extended right other than reset-password: no match here.
        self.assertEqual(attack_vectors_for(["ControlAccess"], "11111111-1111-1111-1111-111111111111"), [])

    def test_self_membership_guid_and_unscoped_self(self):
        self.assertEqual(attack_vectors_for(["Self"], SELF_MEMBERSHIP), ["ADD_SELF_TO_GROUP"])
        self.assertEqual(attack_vectors_for(["Self"], None), ["ADD_SELF_TO_GROUP"])
        self.assertEqual(attack_vectors_for(["Self"], "11111111-1111-1111-1111-111111111111"), [])

    def test_write_dacl_and_write_owner_only_flagged_without_scope(self):
        self.assertEqual(attack_vectors_for(["WriteDacl"], None), ["FULL_TAKEOVER"])
        self.assertEqual(attack_vectors_for(["WriteOwner"], None), ["FULL_TAKEOVER"])
        self.assertEqual(attack_vectors_for(["WriteDacl"], KEY_CREDENTIAL_LINK), [])

    def test_annotate_skips_deny_and_inherit_only(self):
        report = {"objects": [{"entries": [
            {"effect": "deny", "rights": ["GenericAll"], "object_type": None, "flags": 0},
            {"effect": "allow", "rights": ["GenericAll"], "object_type": None, "flags": 0x08},
            {"effect": "allow", "rights": ["GenericAll"], "object_type": None, "flags": 0},
        ]}]}
        annotate_attack_vectors(report)
        entries = report["objects"][0]["entries"]
        self.assertNotIn("attack_vectors", entries[0])
        self.assertNotIn("attack_vectors", entries[1])
        self.assertIn("attack_vectors", entries[2])

    def test_format_entry_prints_tag_list(self):
        ace = {"trustee": SID, "effect": "allow", "rights": ["GenericAll"], "object_type": None,
               "inherited_object_type": None, "flags": 0, "origin": "explicit",
               "attack_vectors": ["FORCE_PASSWORD_RESET", "FULL_TAKEOVER"]}
        line = format_entry("CN=Test", ace)
        self.assertTrue(line.startswith("[FORCE_PASSWORD_RESET,FULL_TAKEOVER]"))


class TrusteeResetPasswordPathTests(unittest.TestCase):
    def test_direct_force_change_password(self):
        result = inspect_descriptor(descriptor(kind=5, mask=0x100), SID)
        self.assertEqual(result["reset_password_via"], {"explicit": ["ForceChangePassword"], "inherited": []})
        self.assertTrue(result["can_reset_password"])

    def test_generic_all_via_non_object_ace(self):
        result = inspect_descriptor(descriptor(kind=0, mask=0x10000000), SID)
        self.assertEqual(result["reset_password_via"], {"explicit": ["GenericAll"], "inherited": []})
        self.assertTrue(result["can_reset_password"])

    def test_generic_all_exact_directory_mask(self):
        result = inspect_descriptor(descriptor(kind=0, mask=0x000F01FF), SID)
        self.assertEqual(result["reset_password_via"]["explicit"], ["GenericAll"])

    def test_all_extended_rights_via_unscoped_control_access(self):
        result = inspect_descriptor(descriptor(kind=0, mask=0x100), SID)
        self.assertEqual(result["reset_password_via"], {"explicit": ["AllExtendedRights"], "inherited": []})
        self.assertTrue(result["can_reset_password"])

    def test_inherited_scope_is_tracked_separately(self):
        result = inspect_descriptor(descriptor(kind=5, mask=0x100, flags=INHERITED_FLAG), SID)
        self.assertEqual(result["reset_password_via"], {"explicit": [], "inherited": ["ForceChangePassword"]})

    def test_unrelated_right_grants_no_path(self):
        result = inspect_descriptor(descriptor(kind=0, mask=0x10), SID)  # ReadProperty only
        self.assertEqual(result["reset_password_via"], {"explicit": [], "inherited": []})
        self.assertFalse(result["can_reset_password"])

    def test_wrong_trustee_is_ignored(self):
        result = inspect_descriptor(descriptor(kind=5, mask=0x100), "S-1-5-32-556")
        self.assertFalse(result["can_reset_password"])

    def test_other_extended_right_guid_does_not_match(self):
        change_password = bytes.fromhex("531a72ab2f1ed011981900aa0040529b")
        result = inspect_descriptor(descriptor(kind=5, mask=0x100, right=change_password), SID)
        self.assertFalse(result["can_reset_password"])


INHERITED_FLAG = 0x10


class ExistingBehaviorTests(unittest.TestCase):
    def test_resolution_caches_hits_and_misses(self):
        found = "S-1-5-21-1-2-3-1105"
        missing = "S-1-5-21-1-2-3-1106"
        conn = Mock()
        conn.result = {"result": 0}
        def search(base, query, scope, attributes):
            if not base:
                attrs = {"defaultNamingContext": [b"DC=test"]}
            elif query == sid_filter(found):
                attrs = {"msDS-PrincipalName": [br"CORP\Helpdesk"], "sAMAccountName": [b"Helpdesk"]}
            else:
                conn.response = []
                return
            conn.response = [{"type": "searchResEntry", "raw_attributes": attrs}]
        conn.search.side_effect = search
        entries = [{"trustee": sid} for sid in [found, missing, found, missing, "S-1-5-11"]]
        resolve_names(conn, {"trustee": None, "objects": [{"entries": entries}]})
        self.assertEqual(conn.search.call_count, 3)
        self.assertEqual([e.get("trustee_name") for e in entries],
                         [r"CORP\Helpdesk", None, r"CORP\Helpdesk", None, "Authenticated Users"])
        self.assertEqual(sid_filter("S-1-5-11"), r"(objectSid=\01\01\00\00\00\00\00\05\0b\00\00\00)")

    def test_known_trustee_needs_no_connection(self):
        conn = Mock()
        report = {"trustee": "S-1-5-11"}
        resolve_names(conn, report)
        self.assertEqual(report["trustee_name"], "Authenticated Users")
        conn.search.assert_not_called()

    def test_builtin_filter_preserves_other_trustees_order_and_coverage(self):
        sids = ["S-1-5-32-544", "S-1-5-18", "S-1-5-32-545", "S-1-5-21-1-2-3-544", "S-1-5-11"]
        rows = [{"entries": [{"trustee": sid} for sid in sids]},
                {"entries": [{"trustee": sids[0]}]}, {"unchecked": "descriptor unavailable"}]
        report = {"objects": rows, "checked": 2, "unchecked": 1}
        filter_entries(report, lambda sid: not sid.startswith("S-1-5-32-"), "hidden_builtin")
        self.assertEqual([ace["trustee"] for ace in rows[0]["entries"]], [sids[1], sids[3], sids[4]])
        self.assertEqual(rows[1:], [{"entries": []}, {"unchecked": "descriptor unavailable"}])
        self.assertEqual((report["hidden_builtin"], report["checked"], report["unchecked"]), (3, 2, 1))

    def test_allocated_sid_filter(self):
        domain = "S-1-5-21-10-20-30-"
        hidden = ["S-1-5-18", "S-1-5-10", "S-1-5-32-548", "S-1-5-32-1001",
                  "S-1-5-21-1000", *(domain + str(rid) for rid in (512, 516, 519, 999))]
        visible = [domain + "1000", "S-1-5-21-40-50-60-1105"]
        report = {"objects": [{"entries": [{"trustee": sid} for sid in hidden + visible]}]}
        filter_entries(report, has_allocated_rid, "hidden_by_rid_filter")
        self.assertEqual(report["objects"][0]["entries"], [{"trustee": sid} for sid in visible])
        self.assertEqual(report["hidden_by_rid_filter"], len(hidden))

    def test_inheritance_scan_covers_users_and_computers(self):
        conn = Mock()
        conn.result = {"result": 0}
        protected = bytearray(descriptor(kind=5, mask=0x100))
        struct.pack_into("<H", protected, 2, 0x9004)
        conn.extend.standard.paged_search.return_value = [
            {"type": "searchResEntry", "dn": dn, "raw_attributes": {"nTSecurityDescriptor": values}}
            for dn, values in [("CN=PC", [bytes(protected)]), ("CN=User", [descriptor(kind=5, mask=0x100)]), ("CN=Other", [])]
        ]
        report = scan(conn, "OU=Test,DC=example")
        ldap_filter = conn.extend.standard.paged_search.call_args.args[1]
        self.assertEqual(ldap_filter, "(|(&(objectCategory=person)(objectClass=user))(objectCategory=computer)(objectCategory=group))")
        self.assertEqual(report["inheritance_protected_count"], 1)
        self.assertEqual((report["checked"], report["unchecked"]), (2, 1))
        self.assertNotIn("reset_password_via", report["objects"][1])

    def test_directory_request_selects_only_dacl(self):
        conn = Mock()
        conn.result = {"result": 0}
        conn.extend.standard.paged_search.return_value = []
        scan(conn, "OU=Test,DC=example", SID)
        request = conn.extend.standard.paged_search.call_args.kwargs
        self.assertEqual(request["attributes"], ["nTSecurityDescriptor"])
        control, = request["controls"]
        self.assertEqual(str(control["controlType"]), "1.2.840.113556.1.4.801")
        self.assertTrue(bool(control["criticality"]))
        self.assertEqual(bytes(control["controlValue"]), bytes.fromhex("3003020104"))

    def test_search_error_is_not_an_empty_success(self):
        conn = Mock()
        conn.extend.standard.paged_search.return_value = []
        conn.result = {"result": 50, "description": "insufficientAccessRights"}
        with self.assertRaisesRegex(ValueError, "insufficientAccessRights"):
            scan(conn, "OU=Test,DC=example", SID)

    def test_missing_and_malformed_descriptors_count_as_unchecked(self):
        conn = Mock()
        conn.result = {"result": 0}
        conn.extend.standard.paged_search.return_value = [
            {"type": "searchResEntry", "dn": str(i), "raw_attributes": {"nTSecurityDescriptor": values}}
            for i, values in enumerate(([descriptor(kind=5, mask=0x100)], [], [b"broken"]))
        ]
        report = scan(conn, "OU=Test,DC=example", SID)
        self.assertEqual((report["checked"], report["unchecked"]), (1, 2))


if __name__ == "__main__":
    unittest.main()
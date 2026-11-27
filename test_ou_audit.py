import struct
import unittest
from unittest.mock import Mock

from ou_audit import annotate_risk, filter_entries, format_entry, has_allocated_rid, inspect_descriptor, resolve_names, scan, sid_filter

SID = "S-1-5-32-555"


def descriptor(flags=0, right=bytes.fromhex("709529006d24d011a76800aa006e0529")):
    sid = bytes.fromhex("0102000000000005200000002b020000")
    body = struct.pack("<II", 0x100, 1) + right + sid
    ace = struct.pack("<BBH", 5, flags, len(body) + 4) + body
    acl = struct.pack("<BBHHH", 4, 0, len(ace) + 8, 1, 0) + ace
    return struct.pack("<BBHIIII", 1, 0, 0x8004, 0, 0, 0, 20) + acl


class AuditTests(unittest.TestCase):
    def test_risk_respects_effect_scope_and_inheritance(self):
        template, = inspect_descriptor(descriptor(), None)["entries"]
        cases = [
            ("allow", "GenericAll", None, 16, "HIGH"),
            ("deny", "WriteDacl", None, 0, None),
            ("allow", "WriteOwner", None, 8, None),
            ("allow", "GenericWrite", None, 0, "REVIEW"),
            ("allow", "WriteProperty", template["object_type"], 0, "REVIEW"),
            ("allow", "ReadProperty", None, 0, None),
        ]
        for effect, right, scope, flags, expected in cases:
            with self.subTest(effect=effect, right=right, flags=flags):
                ace = dict(template, effect=effect, rights=[right], object_type=scope, flags=flags)
                annotate_risk({"objects": [{"entries": [ace]}]})
                self.assertEqual(ace.get("risk"), expected)
                self.assertEqual(format_entry("CN=Test", ace).startswith("["), expected is not None)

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

    def test_matching_ace_scope(self):
        for flags, sid, expected in [(0, SID, ["explicit"]), (16, SID, ["inherited"]),
                                     (8, SID, []), (0, "S-1-5-32-556", [])]:
            with self.subTest(flags=flags, sid=sid):
                self.assertEqual(inspect_descriptor(descriptor(flags), sid)["matching_allow_ace"], expected)

    def test_inheritance_scan_covers_users_and_computers(self):
        conn = Mock()
        conn.result = {"result": 0}
        protected = bytearray(descriptor())
        struct.pack_into("<H", protected, 2, 0x9004)
        conn.extend.standard.paged_search.return_value = [
            {"type": "searchResEntry", "dn": dn, "raw_attributes": {"nTSecurityDescriptor": values}}
            for dn, values in [("CN=PC", [bytes(protected)]), ("CN=User", [descriptor()]), ("CN=Other", [])]
        ]
        report = scan(conn, "OU=Test,DC=example")
        ldap_filter = conn.extend.standard.paged_search.call_args.args[1]
        self.assertEqual(ldap_filter, "(|(&(objectCategory=person)(objectClass=user))(objectCategory=computer)(objectCategory=group))")
        self.assertEqual(report["inheritance_protected_count"], 1)
        self.assertEqual((report["checked"], report["unchecked"]), (2, 1))
        self.assertNotIn("matching_allow_ace", report["objects"][1])

    def test_inventory_preserves_deny_order_rights_and_scope(self):
        sid = bytes.fromhex("0102000000000005200000002b020000")
        entries = []
        for kind, mask in [(1, 0x20028), (0, 0xf01ff), (0, 0x40000)]:
            body = struct.pack("<I", mask) + sid
            entries.append(struct.pack("<BBH", kind, 0, len(body) + 4) + body)
        data = b"".join(entries)
        acl = struct.pack("<BBHHH", 4, 0, len(data) + 8, len(entries), 0) + data
        raw = struct.pack("<BBHIIII", 1, 0, 0x8004, 0, 0, 0, 20) + acl
        rows = inspect_descriptor(raw, None)["entries"]
        self.assertEqual([(r["effect"], r["rights"]) for r in rows],
                         [("deny", ["GenericWrite"]), ("allow", ["GenericAll"]), ("allow", ["WriteDacl"])])
        reset, = inspect_descriptor(descriptor(flags=24), None)["entries"]
        self.assertEqual(reset["rights"], ["ForceChangePassword"])
        line = format_entry("CN=Test", reset)
        for field in [SID, "allow", "ForceChangePassword", "CN=Test", "inherited", "scope=", "inherit-only"]:
            self.assertIn(field, line)

    def test_other_extended_right_does_not_match(self):
        change_password = bytes.fromhex("531a72ab2f1ed011981900aa0040529b")
        result = inspect_descriptor(descriptor(right=change_password), SID)
        self.assertEqual(result["matching_allow_ace"], [])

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
            for i, values in enumerate(([descriptor()], [], [b"broken"]))
        ]
        report = scan(conn, "OU=Test,DC=example", SID)
        self.assertEqual((report["checked"], report["unchecked"]), (1, 2))

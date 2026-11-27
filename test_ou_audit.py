import struct
import unittest
from unittest.mock import Mock

from ou_audit import format_entry, inspect_descriptor, scan

SID = "S-1-5-32-555"


def descriptor(flags=0, right=bytes.fromhex("709529006d24d011a76800aa006e0529")):
    sid = bytes.fromhex("0102000000000005200000002b020000")
    body = struct.pack("<II", 0x100, 1) + right + sid
    ace = struct.pack("<BBH", 5, flags, len(body) + 4) + body
    acl = struct.pack("<BBHHH", 4, 0, len(ace) + 8, 1, 0) + ace
    return struct.pack("<BBHIIII", 1, 0, 0x8004, 0, 0, 0, 20) + acl


class AuditTests(unittest.TestCase):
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

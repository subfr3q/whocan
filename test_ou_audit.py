import struct
import unittest
from unittest.mock import Mock

from ou_audit import RESET_PASSWORD, inspect_descriptor, scan

SID = "S-1-5-32-555"


def descriptor(flags=0):
    sid = bytes.fromhex("0102000000000005200000002b020000")
    body = struct.pack("<II", 0x100, 1) + RESET_PASSWORD + sid
    ace = struct.pack("<BBH", 5, flags, len(body) + 4) + body
    acl = struct.pack("<BBHHH", 4, 0, len(ace) + 8, 1, 0) + ace
    return struct.pack("<BBHIIII", 1, 0, 0x8004, 0, 0, 0, 20) + acl


class AuditTests(unittest.TestCase):
    def test_matching_ace_scope(self):
        for flags, sid, expected in [(0, SID, ["explicit"]), (16, SID, ["inherited"]),
                                     (8, SID, []), (0, "S-1-5-32-556", [])]:
            with self.subTest(flags=flags, sid=sid):
                self.assertEqual(inspect_descriptor(descriptor(flags), sid)["matching_allow_ace"], expected)

    def test_missing_and_malformed_descriptors_count_as_unchecked(self):
        conn = Mock()
        conn.result = {"result": 0}
        conn.extend.standard.paged_search.return_value = [
            {"type": "searchResEntry", "dn": str(i), "raw_attributes": {"nTSecurityDescriptor": values}}
            for i, values in enumerate(([descriptor()], [], [b"broken"]))
        ]
        report = scan(conn, "OU=Test,DC=example", SID)
        self.assertEqual((report["checked"], report["unchecked"]), (1, 2))

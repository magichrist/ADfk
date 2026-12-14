import struct
import unittest
from pathlib import Path

from directory_extractor.decoders.registry_hive import RegistryHive
from directory_extractor.decoders.security_info import (
    SecurityInfo,
    parse_audit_policy,
    parse_privileges,
)
from directory_extractor.decoders.system_info import (
    SystemInfo,
    parse_shimcache,
)
from directory_extractor.parsers.registry_hive import RegistryHiveExtractor

REPO_ROOT = Path(__file__).resolve().parents[2]
REAL_SAM = REPO_ROOT / "File" / "SAM-Files" / "sam"
REAL_SYSTEM = REPO_ROOT / "File" / "SAM-Files" / "system"
REAL_SECURITY = REPO_ROOT / "File" / "SAM-Files" / "security"
REAL_ALL = REAL_SAM.is_file() and REAL_SYSTEM.is_file() and REAL_SECURITY.is_file()


def _shimcache_fixture() -> bytes:
    def entry(path: str, executed: int) -> bytes:
        path_bytes = path.encode("utf-16le")
        trailer = bytearray(32)
        struct.pack_into("<I", trailer, 12, executed)
        body = path_bytes + struct.pack("<Q", 133303645911235350) + bytes(trailer)
        total = 14 + len(body)
        return (b"10ts" + struct.pack("<I", 0xAABBCCDD)
                + struct.pack("<I", total - 12)
                + struct.pack("<H", len(path_bytes)) + body)
    return b"\x00" * 0x34 + entry(r"C:\Windows\explorer.exe", 1) \
        + entry(r"C:\Tools\never-run.exe", 0)


class TestSemanticParsers(unittest.TestCase):
    def test_parse_shimcache(self):
        entries = parse_shimcache(_shimcache_fixture())
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].path, r"C:\Windows\explorer.exe")
        self.assertTrue(entries[0].last_modified.startswith("2023-06-04"))
        self.assertTrue(entries[0].executed)
        self.assertFalse(entries[1].executed)

    def test_parse_audit_policy(self):
        data = struct.pack("<IIIHHH", 256, 2, 0, 1, 3, 2) \
            + struct.pack("<HH", 2, 1)
        summaries = parse_audit_policy(data)
        self.assertEqual(summaries[0], "System: success, success+failure")
        self.assertEqual(summaries[1], "Logon: failure")

    def test_parse_privileges(self):
        data = struct.pack("<II", 2, 0) \
            + struct.pack("<QI", 23, 3) + struct.pack("<QI", 20, 0)
        self.assertEqual(parse_privileges(data),
                         ["SeChangeNotifyPrivilege", "SeDebugPrivilege"])


@unittest.skipUnless(REAL_ALL, "real SAM/SYSTEM/SECURITY samples not present")
class TestRealSystemSemantics(unittest.TestCase):
    def test_system_info(self):
        hive = RegistryHive(REAL_SYSTEM.read_bytes())
        info = SystemInfo.from_keys(list(hive.walk()))
        self.assertIsNotNone(info)
        self.assertEqual(info.computer["hostname"], "DESKTOP-S1QDA1J")
        self.assertEqual(info.computer["activeControlSet"], "ControlSet001")
        self.assertNotIn("\\??\\", str(info.computer.get("pendingFileRenames", [])))
        self.assertTrue(any(
            r.startswith("C:\\") for r in info.computer["pendingFileRenames"]))
        self.assertGreater(len(info.services), 600)
        drivers = [s for s in info.services.values() if s.is_driver]
        self.assertGreater(len(drivers), 100)
        ips = [i.ip_address for i in info.interfaces.values() if i.ip_address]
        self.assertIn("192.168.79.138", ips)
        self.assertEqual(info.shares[0].name, "SysinternalsSuite")
        self.assertTrue(info.shares[0].path.endswith("SysinternalsSuite"))
        self.assertGreaterEqual(len(info.shimcache), 100)
        self.assertTrue(info.shimcache[0].path.startswith("C:\\"))
        self.assertGreaterEqual(len(info.bam), 30)
        self.assertGreaterEqual(len(info.usb), 8)
        self.assertTrue(any("DosDevices\\C:" in m for m in info.mounted))

    def test_security_info(self):
        hive = RegistryHive(REAL_SECURITY.read_bytes())
        info = SecurityInfo.from_keys(list(hive.walk()))
        self.assertIsNotNone(info)
        self.assertEqual(info.domain_name, "DESKTOP-S1QDA1J")
        self.assertTrue(info.domain_sid.endswith("-1629566591"))
        self.assertTrue(info.audit_categories[0].startswith("System:"))
        self.assertIn("DefaultPassword", info.secrets[("Policy", "Secrets", "DefaultPassword")].name)
        everyone = info.accounts[("Policy", "Accounts", "S-1-1-0")]
        self.assertEqual(everyone.privileges, ["SeChangeNotifyPrivilege"])
        self.assertTrue(all("empty" in slot for slot in info.cache_slots))

    def test_parser_semantic_object_types(self):
        objects = list(RegistryHiveExtractor().extract(REAL_SYSTEM, {}))
        types = {o.object_type for o in objects}
        for expected in ("computer", "windows_service", "driver",
                         "network_interface", "usb_device", "network_share",
                         "shimcache_entry", "bam_entry", "lsa_config",
                         "safeboot_group", "mounted_devices"):
            self.assertIn(expected, types)
        computer = next(o for o in objects if o.object_type == "computer")
        self.assertEqual(computer.attributes["hostname"].decoded,
                         ["DESKTOP-S1QDA1J"])

    def test_sam_user_binary_blobs_are_decoded(self):
        objects = list(RegistryHiveExtractor().extract(REAL_SAM, {}))
        user = next(o for o in objects
                    if o.dn.endswith("Users\\000001F7"))  # DefaultAccount
        f_lines = user.attributes["F"].decoded
        self.assertTrue(any(str(line).startswith("Last logon:")
                            for line in f_lines))
        self.assertTrue(any(str(line).startswith("Account flags:")
                            for line in f_lines))
        v_lines = user.attributes["V"].decoded
        self.assertIn("Account name: DefaultAccount", v_lines)
        self.assertTrue(any("Comment:" in str(line) for line in v_lines))
        sc_lines = user.attributes["SupplementalCredentials"].decoded
        self.assertTrue(any("Protected blob:" in str(line)
                            for line in sc_lines))

    def test_rxact_values_are_described(self):
        for path in (REAL_SAM, REAL_SECURITY):
            objects = list(RegistryHiveExtractor().extract(path, {}))
            rxact = next(o for o in objects if o.dn.endswith("\\RXACT"))
            lines = rxact.attributes["@"].decoded
            self.assertIn("Windows registry transaction (RXACT) metadata",
                          lines)
            self.assertTrue(any("Raw fields:" in str(line)
                                for line in lines))
            self.assertEqual(rxact.attributes["readability"].decoded,
                             ["Readable"])

    def test_sam_group_c_blob_is_decoded(self):
        objects = list(RegistryHiveExtractor().extract(REAL_SAM, {}))
        group = next(o for o in objects
                     if o.dn.endswith("Aliases\\00000239"))
        self.assertEqual(group.object_type, "local_group")
        lines = group.attributes["C"].decoded
        self.assertIn("Group: Cryptographic Operators", lines)
        self.assertTrue(any("Comment:" in str(line) for line in lines))
        self.assertTrue(any("Members:" in str(line) for line in lines))

    def test_parser_lsa_secret_contents_suppressed(self):
        objects = list(RegistryHiveExtractor().extract(REAL_SECURITY, {}))
        secret = next(o for o in objects if o.object_type == "lsa_secret"
                      and o.attributes["secretName"].decoded == ["DPAPI_SYSTEM"])
        self.assertEqual(secret.attributes["storedValues"].decoded,
                         [["CurrVal (124 bytes)", "OldVal (124 bytes)"]])
        currval = next(o for o in objects
                       if o.dn.endswith("DPAPI_SYSTEM\\CurrVal"))
        self.assertIn("sizeBytes", currval.attributes)
        self.assertNotIn("@", currval.attributes)


if __name__ == "__main__":
    unittest.main()

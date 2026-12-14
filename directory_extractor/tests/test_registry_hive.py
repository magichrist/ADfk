import io
import os
import struct
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from directory_extractor.cli import main
from directory_extractor.core.detection import detect_source
from directory_extractor.decoders.registry_hive import (
    BIG_DATA_THRESHOLD,
    HiveError,
    RegistryHive,
)
from directory_extractor.parsers.registry_hive import RegistryHiveExtractor

REPO_ROOT = Path(__file__).resolve().parents[2]
REAL_SAM = REPO_ROOT / "File" / "SAM-Files" / "sam"
REAL_SYSTEM = REPO_ROOT / "File" / "SAM-Files" / "system"
REAL_SECURITY = REPO_ROOT / "File" / "SAM-Files" / "security"

FILETIME_2023 = 133303645911235350


class HiveBuilder:
    """Build a minimal real `regf` hive in memory for parser tests."""

    def __init__(self):
        self.buf = bytearray(0x1020)  # header block + first hbin header
        self.next_rel = 0x20

    def alloc(self, payload: bytes) -> int:
        rel = self.next_rel
        total = (4 + len(payload) + 7) & ~7
        end = 0x1000 + rel + total
        if len(self.buf) < end:
            self.buf.extend(b"\x00" * (end - len(self.buf)))
        abs_off = 0x1000 + rel
        struct.pack_into("<i", self.buf, abs_off, -total)
        self.buf[abs_off + 4:abs_off + 4 + len(payload)] = payload
        self.next_rel = rel + total
        return rel

    def patch(self, rel: int, payload_off: int, data: bytes) -> None:
        abs_off = 0x1000 + rel + 4 + payload_off
        self.buf[abs_off:abs_off + len(data)] = data

    def _name_bytes(self, name: str, compressed: bool) -> bytes:
        return name.encode("ascii") if compressed else name.encode("utf-16le")

    def _value(self, name: str, reg_type: int, data: bytes) -> int:
        compressed = all(ord(c) < 128 for c in name)
        name_bytes = self._name_bytes(name, compressed)
        meta_len = len(data)
        if meta_len <= 4:
            stored_len = meta_len | 0x80000000
            stored_off = struct.unpack("<I", data.ljust(4, b"\x00"))[0]
            data_rel = stored_off
        elif meta_len > BIG_DATA_THRESHOLD:
            stored_len = meta_len
            chunks = []
            for pos in range(0, meta_len, BIG_DATA_THRESHOLD):
                chunks.append(self.alloc(data[pos:pos + BIG_DATA_THRESHOLD]))
            list_rel = self.alloc(b"".join(struct.pack("<I", c) for c in chunks))
            payload = b"db" + struct.pack("<H", len(chunks)) + struct.pack("<I", list_rel)
            data_rel = self.alloc(payload)
        else:
            stored_len = meta_len
            data_rel = self.alloc(data)
        payload = (
            b"vk"
            + struct.pack("<H", len(name_bytes))
            + struct.pack("<I", stored_len)
            + struct.pack("<I", data_rel)
            + struct.pack("<I", reg_type)
            + struct.pack("<H", 1 if compressed else 0)
            + struct.pack("<H", 0)
            + name_bytes
        )
        return self.alloc(payload)

    def build_key(self, node: dict, parent_rel: int = 0xFFFFFFFF) -> int:
        name = node["name"]
        compressed = node.get("compressed", all(ord(c) < 128 for c in name))
        name_bytes = self._name_bytes(name, compressed)
        # Allocate the nk first, patch links once children/values exist.
        rel = self.alloc(b"\x00" * (76 + len(name_bytes)))
        self.patch(rel, 0x00, b"nk")
        self.patch(rel, 0x02, struct.pack("<H", 0x20 if compressed else 0x00))
        self.patch(rel, 0x04, struct.pack("<Q", node.get("timestamp", 0)))
        self.patch(rel, 0x10, struct.pack("<I", parent_rel))
        self.patch(rel, 0x34, struct.pack("<I", 0xFFFFFFFF))  # sk: none
        self.patch(rel, 0x48, struct.pack("<H", len(name_bytes)))
        self.patch(rel, 0x4A, struct.pack("<H", 0))
        self.patch(rel, 0x4C, name_bytes)

        value_rels = [self._value(n, t, d) for n, t, d in node.get("values", [])]
        if value_rels:
            list_rel = self.alloc(
                b"".join(struct.pack("<I", r) for r in value_rels))
            self.patch(rel, 0x24, struct.pack("<I", len(value_rels)))
            self.patch(rel, 0x28, struct.pack("<I", list_rel))
        else:
            self.patch(rel, 0x24, struct.pack("<I", 0))
            self.patch(rel, 0x28, struct.pack("<I", 0xFFFFFFFF))

        child_rels = []
        for child in node.get("children", []):
            child_rels.append((child["name"],
                               self.build_key(child, parent_rel=rel)))
        if child_rels:
            if node.get("ri"):
                group_rels = []
                for pos in range(0, len(child_rels), 2):
                    group = child_rels[pos:pos + 2]
                    group_rels.append(self.alloc(
                        b"lh" + struct.pack("<H", len(group)) + b"".join(
                            struct.pack("<I", r)
                            + g[0].upper().encode("ascii", "replace")[:4].ljust(4, b"\x00")
                            for g, r in group)))
                list_rel = self.alloc(
                    b"ri" + struct.pack("<H", len(group_rels))
                    + b"".join(struct.pack("<I", r) for r in group_rels))
            else:
                list_rel = self.alloc(
                    b"lh" + struct.pack("<H", len(child_rels)) + b"".join(
                        struct.pack("<I", r)
                        + n.upper().encode("ascii", "replace")[:4].ljust(4, b"\x00")
                        for n, r in child_rels))
            self.patch(rel, 0x14, struct.pack("<I", len(child_rels)))
            self.patch(rel, 0x1C, struct.pack("<I", list_rel))
        else:
            self.patch(rel, 0x14, struct.pack("<I", 0))
            self.patch(rel, 0x1C, struct.pack("<I", 0xFFFFFFFF))
        return rel

    def finish(self, root_rel: int) -> bytes:
        buf = self.buf
        buf[0:4] = b"regf"
        struct.pack_into("<I", buf, 0x04, 7)   # sequence 1
        struct.pack_into("<I", buf, 0x08, 7)   # sequence 2
        struct.pack_into("<I", buf, 0x14, 1)   # major
        struct.pack_into("<I", buf, 0x18, 5)   # minor
        struct.pack_into("<I", buf, 0x1C, 0)   # type
        struct.pack_into("<I", buf, 0x20, 1)   # format
        struct.pack_into("<I", buf, 0x24, root_rel)
        hbin_size = len(buf) - 0x1000
        struct.pack_into("<I", buf, 0x28, hbin_size)
        buf[0x1000:0x1004] = b"hbin"
        struct.pack_into("<I", buf, 0x1004, 0)
        struct.pack_into("<I", buf, 0x1008, hbin_size)
        return bytes(buf)


def sample_hive() -> bytes:
    big = bytes(i % 256 for i in range(BIG_DATA_THRESHOLD + 5000))
    builder = HiveBuilder()
    root = builder.build_key({
        "name": "ROOT", "timestamp": FILETIME_2023,
        "children": [{
            "name": "SAM", "timestamp": FILETIME_2023, "ri": True,
            "values": [
                ("", 1, "default-text".encode("utf-16le")),
                ("Num", 4, struct.pack("<I", 0x2A)),
                ("Big", 3, big),
            ],
            "children": [
                {"name": "Café", "compressed": False,
                 "values": [("Txt", 1, "héllo".encode("utf-16le"))]},
                {"name": "Multi",
                 "values": [("List", 7, "a\x00b\x00".encode("utf-16le"))]},
                {"name": "Bin",
                 "values": [("Raw", 3, b"\x01\x02\x03\x04\x05")]},
            ],
        }],
    })
    return builder.finish(root)


class TestRegistryHiveDecoding(unittest.TestCase):
    def test_detection_by_magic_not_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "random-name.txt"
            path.write_bytes(sample_hive())
            self.assertEqual(detect_source(path).format_id, "registry_hive")

    def test_walk_paths_and_values(self):
        hive = RegistryHive(sample_hive())
        keys = {k.path: k for k in hive.walk()}
        self.assertIn((), keys)  # root
        sam = keys[("SAM",)]
        values = {v.name: v for v in sam.values}
        self.assertEqual(values[""].data.decode("utf-16le"), "default-text")
        self.assertEqual(values["Num"].data, struct.pack("<I", 42))
        self.assertEqual(len(values["Big"].data), BIG_DATA_THRESHOLD + 5000)
        self.assertEqual(values["Big"].data[16344:16349], bytes([16344 % 256])
                         + bytes((16344 + i) % 256 for i in range(1, 5)))
        cafe = keys[("SAM", "Café")]
        self.assertEqual(cafe.values[0].data.decode("utf-16le"), "héllo")
        bin_key = keys[("SAM", "Bin")]
        self.assertEqual(bin_key.values[0].data, b"\x01\x02\x03\x04\x05")

    def test_truncated_header_rejected(self):
        with self.assertRaises(HiveError):
            RegistryHive(b"regf" + b"\x00" * 10)
        extractor = RegistryHiveExtractor()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad"
            path.write_bytes(b"regf" + b"\x00" * 10)
            issues = extractor.validate(path)
            self.assertEqual(issues[0].severity, "error")

    def test_corrupt_subkey_list_warns_not_crashes(self):
        data = bytearray(sample_hive())
        # Corrupt the first lh list signature the walker will meet.
        idx = data.find(b"lh", 0x1000)
        data[idx:idx + 2] = b"xx"
        hive = RegistryHive(bytes(data))
        keys = list(hive.walk())
        self.assertTrue(any("unknown subkey list" in w for w in hive.warnings))
        self.assertGreaterEqual(len(keys), 1)  # root still yielded

    def test_extractor_objects(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sam"
            path.write_bytes(sample_hive())
            objects = list(RegistryHiveExtractor().extract(path, {}))
            by_dn = {o.dn: o for o in objects}
            self.assertIn("sam", by_dn)
            sam_obj = by_dn["sam\\SAM"]
            self.assertEqual(sam_obj.object_type, "registry_key")
            self.assertEqual(sam_obj.attributes["@"].decoded, ["default-text"])
            self.assertEqual(sam_obj.attributes["Num"].decoded, [42])
            self.assertTrue(sam_obj.attributes["last_write_time"]
                            .decoded[0].startswith("2023-06-04"))
            cafe = by_dn["sam\\SAM\\Café"]
            self.assertEqual(cafe.attributes["Txt"].decoded, ["héllo"])
            multi = by_dn["sam\\SAM\\Multi"]
            self.assertEqual(multi.attributes["List"].decoded, [["a", "b"]])
            # Readable/Malformed split for generic registry keys:
            # container and text/number/list values are Readable,
            # binary-only junk is Malformed.
            self.assertEqual(by_dn["sam"].attributes["readability"].decoded,
                             ["Readable"])
            self.assertEqual(sam_obj.attributes["readability"].decoded,
                             ["Readable"])
            self.assertEqual(multi.attributes["readability"].decoded,
                             ["Readable"])
            bin_obj = by_dn["sam\\SAM\\Bin"]
            self.assertEqual(bin_obj.attributes["readability"].decoded,
                             ["Malformed"])


@unittest.skipUnless(REAL_SAM.is_file() and REAL_SYSTEM.is_file()
                     and REAL_SECURITY.is_file(),
                     "real SAM/SYSTEM/SECURITY samples not present")
class TestRealHives(unittest.TestCase):
    def test_real_hives_walk(self):
        for path, minimum in ((REAL_SAM, 89), (REAL_SECURITY, 100),
                              (REAL_SYSTEM, 30000)):
            hive = RegistryHive(path.read_bytes())
            keys = list(hive.walk())
            self.assertGreaterEqual(len(keys), minimum, path.name)
            self.assertEqual(hive.warnings, [], path.name)

    def test_real_sam_user_names(self):
        objects = list(RegistryHiveExtractor().extract(REAL_SAM, {}))
        dns = {o.dn for o in objects}
        self.assertIn("sam\\SAM\\Domains\\Account\\Users\\Names\\Administrator", dns)
        self.assertIn("sam\\SAM\\Domains\\Account\\Users\\000001F4", dns)

    def test_real_sam_hashes_decrypted_with_system_sibling(self):
        from directory_extractor.decoders.sam import (
            EMPTY_NT_HASH,
            SamDatabase,
            bootkey_from_system_hive,
        )
        bootkey = bootkey_from_system_hive(
            RegistryHive(REAL_SYSTEM.read_bytes()))
        self.assertEqual(bootkey.hex(), "ba4178b7d0fb044c3446658c6f9ea54d")
        db = SamDatabase.open(RegistryHive(REAL_SAM.read_bytes()), bootkey)
        by_name = {u.username: u for u in db.users.values()}
        self.assertEqual(by_name["pentest"].nt_hash,
                         "cdb20eeaaad6d3c6e97f5e970c11a0b2")
        self.assertTrue(by_name["pentest"].sid.endswith("-1001"))
        self.assertTrue(by_name["Administrator"].is_administrator)
        self.assertEqual(by_name["Guest"].nt_hash, EMPTY_NT_HASH)

    def test_real_sam_alone_autodetects_system_sibling(self):
        objects = RegistryHiveExtractor().extract(REAL_SAM, {})
        by_dn = {o.dn: o for o in objects}
        pentest = by_dn["sam\\SAM\\Domains\\Account\\Users\\000003E9"]
        self.assertEqual(pentest.object_type, "local_user")
        self.assertEqual(pentest.attributes["ntHash"].decoded,
                         ["cdb20eeaaad6d3c6e97f5e970c11a0b2"])

    def test_real_sam_shadow_line_in_terminal_dump(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([str(REAL_SAM), str(REAL_SECURITY), "--nr"])
        self.assertEqual(code, 0, err.getvalue())
        text = out.getvalue()
        self.assertIn(
            "pentest:1001:aad3b435b51404eeaad3b435b51404ee:"
            "cdb20eeaaad6d3c6e97f5e970c11a0b2:::", text)
        self.assertLess(text.index("=== sam"), text.index("=== security"))


class TestHiveCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.sam = self.base / "sam"
        self.sam.write_bytes(sample_hive())
        self.security = self.base / "security"
        self.security.write_bytes(sample_hive())
        self._cwd = os.getcwd()
        self.addCleanup(os.chdir, self._cwd)
        os.chdir(self.base)

    def run_main(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_single_file_no_report_writes_nothing(self):
        code, out, _ = self.run_main(["sam", "--nr"])
        self.assertEqual(code, 0)
        self.assertIn("=== sam (registry_hive) ===", out)
        self.assertIn("sam\\SAM", out)
        self.assertIn('"Num"=dword:0000002a', out)
        self.assertEqual(sorted(p.name for p in self.base.iterdir()),
                         ["sam", "security"])

    def test_multi_file_no_report_in_given_order(self):
        code, out, _ = self.run_main(
            ["./sam", "./security", "--nr"])
        self.assertEqual(code, 0)
        self.assertLess(out.index("=== sam"), out.index("=== security"))

    def test_explicit_hive_type_and_subcommand_multi(self):
        code, out, _ = self.run_main(["hive", "sam", "security", "--nr"])
        self.assertEqual(code, 0)
        self.assertIn("=== security", out)
        code, out, _ = self.run_main(
            ["extract", "registry_hive", "sam", "security", "--nr"])
        self.assertEqual(code, 0)
        self.assertIn("=== sam", out)

    def test_flags_may_sit_between_files(self):
        code, out, err = self.run_main(
            ["sam", "--format", "json", "security", "--nr"])
        self.assertEqual(code, 0, err)
        self.assertIn("=== sam", out)
        self.assertIn("=== security", out)

    def test_subcommand_flags_may_sit_between_files(self):
        code, out, err = self.run_main(
            ["extract", "registry_hive", "sam", "--format", "json",
             "security", "--nr"])
        self.assertEqual(code, 0, err)
        self.assertIn("=== security", out)

    def test_no_report_rejects_output_flag(self):
        code, _, err = self.run_main(
            ["sam", "--nr", "--output", str(self.base / "out")])
        self.assertEqual(code, 2)
        self.assertIn("--output", err)
        self.assertFalse((self.base / "out").exists())

    def test_multi_file_normal_mode_one_collection(self):
        outdir = self.base / "combined"
        code, _, err = self.run_main(["sam", "security", str(outdir)])
        self.assertEqual(code, 0, err)
        lines = (outdir / "collection.jsonl").read_text().splitlines()
        self.assertGreater(len(lines), 1)
        self.assertTrue((outdir / "report.html").is_file())

    def test_visual_tree_separates_files_and_counts_subtree(self):
        outdir = self.base / "combined"
        code, _, err = self.run_main(["sam", "security", str(outdir)])
        self.assertEqual(code, 0, err)
        html = (outdir / "report.html").read_text(encoding="utf-8")
        # Per-file visual roots in multi-file collections.
        self.assertIn("treeFileRoots", html)
        self.assertIn(".tk-file", html)
        self.assertIn("fileroot", html)
        self.assertIn('kind:"file"', html)
        # Badge counts the whole subtree, not just one level in.
        self.assertIn("object(s) inside", html)
        self.assertNotIn("one level inside", html)
        self.assertNotIn("one level in", html)
        # Generic registry keys split Readable vs Malformed.
        self.assertIn("cat:registry-", html)
        self.assertIn('"Malformed"', html)
        self.assertIn('"Readable"', html)

    def test_directory_no_report_expands_files(self):
        code, out, _ = self.run_main([str(self.base), "--nr"])
        self.assertEqual(code, 0)
        self.assertIn("=== sam", out)
        self.assertIn("=== security", out)


if __name__ == "__main__":
    unittest.main()

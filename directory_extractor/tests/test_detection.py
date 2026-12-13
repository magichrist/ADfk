import tempfile
import unittest
from pathlib import Path

from directory_extractor.core.detection import detect_source

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REPO_ROOT = Path(__file__).resolve().parents[3]
REAL_DISCOVERY = (
    REPO_ROOT / "AD" / "File" / "evtx-real"
    / "dicovery_4661_net_group_domain_admins_target.evtx"
)


class TestDetection(unittest.TestCase):
    def test_ad_explorer_signature_not_extension(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "random-name.txt"
            path.write_bytes(b"win-ad-ob\x00\x01\x00\x01\x00" + b"\x00" * 100)
            result = detect_source(path)
        self.assertEqual(result.format_id, "adexplorer_snapshot")
        self.assertEqual(result.confidence, 1.0)

    def test_ldif_by_structure(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "no-extension"
            path.write_text("dn: CN=A,DC=x\nobjectClass: top\n\n", encoding="utf-8")
            result = detect_source(path)
        self.assertEqual(result.format_id, "ldif")

    def test_html_fixture_detected_as_html_page(self):
        result = detect_source(FIXTURES / "page.html")
        self.assertEqual(result.format_id, "html_page")
        self.assertEqual(result.confidence, 1.0)

    def test_html_named_evtx_still_html_page(self):
        # Signature beats extension: an HTML page saved as .evtx is never evtx.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "misdownload.evtx"
            path.write_bytes((FIXTURES / "page.html").read_bytes())
            result = detect_source(path)
        self.assertEqual(result.format_id, "html_page")
        self.assertEqual(result.confidence, 1.0)

    def test_evtx_magic_detected_regardless_of_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "random-name.txt"
            path.write_bytes(b"ElfFile\x00" + b"\x00" * 4096)
            result = detect_source(path)
        self.assertEqual(result.format_id, "evtx")
        self.assertEqual(result.confidence, 1.0)

    @unittest.skipUnless(REAL_DISCOVERY.is_file(), "real EVTX sample not downloaded")
    def test_real_evtx_detected(self):
        result = detect_source(REAL_DISCOVERY)
        self.assertEqual(result.format_id, "evtx")
        self.assertEqual(result.confidence, 1.0)

    def test_sysvol_directory_detected(self):
        guid = "{11111111-2222-3333-4444-555555555555}"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "sysvol"
            policy = root / "Policies" / guid
            policy.mkdir(parents=True)
            (policy / "GPT.INI").write_text("[General]\nVersion=7\n", encoding="utf-8")
            result = detect_source(root)
            self.assertEqual(result.format_id, "sysvol")
            self.assertEqual(result.confidence, 0.95)
            # The Policies directory itself is also a SYSVOL/GPO root.
            result = detect_source(root / "Policies")
            self.assertEqual(result.format_id, "sysvol")
            self.assertEqual(result.confidence, 0.95)

    def test_unknown_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mystery.dat"
            path.write_bytes(bytes(range(256)) * 4)
            result = detect_source(path)
        self.assertEqual(result.format_id, "unknown")
        self.assertEqual(result.confidence, 0.0)


if __name__ == "__main__":
    unittest.main()

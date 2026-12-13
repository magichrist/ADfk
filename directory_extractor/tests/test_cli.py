import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from directory_extractor.cli import _evtx_invocation, _parser, main

FIXTURE = Path(__file__).parent / "fixtures" / "folded.ldif"
ZONE_FIXTURE = Path(__file__).parent / "fixtures" / "example.zone"


class TestCli(unittest.TestCase):
    def test_extract_ldif_to_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            code = main(["extract", "ldif", str(FIXTURE), "--format", "json", "--output", str(out)])
            self.assertEqual(code, 0)
            report = json.loads((out / "collection.json").read_text())
            self.assertEqual(report["stats"]["objects_extracted"], 1)
            self.assertEqual(report["objects"][0]["dn"],
                             "CN=Bob,OU=IT,DC=example,DC=com")

    def test_explicit_parser_mismatch_is_corrected(self):
        # Explicit parser used to bypass detection and silently emit an empty
        # report with parsing_failures=1 when the type didn't match the file.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            err = io.StringIO()
            with redirect_stderr(err):
                code = main(["extract", "adexplorer_snapshot", str(ZONE_FIXTURE),
                             "--format", "json", "--output", str(out)])
            self.assertEqual(code, 0)
            self.assertIn("does not match", err.getvalue())
            report = json.loads((out / "collection.json").read_text())
            self.assertEqual(report["stats"]["parsing_failures"], 0)
            self.assertGreater(len(report["dns_records"]), 0)

    def test_evtx_invocation_substitutes_real_sibling_for_html_misdownload(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real = base / "evtx-real" / "sample.evtx"
            real.parent.mkdir()
            real.write_bytes(b"ElfFile\x00" + b"\x00" * 64)
            mis = base / "sample.evtx"
            mis.write_bytes(b"<!DOCTYPE html><html></html>")
            gone_real = base / "evtx-real" / "gone.evtx"
            gone_real.write_bytes(b"ElfFile\x00" + b"\x00" * 64)
            err = io.StringIO()
            with redirect_stderr(err):
                call = _evtx_invocation([str(mis), "out"])
                missing = _evtx_invocation([str(base / "gone.evtx"), "out"])
            self.assertEqual(call, (str(real), "out", []))
            self.assertEqual(missing, (str(gone_real), "out", []))
            self.assertIn("real EVTX", err.getvalue())

    def test_inspect_does_not_modify_source(self):
        before = hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
        code = main(["inspect", str(FIXTURE)])
        self.assertEqual(code, 0)
        self.assertEqual(hashlib.sha256(FIXTURE.read_bytes()).hexdigest(), before)

    def test_csv_format_rejected_when_dns_records_present(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                code = main(["extract", "dns_zone", str(ZONE_FIXTURE),
                             "--format", "csv", "--output", str(out)])
            self.assertEqual(code, 2)
            self.assertIn("csv", stderr.getvalue().lower())
            self.assertFalse((out / "collection.csv").exists())

    def test_extract_help_documents_noop_flags(self):
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            with self.assertRaises(SystemExit):
                _parser().parse_args(["extract", "--help"])
        help_text = stdout.getvalue().lower()
        self.assertIn("no-op", help_text)
        self.assertIn("--validation", help_text)
        self.assertIn("--stream", help_text)

    def test_collect_ldap_rejects_password_argument(self):
        code = main(["collect", "ldap", "--uri", "ldap://dc01.example.com",
                     "--password", "secret"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()

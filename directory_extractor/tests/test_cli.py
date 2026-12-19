import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from directory_extractor.cli import (
    HAYABUSA_RELEASES_URL,
    _evtx_invocation,
    _find_bundled_hayabusa,
    _hayabusa_missing_message,
    _parser,
    main,
)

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
        with redirect_stdout(stdout), self.assertRaises(SystemExit):
            _parser().parse_args(["extract", "--help"])
        help_text = stdout.getvalue().lower()
        self.assertIn("no-op", help_text)
        self.assertIn("--validation", help_text)
        self.assertIn("--stream", help_text)

    def test_find_bundled_hayabusa_accepts_versioned_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertIsNone(_find_bundled_hayabusa(root))
            versioned = root / "hayabusa-4.5.2-mac-aarch64"
            versioned.mkdir()
            self.assertIsNone(_find_bundled_hayabusa(root))
            (versioned / "hayabusa").write_bytes(b"")
            self.assertEqual(_find_bundled_hayabusa(root), versioned)
            canonical = root / "hayabusa-4"
            canonical.mkdir()
            (canonical / "hayabusa").write_bytes(b"")
            self.assertEqual(_find_bundled_hayabusa(root), canonical)

    def test_find_bundled_hayabusa_accepts_plain_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertIsNone(_find_bundled_hayabusa(root))
            plain = root / "hayabusa"
            plain.mkdir()
            # The right name alone is not enough - the binary must be present.
            self.assertIsNone(_find_bundled_hayabusa(root))
            (plain / "hayabusa").write_bytes(b"")
            self.assertEqual(_find_bundled_hayabusa(root), plain)
            # The canonical name still takes priority when both exist.
            canonical = root / "hayabusa-4"
            canonical.mkdir()
            (canonical / "hayabusa").write_bytes(b"")
            self.assertEqual(_find_bundled_hayabusa(root), canonical)

    def test_hayabusa_missing_message_instructs_download(self):
        message = _hayabusa_missing_message(Path("/repo"))
        self.assertIn(HAYABUSA_RELEASES_URL, message)
        self.assertIn("hayabusa/", message)
        self.assertIn("hayabusa-4", message)
        self.assertIn("config/", message)
        self.assertIn("rules/", message)
        self.assertIn("Unzip", message)
        self.assertIn("Re-run the same command", message)
        self.assertIn("Nothing was parsed", message)

    def test_evtx_run_without_hayabusa_prints_setup_and_parses_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            evtx = base / "sample.evtx"
            evtx.write_bytes(b"ElfFile\x00" + b"\x00" * 64)
            out = base / "out"
            err = io.StringIO()
            with patch("directory_extractor.cli._find_bundled_hayabusa",
                       return_value=None), \
                    patch("directory_extractor.cli.shutil.which",
                          return_value=None), \
                    redirect_stderr(err):
                code = main(["evtx", str(evtx), str(out)])
            self.assertEqual(code, 2)
            text = err.getvalue()
            self.assertIn(HAYABUSA_RELEASES_URL, text)
            self.assertIn("hayabusa/", text)
            self.assertIn("hayabusa-4", text)
            self.assertIn("config/", text)
            self.assertIn("rules/", text)
            self.assertIn("Nothing was parsed", text)
            self.assertNotIn("Traceback", text)
            self.assertFalse(out.exists())

    def test_hayabusa_handler_without_hayabusa_prints_setup(self):
        handler = Path(__file__).resolve().parents[2] / "hayabusa-handler.py"
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            evtx = base / "sample.evtx"
            evtx.write_bytes(b"ElfFile\x00" + b"\x00" * 64)
            empty_bin = base / "empty-bin"
            empty_bin.mkdir()
            env = dict(os.environ, PATH=str(empty_bin))
            proc = subprocess.run(
                [sys.executable, str(handler), str(evtx)],
                cwd=str(base), env=env, capture_output=True, text=True,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 2, proc.stdout + proc.stderr)
            self.assertIn(HAYABUSA_RELEASES_URL, proc.stderr)
            self.assertIn("Unzip", proc.stderr)
            self.assertIn("config/", proc.stderr)
            self.assertIn("rules/", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)
            self.assertFalse((base / "report").exists())

    def test_collect_ldap_rejects_password_argument(self):
        code = main(["collect", "ldap", "--uri", "ldap://dc01.example.com",
                     "--password", "secret"])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()

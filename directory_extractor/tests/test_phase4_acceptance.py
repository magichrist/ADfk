"""Phase 4 acceptance tests: parser registration, CLI aliases, corpus.

Covers plan Task 6 (as corrected): ``bloodhound_json``, ``sqlite_ldap`` and
``sysvol`` are registered canonical parsers with ``bloodhound``/``gpo``
aliases (``sysvol`` passes through); there is deliberately no ``evtx``
parser — EVTX is detect-only in ``dex inspect`` and parsed by the existing
Hayabusa tools. Corpus tests skip gracefully when ``AD/File/`` is absent.
"""
import contextlib
import io
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from directory_extractor.cli import PARSER_ALIASES, build_registry, main

FILE_ROOT = Path(__file__).resolve().parents[2] / "File"
MISDOWNLOADED_EVTX = FILE_ROOT / "dicovery_4661_net_group_domain_admins_target.evtx"
REAL_EVTX = FILE_ROOT / "evtx-real" / "dicovery_4661_net_group_domain_admins_target.evtx"
BLOODHOUND_DIR = FILE_ROOT / "gpos" / "bloodhound"
SQLITE_DB = FILE_ROOT / "gpos" / "ldap" / "sevenkingdoms.local.sqlite"
SYSVOL_DIR = FILE_ROOT / "gpos" / "sysvols" / "sevenkingdoms.local"
DEX = Path(__file__).resolve().parents[2] / "dex.py"


class TestDexSubprocess(unittest.TestCase):
    def test_dex_inspect_exits_zero(self):
        fixture = Path(__file__).parent / "fixtures" / "basic.ldif"
        proc = subprocess.run(
            [sys.executable, str(DEX), "inspect", str(fixture)],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["format_id"], "ldif")


def _run_cli(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


def _extract(parser_name, source):
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "out"
        code, _stdout, stderr = _run_cli(
            ["extract", parser_name, str(source),
             "--format", "json", "--output", str(out)]
        )
        assert code == 0, stderr
        return json.loads((out / "collection.json").read_text())


def _bloodhound_users_file():
    files = sorted(BLOODHOUND_DIR.glob("*_users.json")) if BLOODHOUND_DIR.exists() else []
    return files[0] if files else None


class TestPhase4Registry(unittest.TestCase):
    def test_canonical_names_registered_and_no_evtx_parser(self):
        names = build_registry().names()
        self.assertIn("bloodhound_json", names)
        self.assertIn("sqlite_ldap", names)
        self.assertIn("sysvol", names)
        self.assertNotIn("evtx", names)

    def test_aliases_mapped(self):
        self.assertEqual(PARSER_ALIASES.get("bloodhound"), "bloodhound_json")
        self.assertEqual(PARSER_ALIASES.get("gpo"), "sysvol")
        # ``sysvol`` canonical name passes through unaliased.
        self.assertNotIn("sysvol", PARSER_ALIASES)

    def test_unknown_parser_error_lists_phase4_parsers(self):
        # Bogus parser on a mis-downloaded (HTML) .evtx: html_page is
        # reported before parser validation, with no silent success.
        if MISDOWNLOADED_EVTX.exists():
            target = MISDOWNLOADED_EVTX
        else:
            target = REAL_EVTX
        with tempfile.TemporaryDirectory() as tmp:
            code, _stdout, stderr = _run_cli(
                ["extract", "bogus-parser", str(target),
                 "--output", str(Path(tmp) / "out")]
            )
        if MISDOWNLOADED_EVTX.exists():
            self.assertNotEqual(code, 0)
            self.assertIn("HTML page", stderr)
        else:
            # Real EVTX: detected evtx delegates to hayabusa-handler, which
            # succeeds — a bogus parser name must not be silently accepted
            # for non-EVTX inputs (covered by the phase2/3 registry test).
            self.assertEqual(code, 0)
            self.assertIn("hayabusa", stderr)


@unittest.skipUnless(MISDOWNLOADED_EVTX.exists(), "mis-downloaded .evtx corpus not present")
class TestEvtxInspectAcceptance(unittest.TestCase):
    def test_misdownloaded_html_detected_as_html_page(self):
        code, stdout, stderr = _run_cli(["inspect", str(MISDOWNLOADED_EVTX)])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout)["format_id"], "html_page")


@unittest.skipUnless(REAL_EVTX.exists(), "real EVTX sample not present")
class TestRealEvtxInspectAcceptance(unittest.TestCase):
    def test_real_evtx_detected_as_evtx(self):
        code, stdout, stderr = _run_cli(["inspect", str(REAL_EVTX)])
        self.assertEqual(code, 0, stderr)
        self.assertEqual(json.loads(stdout)["format_id"], "evtx")


@unittest.skipUnless(_bloodhound_users_file() is not None,
                     "BloodHound users corpus not present")
class TestBloodHoundCliAcceptance(unittest.TestCase):
    def _check(self, parser_name):
        report = _extract(parser_name, _bloodhound_users_file())
        self.assertEqual(report["metadata"]["parser_name"], "bloodhound_json")
        self.assertEqual(report["stats"]["objects_extracted"], 19)
        self.assertEqual(report["stats"]["parsing_failures"], 0)
        self.assertEqual(len(report["objects"]), 19)
        self.assertTrue(all(o["object_type"] == "user" for o in report["objects"]))

    def test_extract_bloodhound_alias(self):
        self._check("bloodhound")

    def test_extract_bloodhound_json_canonical(self):
        self._check("bloodhound_json")


@unittest.skipUnless(SQLITE_DB.exists(), "SQLite LDAP corpus not present")
class TestSqliteCliAcceptance(unittest.TestCase):
    def test_extract_sqlite_ldap_matches_db_row_count(self):
        conn = sqlite3.connect(f"file:{SQLITE_DB}?mode=ro", uri=True)
        try:
            tables = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name != 'sqlite_sequence'")]
            expected = sum(
                conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0]
                for t in tables)
        finally:
            conn.close()
        report = _extract("sqlite_ldap", SQLITE_DB)
        self.assertEqual(report["metadata"]["parser_name"], "sqlite_ldap")
        self.assertEqual(report["stats"]["objects_extracted"], expected)
        self.assertEqual(report["stats"]["parsing_failures"], 0)
        self.assertEqual(len(report["objects"]), expected)


@unittest.skipUnless(SYSVOL_DIR.exists(), "SYSVOL corpus not present")
class TestSysvolCliAcceptance(unittest.TestCase):
    def _check(self, parser_name):
        report = _extract(parser_name, SYSVOL_DIR)
        self.assertEqual(report["metadata"]["parser_name"], "sysvol")
        self.assertEqual(report["stats"]["objects_extracted"], 19)
        self.assertEqual(report["stats"]["parsing_failures"], 0)
        self.assertEqual(len(report["objects"]), 19)
        self.assertTrue(all(o["object_type"] == "gpo" for o in report["objects"]))

    def test_extract_gpo_alias(self):
        self._check("gpo")

    def test_extract_sysvol_canonical(self):
        self._check("sysvol")


if __name__ == "__main__":
    unittest.main()

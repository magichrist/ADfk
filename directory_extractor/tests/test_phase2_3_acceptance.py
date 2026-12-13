"""Phase 2+3 acceptance tests: registry, CLI aliases, and corpus fixtures.

Covers plan Task 6: canonical parser registration, ``adexplorer`` /
``dns-zone`` CLI aliases, unknown-parser errors listing available parsers,
the committed ``sample-users.ldif`` fixture, and guarded end-to-end CLI
extraction of the AD Explorer snapshot corpus file.
"""
import contextlib
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from directory_extractor.cli import build_registry, main
from directory_extractor.parsers.ad_explorer import AdExplorerExtractor
from directory_extractor.parsers.ldap.ldif import LdifExtractor

FIXTURES = Path(__file__).parent / "fixtures"
ZONE_FIXTURE = FIXTURES / "example.zone"
LDIF_FIXTURE = FIXTURES / "sample-users.ldif"
SNAPSHOT = Path(__file__).resolve().parents[2] / "File" / "Domain.dat"
DEX = Path(__file__).resolve().parents[2] / "dex.py"
EXPECTED_ARTIFACT_TIME = "2023-09-03T17:01:21.415+00:00"


def _run_cli(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class TestRegistryAcceptance(unittest.TestCase):
    def test_canonical_names_registered(self):
        names = build_registry().names()
        self.assertIn("adexplorer_snapshot", names)
        self.assertIn("dns_zone", names)
        self.assertIn("ldif", names)
        self.assertIn("live_ldap", names)

    def test_unknown_parser_error_lists_available(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _stdout, stderr = _run_cli(
                ["extract", "bogus-parser", str(ZONE_FIXTURE),
                 "--output", str(Path(tmp) / "out")]
            )
        self.assertNotEqual(code, 0)
        self.assertIn("bogus-parser", stderr)
        self.assertIn("available:", stderr)
        for name in ("adexplorer_snapshot", "dns_zone", "ldif", "live_ldap"):
            self.assertIn(name, stderr)


class TestDnsZoneCliAcceptance(unittest.TestCase):
    def _extract_zone(self, parser_name):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            code, stdout, stderr = _run_cli(
                ["extract", parser_name, str(ZONE_FIXTURE),
                 "--format", "json", "--output", str(out)]
            )
            self.assertEqual(code, 0, stderr)
            summary = json.loads(stdout)
            report = json.loads((out / "collection.json").read_text())
        return summary, report

    def test_extract_dns_zone_alias(self):
        summary, report = self._extract_zone("dns-zone")
        self.assertEqual(report["metadata"]["source_type"], "dns_zone")
        self.assertEqual(report["metadata"]["parser_name"], "dns_zone")
        self.assertEqual(report["stats"]["objects_extracted"], 0)
        self.assertEqual(report["stats"]["parsing_failures"], 0)
        self.assertEqual(summary["stats"]["parsing_failures"], 0)
        self.assertGreaterEqual(len(report["dns_records"]), 80)
        self.assertGreaterEqual(len({r["type"] for r in report["dns_records"]}), 10)

    def test_extract_dns_zone_canonical_name(self):
        _summary, report = self._extract_zone("dns_zone")
        self.assertGreaterEqual(len(report["dns_records"]), 80)

    def test_inspect_zone_fixture(self):
        code, stdout, stderr = _run_cli(["inspect", str(ZONE_FIXTURE)])
        self.assertEqual(code, 0, stderr)
        result = json.loads(stdout)
        self.assertEqual(result["format_id"], "dns_zone")
        self.assertTrue(result["sha256"])


class TestSampleUsersLdifAcceptance(unittest.TestCase):
    def test_inspect_sample_users_is_ldif(self):
        code, stdout, stderr = _run_cli(["inspect", str(LDIF_FIXTURE)])
        self.assertEqual(code, 0, stderr)
        result = json.loads(stdout)
        self.assertEqual(result["format_id"], "ldif")

    def test_sample_users_yields_at_least_ten_objects(self):
        objects = list(LdifExtractor().extract(LDIF_FIXTURE, {}))
        self.assertGreaterEqual(len(objects), 10)

    def test_extract_sample_users_via_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            code, _stdout, stderr = _run_cli(
                ["extract", "ldif", str(LDIF_FIXTURE),
                 "--format", "json", "--output", str(out)]
            )
            self.assertEqual(code, 0, stderr)
            report = json.loads((out / "collection.json").read_text())
        self.assertGreaterEqual(report["stats"]["objects_extracted"], 10)
        self.assertGreaterEqual(len(report["objects"]), 10)


class TestDexEntrypoint(unittest.TestCase):
    """Subprocess tests through the documented AD/dex.py entrypoint."""

    def test_dex_unknown_parser_exits_nonzero(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, str(DEX), "extract", "bogus-parser",
                 str(ZONE_FIXTURE), "--output", str(Path(tmp) / "out")],
                capture_output=True, text=True, timeout=60,
            )
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("bogus-parser", proc.stderr)

    def test_dex_inspect_success_exits_zero(self):
        proc = subprocess.run(
            [sys.executable, str(DEX), "inspect", str(LDIF_FIXTURE)],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["format_id"], "ldif")


@unittest.skipUnless(SNAPSHOT.exists(), "AD/File/Domain.dat not present")
class TestAdExplorerCliAcceptance(unittest.TestCase):
    def _extract_snapshot(self, parser_name):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            code, _stdout, stderr = _run_cli(
                ["extract", parser_name, str(SNAPSHOT),
                 "--format", "json", "--output", str(out)]
            )
            self.assertEqual(code, 0, stderr)
            report = json.loads((out / "collection.json").read_text())
        self.assertEqual(report["metadata"]["source_type"], "adexplorer_snapshot")
        self.assertEqual(report["metadata"]["parser_name"], "adexplorer_snapshot")
        self.assertEqual(
            report["metadata"]["source_sha256"],
            hashlib.sha256(SNAPSHOT.read_bytes()).hexdigest(),
        )
        self.assertEqual(report["stats"]["objects_discovered"], 3624)
        self.assertEqual(report["stats"]["objects_extracted"], 3624)
        self.assertEqual(report["stats"]["parsing_failures"], 0)
        self.assertEqual(len(report["objects"]), 3624)
        self.assertEqual(len(report["dns_records"]), 26)
        object_types = {obj["object_type"] for obj in report["objects"]}
        self.assertIn("schema_class", object_types)
        self.assertIn("schema_attribute", object_types)
        self.assertGreater(report["stats"]["unknown_attributes"], 0)
        self.assertEqual(
            report["objects"][0]["source"]["source_sha256"],
            report["metadata"]["source_sha256"],
        )
        # Pipeline must preserve the adapter's artifact_time (not drop it
        # when the CLI passes no --artifact-time/options value).
        self.assertEqual(report["metadata"]["artifact_time"],
                         EXPECTED_ARTIFACT_TIME)
        self.assertEqual(report["objects"][0]["source"]["artifact_time"],
                         EXPECTED_ARTIFACT_TIME)
        return report

    def test_extract_adexplorer_alias(self):
        self._extract_snapshot("adexplorer")

    def test_extract_adexplorer_canonical_name(self):
        self._extract_snapshot("adexplorer_snapshot")

    def test_adapter_objects_carry_artifact_time(self):
        first = next(AdExplorerExtractor().extract(SNAPSHOT, {}))
        self.assertEqual(first.source.source_type, "adexplorer_snapshot")
        self.assertEqual(first.source.artifact_time, EXPECTED_ARTIFACT_TIME)


if __name__ == "__main__":
    unittest.main()

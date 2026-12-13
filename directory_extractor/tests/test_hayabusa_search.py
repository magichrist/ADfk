import base64
import gzip
import importlib.util
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "hayabusa-search.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("hayabusa_search", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _record(i):
    return {
        "Timestamp": f"2026-01-01 00:{i % 60:02d}:00 +00:00",
        "Level": "informational", "RuleTitle": f"Rule {i}",
        "Computer": f"WIN-{i % 10}", "Channel": "Security",
        "EventID": 4625, "RecordID": i, "RuleFile": "r.yml",
        "RuleID": f"r{i}", "EvtxFile": "C:/logs/test.evtx",
        "AllFieldInfo": {"TargetUserName": f"user{i}"},
    }


class TestHayabusaSearchHtml(unittest.TestCase):
    def _write(self, count):
        mod = _load_module()
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report"
            (report / "timeline").mkdir(parents=True)
            with (report / "timeline" / "all.jsonl").open("w") as fh:
                for i in range(count):
                    fh.write(json.dumps(_record(i)) + "\n")
            out = Path(tmp) / "report.html"
            self.assertEqual(mod.write_html(report, out), 0)
            return out.read_text(encoding="utf-8")

    def test_small_report_embeds_plain_json_data_block(self):
        html = self._write(3)
        self.assertIn('id="report-data"', html)
        self.assertIn("let records = [];", html)
        self.assertIn('"RuleTitle":"Rule 1"', html)
        self.assertIn("An account failed to log on", html)
        self.assertNotIn("gzip:", html.split('id="report-data">', 1)[1].split("</script>", 1)[0])

    def test_large_report_embeds_gzip_payload(self):
        html = self._write(6000)
        payload = html.split('id="report-data">', 1)[1].split("</script>", 1)[0]
        self.assertTrue(payload.startswith("gzip:"))
        decoded = json.loads(
            gzip.decompress(base64.b64decode(payload[5:])).decode("utf-8"))
        self.assertEqual(len(decoded), 6000)
        self.assertEqual(decoded[0]["RuleTitle"], "Rule 0")


def _extract_js_function(source: str, name: str) -> str:
    start = source.index(f"function {name}(")
    braces = 0
    for i in range(start, len(source)):
        ch = source[i]
        if ch == "{":
            braces += 1
        elif ch == "}":
            braces -= 1
            if braces == 0:
                return source[start:i + 1]
    raise AssertionError(f"unterminated function {name}")


@unittest.skipUnless(shutil.which("node"), "node not available for JS chip test")
class TestNoDuplicateEventIdChip(unittest.TestCase):
    """Known Event IDs show their meaning in the eid-info line only;
    the meta-chip strip must not repeat it. Unknown IDs keep the chip."""

    def test_event_id_chip_omitted_when_meaning_known(self):
        fn = _extract_js_function(SCRIPT.read_text(encoding="utf-8"),
                                   "flattenFields")
        known = _record(7045)
        known["EventID"] = 7045
        unknown = _record(7)
        unknown["EventID"] = 999999
        harness = (
            'const EVENT_INFO = {"7045": "A service was installed in the system"};\n'
            'const dupGroups = new Map();\n'
            'const esc = (s) => String(s);\n'
            'const fmtTs = (s) => String(s);\n'
            'const levelDot = () => "";\n'
            'const levelBadge = (s) => String(s);\n'
            'const semanticClass = () => "";\n'
            + fn + "\n"
            f"const known = {json.dumps(known)};\n"
            f"const unknown = {json.dumps(unknown)};\n"
            "console.log(JSON.stringify({"
            "knownChips: flattenFields(known).chips,"
            " unknownChips: flattenFields(unknown).chips}));\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            js = Path(tmp) / "chips.js"
            js.write_text(harness, encoding="utf-8")
            proc = subprocess.run(["node", str(js)], capture_output=True,
                                  text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        chips = json.loads(proc.stdout)
        # Meaning known -> eid-info line carries it; no Event ID chip.
        self.assertNotIn(">Event ID<", chips["knownChips"])
        self.assertNotIn("7045 — A service was installed",
                         chips["knownChips"])
        # Meaning unknown -> bare Event ID chip is the only display.
        self.assertIn(">Event ID<", chips["unknownChips"])
        self.assertIn("999999", chips["unknownChips"])


if __name__ == "__main__":
    unittest.main()

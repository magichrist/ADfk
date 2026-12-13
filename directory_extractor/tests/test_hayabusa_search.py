import base64
import gzip
import importlib.util
import json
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


if __name__ == "__main__":
    unittest.main()

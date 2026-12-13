"""Deduplication must mean *completely identical rows* only.

Regression tests for the faulty identity keys that used to group rows by
(Timestamp, EventID, RecordID, Computer, Channel) - collapsing two
different rule detections of the same event - and, in the search page's
fallback key, by ignoring RuleTitle/Level/RuleFile/RuleID. Rows that
differ in any field (different time, different RecordID, different rule)
are distinct records and must never be deduplicated or hidden.
"""
import copy
import importlib.util
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HANDLER = ROOT / "hayabusa-handler.py"
SEARCH = ROOT / "hayabusa-search.py"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _handler():
    return _load("hayabusa_handler_under_test", HANDLER)


BASE = {
    "Timestamp": "2019-03-03 09:20:28.621 +00:00",
    "RuleTitle": "Suspicious Service Path",
    "Level": "high",
    "Computer": "WIN-77LTAPHIQ1R.example.corp",
    "Channel": "System",
    "EventID": 7045,
    "RecordID": 4480,
    "RuleFile": "Sys_7045_High_ServiceInstalled.yml",
    "RuleID": "rule-a",
    "EvtxFile": "C:/logs/test.evtx",
    "AllFieldInfo": {"ServiceName": "spoolfool", "ImagePath": "cmd.exe"},
}


def _variants():
    other_rule = copy.deepcopy(BASE)
    other_rule.update({"RuleTitle": "Svc Installed", "Level": "informational",
                       "RuleFile": "Sys_7045_Info_SvcInstalled.yml",
                       "RuleID": "rule-b"})
    other_time = copy.deepcopy(BASE)
    other_time.update({"Timestamp": "2019-03-03 09:24:24.699 +00:00",
                       "RecordID": 4482})
    other_file = copy.deepcopy(BASE)
    other_file["EvtxFile"] = "C:/logs/other.evtx"
    return other_rule, other_time, other_file


class TestHandlerDedupKey(unittest.TestCase):
    def test_only_completely_identical_rows_share_a_key(self):
        handler = _handler()
        keys = [_handler_key(handler, r) for r in
                (BASE, copy.deepcopy(BASE), *_variants())]
        self.assertEqual(keys[0], keys[1])          # exact copy: duplicate
        distinct = keys[2:]
        self.assertNotIn(keys[0], distinct)         # rule/time/file differ
        self.assertEqual(len(distinct), len(set(distinct)))

    def test_deduplicate_jsonl_keeps_same_event_and_later_occurrence(self):
        handler = _handler()
        other_rule, other_time, _ = _variants()
        # 10 completely identical copies must collapse to exactly one
        # (keep first, remove n-1 = 9), while the same event under a
        # different rule and the same content at a later time stay.
        rows = [copy.deepcopy(BASE) for _ in range(10)] + [other_rule, other_time]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "timeline.jsonl"
            path.write_text("".join(json.dumps(r) + "\n" for r in rows))
            removed = handler._deduplicate_jsonl(path)
            kept = [json.loads(line) for line in
                    path.read_text().splitlines() if line.strip()]
        self.assertEqual(removed, 9)
        self.assertEqual(kept, [BASE, other_rule, other_time])

    def test_deduplicate_csv_keeps_one_of_ten_identical_rows(self):
        handler = _handler()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "metrics.csv"
            row = ["2026-01-01 00:00:00 +00:00", "4625", "WIN-1"]
            lines = ["Timestamp,EventID,Computer"] + \
                [",".join(row)] * 10 + \
                ["2026-01-01 01:00:00 +00:00,4625,WIN-1"]
            path.write_text("\n".join(lines) + "\n")
            removed = handler._deduplicate_csv(path)
            kept = path.read_text().splitlines()
        self.assertEqual(removed, 9)
        self.assertEqual(kept, ["Timestamp,EventID,Computer", ",".join(row),
                                "2026-01-01 01:00:00 +00:00,4625,WIN-1"])


def _handler_key(handler, row):
    return handler._dedup_event_key(row)


class TestFilesIdentical(unittest.TestCase):
    def test_byte_identical_detection(self):
        handler = _handler()
        with tempfile.TemporaryDirectory() as tmp:
            a = Path(tmp) / "a.evtx"
            b = Path(tmp) / "b.evtx"
            c = Path(tmp) / "c.evtx"
            a.write_bytes(b"same-bytes")
            b.write_bytes(b"same-bytes")
            c.write_bytes(b"diff-bytes")
            self.assertTrue(handler._files_identical(a, b))
            self.assertFalse(handler._files_identical(a, c))
            self.assertFalse(handler._files_identical(a, Path(tmp) / "missing"))


class TestCollectRecordsDedup(unittest.TestCase):
    def test_collect_records_collapses_copies_across_files_to_one(self):
        search = _load("hayabusa_search_under_test", SEARCH)
        other_rule, other_time, _ = _variants()
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "report"
            (report / "timeline").mkdir(parents=True)
            (report / "search").mkdir(parents=True)
            (report / "timeline" / "a.jsonl").write_text(
                "".join(json.dumps(r) + "\n" for r in
                        [BASE, other_rule] + [copy.deepcopy(BASE)] * 8))
            (report / "search" / "b.jsonl").write_text(
                json.dumps(BASE) + "\n" + json.dumps(other_time) + "\n")
            records = search.collect_records(report)
        # 10 copies of BASE across both files -> exactly 1 kept (the
        # first in sorted-path collect order: search/b.jsonl);
        # different-rule and different-time rows kept.
        self.assertEqual(len(records), 3)
        self.assertEqual(records[0]["_source_file"], "b.jsonl")
        self.assertEqual(
            {(r["RuleTitle"], r["Timestamp"]) for r in records},
            {(BASE["RuleTitle"], BASE["Timestamp"]),
             (other_rule["RuleTitle"], other_rule["Timestamp"]),
             (other_time["RuleTitle"], other_time["Timestamp"])})

    def test_deduplicate_exact_records_n_minus_one(self):
        search = _load("hayabusa_search_under_test", SEARCH)
        rows = [dict(BASE, _source_file=f"f{i}.jsonl") for i in range(10)]
        out = search.deduplicate_exact_records(rows)
        self.assertEqual(len(out), 1)
        self.assertIs(out[0], rows[0])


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


@unittest.skipUnless(shutil.which("node"), "node not available for JS dupKey test")
class TestSearchDupKey(unittest.TestCase):
    def test_js_dupkey_groups_only_identical_rows(self):
        other_rule, other_time, _ = _variants()
        rows = [BASE, copy.deepcopy(BASE), other_rule, other_time,
                dict(BASE, _source_file="other.jsonl", _dup="x")]
        fn = _extract_js_function(SEARCH.read_text(encoding="utf-8"), "dupKey")
        script = fn + "\nconst rows = " + json.dumps(rows) + ";\n" \
            "console.log(JSON.stringify(rows.map(dupKey)));\n"
        with tempfile.TemporaryDirectory() as tmp:
            js = Path(tmp) / "dupkey.js"
            js.write_text(script, encoding="utf-8")
            proc = subprocess.run(["node", str(js)], capture_output=True,
                                  text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        keys = json.loads(proc.stdout)
        self.assertEqual(keys[0], keys[1])   # exact copy: duplicate
        self.assertEqual(keys[0], keys[4])   # private provenance ignored
        self.assertNotEqual(keys[0], keys[2])  # same event, other rule
        self.assertNotEqual(keys[0], keys[3])  # same content, later time


if __name__ == "__main__":
    unittest.main()

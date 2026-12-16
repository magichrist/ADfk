import base64
import gzip
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from directory_extractor.cli import main
from directory_extractor.core.exporters import export
from directory_extractor.core.metadata import new_metadata
from directory_extractor.core.models import (
    AttributeValue,
    DirectoryObject,
    DnsRecord,
    ExtractionResult,
    ExtractionStats,
    SourceRef,
)
from directory_extractor.core.report_html import (
    _binary_summary,
    report_data_from_dir,
    write_report_html,
    write_report_html_from_dir,
)

FIXTURE = Path(__file__).parent / "fixtures" / "basic.ldif"
DEX = Path(__file__).resolve().parents[2] / "dex.py"


def _result():
    meta = new_metadata("Domain.dat", "adexplorer_snapshot", "adexplorer_snapshot", "1.0.0")
    obj = DirectoryObject(
        dn="CN=Alice,DC=example,DC=com",
        object_classes=["top", "user"],
        attributes={
            "cn": AttributeValue("cn", raw=["Alice"], decoded=["Alice"]),
            "jpegPhoto": AttributeValue("jpegPhoto", raw=[b"hello"], decoded=[b"hello"], binary=True),
        },
        source=SourceRef("adexplorer_snapshot", "Domain.dat"),
        object_type="user",
        object_sid="S-1-5-21-1",
    )
    rec = DnsRecord("example.com", "dc01.example.com", "A", "IN", 3600,
                    {"address": "192.168.10.10"}, "ad_integrated_dns")
    return ExtractionResult(meta, [obj], [rec], [], ExtractionStats(objects_extracted=1), [])


class TestReportHtml(unittest.TestCase):
    def test_binary_summary_decodes_known_shapes(self):
        filetime = struct.pack("<Q", 133303645911235350)
        self.assertEqual(_binary_summary(filetime, "LastUse")["kind"],
                         "FILETIME")
        self.assertTrue(_binary_summary(filetime)["decoded"].startswith("2023-"))
        sid = bytes([1, 2]) + (5).to_bytes(6, "big") \
            + struct.pack("<II", 21, 1001)
        self.assertEqual(_binary_summary(sid)["kind"], "SID")
        self.assertTrue(_binary_summary(sid)["decoded"].endswith("-1001"))
        self.assertEqual(_binary_summary(struct.pack("<I", 42))["decoded"], 42)
        self.assertEqual(
            _binary_summary(struct.pack("<Q", 99))["kind"], "QWORD")
        self.assertEqual(
            _binary_summary("hello".encode("utf-16le"))["decoded"], "hello")
        blob = _binary_summary(b"\x00" * 40, "Random")
        self.assertEqual(blob["binary_bytes"], 40)
        self.assertIn("preview", blob)
        failure = _binary_summary(
            struct.pack("<IIIIIII", 0, 0, 0, 1, 0, 2, 60000),
            "FailureActions")
        self.assertEqual(failure["kind"], "Service failure actions")
        self.assertIn("Action 1: Reboot computer, delay 60000 ms",
                      failure["decoded"])
        sid = bytes([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0])
        descriptor = _binary_summary(
            struct.pack("<BBHIIII", 1, 0, 0x8004, 20, 0, 0, 32)
            + sid + struct.pack("<BBHI", 1, 0, 8, 0), "Security")
        self.assertEqual(descriptor["kind"], "Security descriptor")
        self.assertIn("Owner: S-1-5-18", descriptor["decoded"])
        self.assertIn("DACL: 0 ACE(s)", descriptor["decoded"])
        systemtime = _binary_summary(
            struct.pack("<8H", 2023, 6, 0, 4, 15, 3, 13, 311),
            "InstallTimeStamp")
        self.assertEqual(systemtime["kind"], "SYSTEMTIME")
        self.assertEqual(systemtime["decoded"],
                         "2023-06-04 15:03:13.311")
        cached = _binary_summary(b"\x00" * 168, "NL$1")
        self.assertEqual(cached["kind"], "Cached logon record")
        mac = _binary_summary(bytes.fromhex("001122AABBCC"), "PhysicalAddress")
        self.assertEqual(mac["decoded"], "00:11:22:AA:BB:CC")
        mixed = (b"\x01\x00\xff" + "SqlClient: pooled connections".encode("utf-16le")
                 + b"\x00\x00\x80\x80")
        embedded = _binary_summary(mixed, "Data0")
        self.assertEqual(embedded["kind"], "Embedded text")
        self.assertIn("Embedded text: SqlClient: pooled connections",
                      embedded["decoded"])

    def test_visual_tree_is_default_and_stats_share_tabs_row(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.html"
            write_report_html(_result(), out)
            html = out.read_text(encoding="utf-8")
        # Stats live inside #tabs, not on their own line.
        self.assertIn('<div class="tabs" id="tabs" role="tablist">'
                      '<span class="stats" id="stats"', html)
        self.assertNotIn('</div>\n<div class="stats" id="stats"', html)
        self.assertIn("els.tabs.replaceChildren(...buttons, els.stats)", html)
        # Tree view is the default; table is an explicit opt-out.
        self.assertIn('restoreVisual=hp.get("view")!=="table"', html)
        self.assertIn("if(restoreVisual) setVisual(true);", html)
        # Denser tree rows so more entries fit in the viewport.
        self.assertIn("const ROW_H_DEFAULT = 24", html)
        self.assertIn("height:24px", html)
        # Only level 1 (per-file roots) is expanded by default, and the
        # tree/detail panels fill the viewport (no blank bottom band).
        self.assertIn("expanded:parent.depth<0", html)
        self.assertIn("display:flex;flex-direction:column;height:100vh", html)
        self.assertIn("min-height:0;background:#0d1320", html)
        # List-valued attributes render one item per line in details.
        self.assertIn("function fmtLines(v)", html)
        self.assertIn("function cleanDetailText(s)", html)
        self.assertIn("if(v.binary_bytes!==undefined)", html)
        self.assertIn('class="av-line"', html)
        self.assertIn("attrCellHtml(key,lastDetailAttrs[key],vm.dataset.open!==\"1\")", html)
        # Long attribute names are capped and wrap; values keep the rest.
        self.assertIn("width:170px;max-width:170px", html)
        self.assertIn("overflow-wrap:anywhere", html)
        self.assertIn("table-layout:fixed", html)
        # Table view mirrors the registry hierarchy like regedit.
        self.assertIn("function isHiveRec(rec)", html)
        self.assertIn("function rebuildTableHierarchy()", html)
        self.assertIn('class="table-toggle"', html)
        self.assertIn('id="tableExpandAll"', html)
        self.assertIn("setTableExpanded(true)", html)

    def test_html_embeds_data_and_escapes_script_breakout(self):
        result = _result()
        result.objects[0].dn = "CN=</script><b>x</b>,DC=example,DC=com"
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.html"
            write_report_html(result, out)
            html = out.read_text(encoding="utf-8")
        self.assertIn("192.168.10.10", html)
        # Two script blocks: the JSON payload + the app code.
        self.assertEqual(html.count("<script"), 2)
        self.assertEqual(html.count("</script>"), 2)
        self.assertIn("\\u003c/script\\u003e", html)
        self.assertNotIn("__PAYLOAD__", html)
        self.assertNotIn("__DATA__", html)
        # No raw/binary JSON blobs in the report; binaries referenced by byte length.
        self.assertNotIn("raw_attributes", html)
        self.assertNotIn("aGVsbG8=", html)
        self.assertIn("binary_bytes", html)
        # Compact header: info button + popover, no duplicated subtitle block.
        self.assertIn('id="infoBtn"', html)
        self.assertIn('id="infoPanel"', html)
        self.assertNotIn('id="subtitle"', html)
        # Two-column detail table + resizable divider with persisted width.
        self.assertIn("attr-table", html)
        self.assertIn('id="divider"', html)
        self.assertIn("--detail-w", html)
        self.assertIn("dexDetailWidth", html)
        # Resizable columns (colgroup + persisted widths) and enhanced search.
        self.assertIn('id="colgroup"', html)
        self.assertIn("dexColWidths", html)
        self.assertIn('id="scope"', html)
        self.assertIn("function parseQuery", html)
        self.assertIn("function fieldValue", html)
        self.assertIn("function highlight", html)
        self.assertIn("table-layout:fixed", html)
        # Virtualized rendering + load-time JSON.parse, not a 3000-row DOM.
        self.assertIn("function renderVirtual", html)
        self.assertIn("JSON.parse(text)", html)
        self.assertIn("DecompressionStream", html)
        # Compact timestamps and binary placeholders.
        self.assertIn("function fmtTime", html)
        self.assertIn('"binary_bytes":5', html)
        self.assertNotIn("<binary data", html)
        # Directory tree visualizer in the header; exports removed from it.
        self.assertIn('id="visualBtn"', html)
        self.assertIn('id="treePanel"', html)
        self.assertIn("function buildTree", html)
        self.assertIn("function renderTreeVirtual", html)
        self.assertIn("childObjCount", html)
        self.assertIn("function buildSearchText", html)
        self.assertIn("An account failed to log on", html)
        self.assertIn("function eventMeaning", html)
        self.assertIn("scheduleOtherTabCounts", html)
        self.assertIn("sidMap", html)
        self.assertIn('id="clearFilters"', html)
        self.assertIn("dnavbtn", html)
        self.assertIn("function syncHash", html)
        self.assertIn("aria-pressed", html)
        self.assertIn("function treeTabKind", html)
        self.assertIn('fmt==="dns"', html)
        self.assertIn("No matching records.", html)
        self.assertIn("function showToast", html)
        self.assertIn("attrMapCache", html)
        self.assertNotIn('id="exportJson"', html)
        self.assertNotIn('id="exportCsv"', html)

    def test_info_panel_times_are_compact(self):
        raw = "2023-09-03T16:17:48.000+00:00"
        meta = new_metadata("Domain.dat", "adexplorer_snapshot", "adexplorer_snapshot",
                            "1.0.0", artifact_time=raw)
        result = ExtractionResult(meta, [], [], [], ExtractionStats(), [])
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.html"
            write_report_html(result, out)
            header = out.read_text(encoding="utf-8").split("<script", 1)[0]
        self.assertIn("2023-09-03 16:17:48", header)
        self.assertNotIn(raw + "<", header)
        self.assertIn('title="' + raw + '"', header)

    def test_large_report_embeds_compressed_payload(self):
        meta = new_metadata("Domain.dat", "adexplorer_snapshot", "adexplorer_snapshot", "1.0.0")
        objs = [DirectoryObject(
            dn=f"CN=user{i},DC=example,DC=com",
            object_classes=["top", "user"],
            attributes={"cn": AttributeValue("cn", raw=[f"user{i}"], decoded=[f"user{i}"])},
            source=SourceRef("adexplorer_snapshot", "Domain.dat"),
            object_type="user") for i in range(6000)]
        result = ExtractionResult(meta, objs, [], [],
                                  ExtractionStats(objects_extracted=len(objs)), [])
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.html"
            write_report_html(result, out)
            html = out.read_text(encoding="utf-8")
        payload = html.split('id="report-data">', 1)[1].split("</script>", 1)[0]
        self.assertTrue(payload.startswith("gzip:"))
        decoded = json.loads(
            gzip.decompress(base64.b64decode(payload[5:])).decode("utf-8"))
        self.assertEqual(len(decoded["objects"]), 6000)
        self.assertEqual(decoded["objects"][0]["dn"], "CN=user0,DC=example,DC=com")
        # Payload carries only what the page reads: slim per-object source,
        # no duplicated metadata/stats/issues copies.
        self.assertEqual(decoded["objects"][0]["source"],
                         {"source_name": "Domain.dat"})
        self.assertNotIn("metadata", decoded)
        self.assertNotIn("issues", decoded)

    def test_roundtrip_from_collection_json(self):
        result = _result()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            export(result, out_dir, ("json",))
            data = report_data_from_dir(out_dir)
            self.assertEqual(len(data["objects"]), 1)
            html_out = Path(tmp) / "report.html"
            write_report_html_from_dir(out_dir, html_out)
            self.assertIn("dc01.example.com", html_out.read_text(encoding="utf-8"))


class TestOneShotCli(unittest.TestCase):
    def test_one_shot_positional_writes_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            proc = subprocess.run(
                [sys.executable, str(DEX), "ldif", str(FIXTURE), str(out)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertTrue((out / "collection.jsonl").is_file())
            self.assertTrue((out / "report.html").is_file())
            self.assertIn("CN=Alice", (out / "report.html").read_text(encoding="utf-8"))

    def test_one_shot_without_output_uses_cwd(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, str(DEX), "ldif", str(FIXTURE)],
                capture_output=True, text=True, timeout=60, cwd=tmp)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertTrue((Path(tmp) / "report.html").is_file())

    def test_help_shows_one_shot_usage(self):
        proc = subprocess.run(
            [sys.executable, str(DEX), "--help"],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("[<type>] <file path>... [output path]", proc.stdout)
        self.assertIn("--nr", proc.stdout)
        self.assertIn("adexplorer", proc.stdout)
        self.assertIn("hayabusa-handler", proc.stdout)

    def test_auto_type_form_detects_from_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            proc = subprocess.run(
                [sys.executable, str(DEX), str(FIXTURE), str(out)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertTrue((out / "collection.jsonl").is_file())
            self.assertTrue((out / "report.html").is_file())

    def test_auto_type_unknown_file_errors_with_hint(self):
        with tempfile.TemporaryDirectory() as tmp:
            blob = Path(tmp) / "mystery.bin"
            blob.write_bytes(bytes(range(256)) * 4)
            proc = subprocess.run(
                [sys.executable, str(DEX), str(blob)],
                capture_output=True, text=True, timeout=60)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("auto-detect", proc.stderr)

    def test_evtx_invocation_parsing(self):
        from directory_extractor.cli import _evtx_invocation

        self.assertEqual(
            _evtx_invocation(["evtx", "a.evtx", "out"]),
            ("a.evtx", "out", []))
        self.assertEqual(
            _evtx_invocation(["evtx", "a.evtx"]),
            ("a.evtx", ".", []))
        self.assertIsNone(_evtx_invocation(["ldif", "a.ldif", "out"]))
        self.assertIsNone(_evtx_invocation(["inspect", "a.evtx"]))

    @unittest.skipUnless(
        (Path(__file__).resolve().parents[2] / "File" / "evtx-real"
         / "dicovery_4661_net_group_domain_admins_target.evtx").exists()
        and (Path(__file__).resolve().parents[2] / "hayabusa-4" / "hayabusa").exists(),
        "real EVTX sample or bundled hayabusa not present")
    def test_evtx_auto_form_delegates_to_hayabusa_handler(self):
        sample = (Path(__file__).resolve().parents[2] / "File" / "evtx-real"
                  / "dicovery_4661_net_group_domain_admins_target.evtx")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            proc = subprocess.run(
                [sys.executable, str(DEX), str(sample), str(out)],
                capture_output=True, text=True, timeout=600)
            self.assertEqual(proc.returncode, 0, proc.stdout[-2000:] + proc.stderr[-2000:])
            self.assertTrue((out / "report" / "report.html").is_file())

    def test_report_html_subcommand_and_no_html_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            code = main(["extract", "ldif", str(FIXTURE), "--format", "json",
                         "--output", str(out), "--no-html"])
            self.assertEqual(code, 0)
            self.assertFalse((out / "report.html").exists())
            code = main(["report-html", str(out)])
            self.assertEqual(code, 0)
            self.assertTrue((out / "report.html").is_file())


if __name__ == "__main__":
    unittest.main()

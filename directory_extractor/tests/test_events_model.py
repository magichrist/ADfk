import csv
import json
import tempfile
import unittest
from pathlib import Path

from directory_extractor.core.detection import DetectionResult
from directory_extractor.core.exporters import write_csv, write_json, write_ndjson
from directory_extractor.core.metadata import new_metadata
from directory_extractor.core.models import (
    AttributeValue, DirectoryObject, EventRecord, ExtractionResult,
    ExtractionStats, SourceRef,
)
from directory_extractor.core.pipeline import ExtractionPipeline
from directory_extractor.core.registry import ParserRegistry


def make_event(**overrides):
    kwargs = dict(
        timestamp="2024-01-02T03:04:05Z",
        channel="Security",
        provider="Microsoft-Windows-Security-Auditing",
        event_id=4661,
        computer="dc01.example.com",
        level=0,
        task=12544,
        opcode=0,
        keywords=["audit"],
        record_id=12345,
        data={"TargetUserName": "alice", "Tags": ["a", "b"]},
        source=SourceRef("fake_evtx", "input.evtx", "deadbeef"),
        raw_xml_sha256="cafe1234",
    )
    kwargs.update(overrides)
    return EventRecord(**kwargs)


class FakeMixedExtractor:
    name = "fake_mixed"
    version = "1.0.0"

    def detect(self, source):
        return DetectionResult("fake_mixed", 1.0, ["test fixture"])

    def validate(self, source):
        return []

    def extract(self, source, options):
        yield DirectoryObject(
            dn="CN=Alice,DC=example,DC=com",
            object_classes=["top", "user"],
            attributes={"cn": AttributeValue("cn", raw=["Alice"], decoded=["Alice"])},
            source=SourceRef("fake_mixed", "input.fake", "hash"),
        )
        yield make_event(source=SourceRef("fake_evtx", "input.evtx", "deadbeef"))


class TestEventRecordModel(unittest.TestCase):
    def test_to_dict_shape(self):
        event = make_event()
        data = event.to_dict()
        self.assertEqual(data["timestamp"], "2024-01-02T03:04:05Z")
        self.assertEqual(data["channel"], "Security")
        self.assertEqual(data["provider"], "Microsoft-Windows-Security-Auditing")
        self.assertEqual(data["event_id"], 4661)
        self.assertEqual(data["computer"], "dc01.example.com")
        self.assertEqual(data["level"], 0)
        self.assertEqual(data["task"], 12544)
        self.assertEqual(data["opcode"], 0)
        self.assertEqual(data["keywords"], ["audit"])
        self.assertEqual(data["record_id"], 12345)
        self.assertEqual(data["data"], {"TargetUserName": "alice", "Tags": ["a", "b"]})
        self.assertEqual(data["raw_xml_sha256"], "cafe1234")
        self.assertEqual(data["source"]["source_type"], "fake_evtx")
        self.assertEqual(data["source"]["source_name"], "input.evtx")
        self.assertEqual(data["source"]["source_sha256"], "deadbeef")
        # Must be JSON-serializable as-is.
        json.dumps(data)

    def test_positional_construction_order(self):
        # Binding interface order:
        # timestamp, channel, provider, event_id, computer, level, task,
        # opcode, keywords, record_id, data, source, raw_xml_sha256
        event = EventRecord(
            "2024-01-02T03:04:05Z", "Security", "Provider", 4625,
            "dc01", 0, 12544, 0, "audit", 99,
            {"IpAddress": "10.0.0.1"},
            SourceRef("evtx", "x.evtx", "hash"), "abc",
        )
        data = event.to_dict()
        self.assertEqual(data["timestamp"], "2024-01-02T03:04:05Z")
        self.assertEqual(data["channel"], "Security")
        self.assertEqual(data["provider"], "Provider")
        self.assertEqual(data["event_id"], 4625)
        self.assertEqual(data["computer"], "dc01")
        self.assertEqual(data["level"], 0)
        self.assertEqual(data["task"], 12544)
        self.assertEqual(data["opcode"], 0)
        self.assertEqual(data["keywords"], "audit")  # positional string stays as-is (permissive field)
        self.assertEqual(data["record_id"], 99)
        self.assertEqual(data["data"], {"IpAddress": "10.0.0.1"})
        self.assertEqual(data["source"]["source_name"], "x.evtx")
        self.assertEqual(data["raw_xml_sha256"], "abc")

    def test_existing_result_dicts_gain_empty_events(self):
        meta = new_metadata("users.ldif", "ldif", "ldif", "1.0.0")
        # Legacy positional construction must keep working.
        result = ExtractionResult(meta, [], [], [], ExtractionStats(), [])
        data = result.to_dict()
        self.assertEqual(data["events"], [])
        self.assertEqual(data["stats"]["events_discovered"], 0)
        self.assertEqual(data["stats"]["events_extracted"], 0)
        self.assertEqual(data["stats"]["objects_extracted"], 0)
        self.assertEqual(data["metadata"]["schema_version"], "1")
        # Default must not be a shared mutable list.
        other = ExtractionResult(meta, [], [], [], ExtractionStats(), [])
        result.events.append(make_event())
        self.assertEqual(other.events, [])

    def test_result_to_dict_includes_events(self):
        meta = new_metadata("x.evtx", "evtx", "evtx", "1.0.0")
        stats = ExtractionStats(events_discovered=1, events_extracted=1)
        result = ExtractionResult(meta, [], [], [], stats, [], events=[make_event()])
        data = result.to_dict()
        self.assertEqual(len(data["events"]), 1)
        self.assertEqual(data["events"][0]["event_id"], 4661)
        self.assertEqual(data["stats"]["events_extracted"], 1)


class TestEventsPipelineAndExporters(unittest.TestCase):
    def _run_pipeline(self, tmp, **pipeline_kwargs):
        registry = ParserRegistry()
        registry.register(FakeMixedExtractor())
        path = Path(tmp) / "input.fake"
        path.write_bytes(b"fake")
        return ExtractionPipeline(registry, **pipeline_kwargs).run(
            path, parser_name="fake_mixed")

    def test_pipeline_counts_events_separately(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._run_pipeline(tmp)
        self.assertEqual(result.stats.objects_discovered, 1)
        self.assertEqual(result.stats.objects_extracted, 1)
        self.assertEqual(result.stats.events_discovered, 1)
        self.assertEqual(result.stats.events_extracted, 1)
        self.assertEqual(len(result.events), 1)
        self.assertEqual(result.events[0].event_id, 4661)
        # collection_id stamped on the event's own SourceRef; parser-set
        # provenance (sha) is deliberately preserved, unlike object overwrite.
        self.assertEqual(result.events[0].source.collection_id,
                         result.metadata.collection_id)
        self.assertEqual(result.events[0].source.source_type, "fake_evtx")
        self.assertEqual(result.events[0].source.source_sha256, "deadbeef")

    def test_max_records_applies_to_objects_and_events_combined(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._run_pipeline(tmp, max_records=1)
        self.assertEqual(result.stats.objects_extracted, 1)
        self.assertEqual(result.stats.events_extracted, 0)
        self.assertEqual(len(result.events), 0)
        self.assertTrue(any(i.code == "record_limit" for i in result.issues))

    def test_ndjson_contains_object_and_event_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._run_pipeline(tmp)
            target = Path(tmp) / "out.jsonl"
            write_ndjson(result, target)
            lines = target.read_text(encoding="utf-8").strip().splitlines()
        parsed = [json.loads(line) for line in lines]
        self.assertEqual(len(parsed), 2)
        self.assertIn("dn", parsed[0])
        self.assertEqual(parsed[1], result.events[0].to_dict())

    def test_json_events_length_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._run_pipeline(tmp)
            target = Path(tmp) / "out.json"
            write_json(result, target)
            data = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(len(data["events"]), 1)
        self.assertEqual(data["events"][0]["channel"], "Security")
        self.assertEqual(data["stats"]["events_extracted"], 1)
        self.assertEqual(data["metadata"]["schema_version"], "1")

    def test_csv_unchanged_by_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self._run_pipeline(tmp)
            target = Path(tmp) / "out.csv"
            write_csv(result, target)
            with target.open(newline="", encoding="utf-8") as stream:
                reader = csv.DictReader(stream)
                fieldnames = reader.fieldnames
                rows = list(reader)
            text = target.read_text(encoding="utf-8")
        self.assertEqual(fieldnames, ["dn", "object_type", "object_sid",
                                      "object_guid", "object_classes",
                                      "attributes", "source_type",
                                      "source_sha256"])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["dn"], "CN=Alice,DC=example,DC=com")
        self.assertNotIn("4661", text)
        self.assertNotIn("event_id", text)


if __name__ == "__main__":
    unittest.main()

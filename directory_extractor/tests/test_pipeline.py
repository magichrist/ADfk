import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from directory_extractor.core.detection import DetectionResult
from directory_extractor.core.exporters import write_ndjson
from directory_extractor.core.metadata import new_metadata
from directory_extractor.core.models import (
    AttributeValue, DirectoryObject, DnsRecord, ExtractionResult,
    ExtractionStats, ParseIssue, SourceRef,
)
from directory_extractor.core.pipeline import ExtractionPipeline, ExtractionError
from directory_extractor.core.registry import ParserRegistry


class FakeExtractor:
    name = "fake"

    def detect(self, source):
        return DetectionResult("fake", 1.0, ["test fixture"])

    def validate(self, source):
        return []

    def extract(self, source, options):
        yield DirectoryObject(
            dn="CN=Alice,DC=example,DC=com",
            object_classes=["top", "user"],
            attributes={"cn": AttributeValue("cn", raw=["Alice"], decoded=["Alice"])},
            source=SourceRef("fake", "fake", "hash"),
        )
        yield DnsRecord("example.com", "dc01.example.com", "A", "IN", 3600,
                        {"address": "192.168.10.10"}, "fake", "hash")


class FakeTimedExtractor:
    """Adapter that stamps artifact_time on its objects' source refs."""

    name = "fake_timed"
    version = "1.0.0"

    def detect(self, source):
        return DetectionResult("fake_timed", 1.0, ["test fixture"])

    def validate(self, source):
        return []

    def extract(self, source, options):
        yield DirectoryObject(
            dn="CN=Alice,DC=example,DC=com",
            object_classes=["top", "user"],
            attributes={"cn": AttributeValue("cn", raw=["Alice"], decoded=["Alice"])},
            source=SourceRef("fake_timed", "input.fake", "hash",
                             artifact_time="2023-09-03T17:01:21.415+00:00"),
        )


class RecordingValidateExtractor(FakeExtractor):
    name = "fake_validate"

    def __init__(self):
        self.validated_sources = []

    def validate(self, source):
        self.validated_sources.append(source)
        return [ParseIssue("warning", "validate_called", "validate was called")]


class RangedAttributeExtractor(FakeExtractor):
    name = "fake_ranged"

    def extract(self, source, options):
        yield DirectoryObject(
            dn="CN=Group,DC=example,DC=com",
            object_classes=["top", "group"],
            attributes={
                "member;range=0-*": AttributeValue(
                    "member", options=("range=0-*",),
                    raw=["CN=A,DC=x"], decoded=["CN=A,DC=x"]),
                "cn": AttributeValue("cn", raw=["Group"], decoded=["Group"]),
            },
            source=SourceRef("fake_ranged", "fake", "hash"),
        )


class TestPipeline(unittest.TestCase):
    def setUp(self):
        self.registry = ParserRegistry()
        self.registry.register(FakeExtractor())

    def test_pipeline_normalizes_and_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.fake"
            path.write_bytes(b"fake")
            result = ExtractionPipeline(self.registry).run(path, parser_name="fake")
        self.assertEqual(result.stats.objects_extracted, 1)
        self.assertEqual(len(result.dns_records), 1)
        self.assertEqual(result.objects[0].attributes["cn"].decoded, ["Alice"])
        self.assertEqual(result.metadata.source_sha256,
                         hashlib.sha256(b"fake").hexdigest())
        self.assertEqual(result.objects[0].source.collection_id,
                         result.metadata.collection_id)

    def test_pipeline_preserves_adapter_artifact_time(self):
        registry = ParserRegistry()
        registry.register(FakeTimedExtractor())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.fake"
            path.write_bytes(b"fake")
            result = ExtractionPipeline(registry).run(path, parser_name="fake_timed")
        # Metadata and every object source carry the adapter's artifact_time
        # even though options provided none; collection_id stamping remains.
        self.assertEqual(result.metadata.artifact_time,
                         "2023-09-03T17:01:21.415+00:00")
        self.assertEqual(result.objects[0].source.artifact_time,
                         "2023-09-03T17:01:21.415+00:00")
        self.assertEqual(result.objects[0].source.collection_id,
                         result.metadata.collection_id)

    def test_pipeline_options_artifact_time_takes_precedence(self):
        registry = ParserRegistry()
        registry.register(FakeTimedExtractor())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.fake"
            path.write_bytes(b"fake")
            result = ExtractionPipeline(registry).run(
                path, parser_name="fake_timed",
                options={"artifact_time": "2000-01-01T00:00:00+00:00"})
        self.assertEqual(result.metadata.artifact_time,
                         "2000-01-01T00:00:00+00:00")
        self.assertEqual(result.objects[0].source.artifact_time,
                         "2000-01-01T00:00:00+00:00")

    def test_record_limit_is_enforced(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.fake"
            path.write_bytes(b"fake")
            pipeline = ExtractionPipeline(self.registry, max_records=1)
            result = pipeline.run(path, parser_name="fake")
        self.assertEqual(result.stats.objects_extracted, 1)
        self.assertTrue(any(issue.code == "record_limit" for issue in result.issues))

    def test_validate_called_for_string_source(self):
        extractor = RecordingValidateExtractor()
        registry = ParserRegistry()
        registry.register(extractor)
        result = ExtractionPipeline(registry).run(
            "ldaps://dc01.example.com", parser_name="fake_validate")
        self.assertEqual(extractor.validated_sources, ["ldaps://dc01.example.com"])
        self.assertTrue(any(i.code == "validate_called" for i in result.issues))

    def test_validate_called_for_directory_source(self):
        extractor = RecordingValidateExtractor()
        registry = ParserRegistry()
        registry.register(extractor)
        with tempfile.TemporaryDirectory() as tmp:
            result = ExtractionPipeline(registry).run(
                Path(tmp), parser_name="fake_validate")
            self.assertEqual(extractor.validated_sources, [Path(tmp)])
        self.assertTrue(any(i.code == "validate_called" for i in result.issues))

    def test_attribute_filter_uses_attribute_name_not_dict_key(self):
        registry = ParserRegistry()
        registry.register(RangedAttributeExtractor())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.fake"
            path.write_bytes(b"fake")
            result = ExtractionPipeline(registry, attribute_filter=["member"]).run(
                path, parser_name="fake_ranged")
        # Key keeps its ;range= option, but filtering is by name ("member").
        self.assertEqual(list(result.objects[0].attributes), ["member;range=0-*"])
        self.assertEqual(result.objects[0].attributes["member;range=0-*"].decoded,
                         ["CN=A,DC=x"])

    def test_unknown_parser_raises(self):
        with self.assertRaises(ExtractionError):
            ExtractionPipeline(self.registry).run("whatever", parser_name="missing")

    def test_ndjson_export(self):
        meta = new_metadata("x", "fake", "fake", "1.0.0")
        result = ExtractionResult(meta, [], [], [], ExtractionStats(), [])
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "out.jsonl"
            write_ndjson(result, target)
            sidecar = target.with_suffix(".report.json")
            self.assertEqual(json.loads(sidecar.read_text()), result.to_dict())


if __name__ == "__main__":
    unittest.main()

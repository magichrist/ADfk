"""Deterministic JSON / NDJSON / CSV exports of ExtractionResult."""
from __future__ import annotations

import csv
import json
from pathlib import Path

from directory_extractor.core.models import ExtractionResult


def write_json(result: ExtractionResult, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")
    return path


def write_ndjson(result: ExtractionResult, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as stream:
        for item in result.objects:
            stream.write(json.dumps(item.to_dict(), ensure_ascii=False) + "\n")
        for item in result.dns_records:
            stream.write(json.dumps(item.to_dict(), ensure_ascii=False) + "\n")
        for item in result.events:
            stream.write(json.dumps(item.to_dict(), ensure_ascii=False) + "\n")
    # Metadata + stats go to a sidecar so each line stays a single normalized record.
    write_json(result, path.with_suffix(".report.json"))
    return path


def write_csv(result: ExtractionResult, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = ["dn", "object_type", "object_sid", "object_guid",
              "object_classes", "attributes", "source_type", "source_sha256"]
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for obj in result.objects:
            writer.writerow({
                "dn": obj.dn,
                "object_type": obj.object_type,
                "object_sid": obj.object_sid or "",
                "object_guid": obj.object_guid or "",
                "object_classes": ";".join(obj.object_classes),
                "attributes": json.dumps(obj.to_dict()["attributes"], ensure_ascii=False),
                "source_type": obj.source.source_type,
                "source_sha256": obj.source.source_sha256,
            })
    return path


def export(result: ExtractionResult, output_dir: Path,
           formats: tuple[str, ...] = ("json", "ndjson")) -> dict[str, Path]:
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    writers = {"json": write_json, "ndjson": write_ndjson, "csv": write_csv}
    written: dict[str, Path] = {}
    for fmt in formats:
        if fmt not in writers:
            raise ValueError(f"unsupported format '{fmt}'; choose from {sorted(writers)}")
        suffix = {"json": ".json", "ndjson": ".jsonl", "csv": ".csv"}[fmt]
        written[fmt] = writers[fmt](result, output_dir / f"collection{suffix}")
    return written

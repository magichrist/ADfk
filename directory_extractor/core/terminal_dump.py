"""Human-readable terminal dump of an ExtractionResult (``--nr`` mode).

Used when dex is asked for no report files at all: records are printed
to stdout in a ``regedit``-like tree instead of being written to
``collection.jsonl``/``collection.csv``/``report.html``. Binary values
are shown as a bounded hex preview so dumping a large hive (SYSTEM is
~11 MB) stays usable in a pager.
"""
from __future__ import annotations

import json
import sys
from typing import TextIO

from directory_extractor.core.models import ExtractionResult

BINARY_PREVIEW = 32


def _format_scalar(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if 0 <= value <= 0xFFFFFFFF:
            return f"dword:{value:08x}"
        return f"qword:{value:016x}"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        preview = ",".join(f"{b:02x}" for b in raw[:BINARY_PREVIEW])
        if len(raw) > BINARY_PREVIEW:
            preview += f",... ({len(raw)} bytes total)"
        elif not raw:
            preview = "(empty)"
        return f"hex:{preview}"
    if isinstance(value, list):
        parts = [_format_scalar(v) for v in value]
        text = ",".join(parts)
        if len(text) > 200:
            text = text[:200] + "..."
        return f"multi:({text})"
    if isinstance(value, dict):
        if set(value) == {"base64"}:
            try:
                import base64
                raw = base64.b64decode(str(value["base64"]))
                return _format_scalar(raw)
            except Exception:
                return "hex:(binary)"
        text = json.dumps(value, ensure_ascii=False, default=str)
        return text if len(text) <= 200 else text[:200] + "..."
    if value is None:
        return "(null)"
    return str(value)


def _format_attribute(name: str, decoded: list) -> str:
    display = "(Default)" if name == "@" else name
    label = json.dumps(display, ensure_ascii=False)
    if not decoded:
        return f"{label}=(empty)"
    joined = ", ".join(_format_scalar(v) for v in decoded)
    return f"{label}={joined}"


def dump_result(result: ExtractionResult, out: TextIO | None = None) -> None:
    """Print one extraction result as a terminal tree dump."""
    stream = out if out is not None else sys.stdout

    def emit(line: str = "") -> None:
        print(line, file=stream)

    def _decoded(obj, attr_name):
        value = obj.attributes.get(attr_name)
        if value is None or not value.decoded:
            return None
        return value.decoded[0]

    source_name = result.metadata.source_name
    emit(f"=== {source_name} ({result.metadata.parser_name}) ===")
    for obj in result.objects:
        # Hive paths use "\" separators (registry key names cannot
        # contain one), so depth = separator count below the label.
        depth = obj.dn.count("\\")
        emit(f"{'  ' * depth}{obj.dn}")
        if obj.object_type == "local_user":
            # /etc/shadow-style summary: user:rid:lm:nthash:::
            username = _decoded(obj, "sAMAccountName") or obj.dn.rsplit("\\", 1)[-1]
            rid = _decoded(obj, "rid")
            status = str(_decoded(obj, "hashStatus") or "")
            if status.startswith("encrypted"):
                emit(f"{'  ' * depth}  {username}:{rid}:(encrypted):(encrypted):::")
                emit(f"{'  ' * depth}  ; hashes encrypted -- {status}")
            else:
                lm = _decoded(obj, "lmHash") or "aad3b435b51404eeaad3b435b51404ee"
                nt = _decoded(obj, "ntHash") or "31d6cfe0d16ae931b73c59d7e0c089c0"
                emit(f"{'  ' * depth}  {username}:{rid}:{lm}:{nt}:::")
        elif obj.object_type in ("windows_service", "driver"):
            kind = "driver" if obj.object_type == "driver" else "service"
            emit(f"{'  ' * depth}  [{kind}] "
                 f"{_decoded(obj, 'serviceName') or obj.dn.rsplit(chr(92), 1)[-1]}"
                 f" [{_decoded(obj, 'startType')}] "
                 f"{_decoded(obj, 'serviceAccount') or ''} -> "
                 f"{_decoded(obj, 'imagePath') or ''}")
        elif obj.object_type == "network_interface":
            dns = _decoded(obj, "dnsServers")
            dns_text = ",".join(dns) if isinstance(dns, list) else (dns or "")
            emit(f"{'  ' * depth}  ip={_decoded(obj, 'ipAddress') or '-'} "
                 f"gw={_decoded(obj, 'defaultGateway') or '-'} "
                 f"dns={dns_text or '-'} dhcp={_decoded(obj, 'dhcpServer') or '-'}")
        elif obj.object_type == "usb_device":
            emit(f"{'  ' * depth}  {_decoded(obj, 'serialNumber') or ''} - "
                 f"{_decoded(obj, 'deviceDescription') or _decoded(obj, 'deviceId') or ''}")
        elif obj.object_type == "network_share":
            emit(f"{'  ' * depth}  {_decoded(obj, 'shareName') or ''}: "
                 f"{_decoded(obj, 'path') or ''}")
        elif obj.object_type in ("shimcache_entry", "bam_entry"):
            when = _decoded(obj, "lastModified") or _decoded(obj, "lastExecution") or ""
            emit(f"{'  ' * depth}  {_decoded(obj, 'executablePath') or ''} ({when})")
        elif obj.object_type == "lsa_secret":
            stored = _decoded(obj, "storedValues")
            stored_text = "; ".join(stored) if isinstance(stored, list) else ""
            emit(f"{'  ' * depth}  secret {_decoded(obj, 'secretName') or ''}"
                 f"{f' [{stored_text}]' if stored_text else ''} (contents not exported)")
        for attr_name, value in obj.attributes.items():
            if attr_name == "readability":
                continue  # visual-tree grouping only; keeps dumps focused
            if attr_name == "last_write_time":
                joined = ", ".join(_format_scalar(v) for v in value.decoded)
                emit(f"{'  ' * depth}  ; last_write_time={joined}")
                continue
            emit(f"{'  ' * depth}  {_format_attribute(attr_name, value.decoded)}")
    for rec in result.dns_records:
        emit(f"{rec.owner} {rec.type} {json.dumps(rec.rdata, ensure_ascii=False, default=str)}")
    for event in result.events:
        emit(json.dumps(event.to_dict(), ensure_ascii=False, default=str))
    emit(
        f"--- {source_name}: {result.stats.objects_extracted} objects, "
        f"{result.stats.attributes_extracted} attributes, "
        f"{result.stats.events_extracted} events ---")

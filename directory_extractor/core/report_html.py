"""Self-contained interactive HTML report for an extraction result.

Modeled on AD/hayabusa-search.py: the normalized collection is embedded as
JSON in a single offline HTML file with keyword/regex search, filters,
sortable/resizable columns, expandable row details, a directory-tree
visualizer, and full keyboard navigation.
No external assets; opens in any browser.
"""
from __future__ import annotations

import base64 as _base64
import gzip as _gzip
import html as _html
import json
import re as _re
import struct as _struct
import uuid as _uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from directory_extractor.core.event_ids import EVENT_ID_INFO
from directory_extractor.core.models import ExtractionResult
from directory_extractor.decoders.binary import decode_guid, decode_sid, filetime_to_iso


def _pretty_time(value: Any) -> str:
    """Compact ISO / AD generalized time for the report info panel."""
    text = str(value)
    if _re.fullmatch(r"\d{10}", text):
        epoch = int(text)
        if 946684800 <= epoch <= 4102444800:
            return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    match = _re.match(
        r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})"
        r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$", text)
    if match:
        return f"{match.group(1)}-{match.group(2)}-{match.group(3)} " \
               f"{match.group(4)}:{match.group(5)}:{match.group(6)}"
    match = _re.match(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$", text)
    if match:
        return f"{match.group(1)}-{match.group(2)}-{match.group(3)} " \
               f"{match.group(4)}:{match.group(5)}:{match.group(6)}"
    return text


def _escape_for_js(obj: Any) -> str:
    text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    # The payload lives inside a <script> element. Escaping every "<" keeps
    # AD values such as "<script" from putting the HTML parser into its
    # double-escaped script state; JSON \uXXXX escapes decode back to literals.
    return _re.sub(r"[<>&]",
                   lambda m: {"<": "\\u003c", ">": "\\u003e",
                              "&": "\\u0026"}[m.group(0)], text)


# Plausible FILETIME window (1970..2100). Smaller 8-byte values are
# ordinary QWORDs, not timestamps.
_MIN_FILETIME = 116444736000000000
_MAX_FILETIME = 157469184000000000


_SC_ACTION_TYPES = {
    0: "No action", 1: "Restart service", 2: "Reboot computer",
    3: "Run command",
}
_GUID_NAME_HINTS = ("guid", "clsid", "iid", "providerid", "adapterguid",
                    "provider id")


def _sid_at(raw: bytes, offset: int) -> str | None:
    if offset + 8 > len(raw) or raw[offset] != 1:
        return None
    count = raw[offset + 1]
    if not 1 <= count <= 15 or offset + 8 + 4 * count > len(raw):
        return None
    if int.from_bytes(raw[offset + 2:offset + 8], "big") >= (1 << 48):
        return None
    return decode_sid(raw[offset:offset + 8 + 4 * count])


def _decode_failure_actions(raw: bytes) -> list[str] | None:
    """SERVICE_FAILURE_ACTIONS as stored in a REG_BINARY value."""
    if len(raw) < 28:
        return None
    reset = _struct.unpack_from("<I", raw, 0)[0]
    count = _struct.unpack_from("<I", raw, 12)[0]
    if count > 128 or 20 + 8 * count > len(raw):
        return None
    lines = ["Reset period: "
             + ("never" if reset == 0xFFFFFFFF
                else f"{reset} s" + (" (immediate)" if reset == 0 else ""))]
    for index in range(count):
        action_type, delay = _struct.unpack_from("<II", raw, 20 + 8 * index)
        if action_type not in _SC_ACTION_TYPES:
            return None
        lines.append(f"Action {index + 1}: {_SC_ACTION_TYPES[action_type]}, "
                     f"delay {delay} ms")
    return lines


def _decode_security_descriptor(raw: bytes) -> list[str] | None:
    """Self-relative SECURITY_DESCRIPTOR: owner/group SIDs + ACL counts."""
    if len(raw) < 20 or raw[0] != 1 or raw[1] != 0:
        return None
    control = _struct.unpack_from("<H", raw, 2)[0]
    if not control & 0x8000:  # not self-relative
        return None
    owner, group, sacl, dacl = _struct.unpack_from("<IIII", raw, 4)
    offsets = [o for o in (owner, group, sacl, dacl) if o]
    if any(o < 20 or o >= len(raw) for o in offsets):
        return None
    lines = ["Self-relative security descriptor"]
    for label, offset in (("Owner", owner), ("Group", group)):
        if offset:
            sid = _sid_at(raw, offset)
            if sid:
                lines.append(f"{label}: {sid}")
    for label, offset in (("SACL", sacl), ("DACL", dacl)):
        if not offset:
            continue
        if offset + 8 > len(raw):
            return None
        size, ace_count = _struct.unpack_from("<HI", raw, offset + 2)
        if size < 8 or offset + size > len(raw):
            return None
        lines.append(f"{label}: {ace_count} ACE(s)")
    return lines if len(lines) > 1 else None


def _extract_human_strings(raw: bytes) -> list[str]:
    """Find readable ASCII/UTF-16LE strings inside a mixed binary blob.

    Requires a run of at least four letters so random bytes in driver
    config blobs do not get presented as meaningful text.
    """
    found: list[str] = []
    seen: set[str] = set()
    for pattern, encoding in (
            (rb"(?:[ -~]\x00){6,}", "utf-16le"),
            (rb"[ -~]{6,}", "ascii")):
        for match in _re.finditer(pattern, raw):
            try:
                text = match.group().decode(encoding, errors="replace").strip()
            except UnicodeDecodeError:
                continue
            if len(text) < 6 or not _re.search(r"[A-Za-z]{4,}", text):
                continue
            text = text[:120]
            if text not in seen:
                seen.add(text)
                found.append(text)
            if len(found) >= 8:
                return found
    return found


def _decode_systemtime(raw: bytes) -> str | None:
    if len(raw) != 16:
        return None
    year, month, _weekday, day, hour, minute, second, ms = \
        _struct.unpack("<8H", raw)
    if not (1601 <= year <= 2100 and 1 <= month <= 12 and 1 <= day <= 31
            and hour < 24 and minute < 60 and second < 60 and ms < 1000):
        return None
    return (f"{year:04d}-{month:02d}-{day:02d} "
            f"{hour:02d}:{minute:02d}:{second:02d}.{ms:03d}")


def _binary_summary(raw: bytes, name: str = "") -> dict[str, Any]:
    """Turn a binary blob into a compact, human-readable report value.

    Only conservative, well-known shapes are decoded: FILETIME, Windows
    SID, GUID (when the attribute name implies one), DWORD/QWORD and
    printable text. Unrecognized blobs keep the byte count plus a short
    hex preview. Full raw bytes always remain in the JSON/NDJSON exports.
    """
    summary: dict[str, Any] = {"binary_bytes": len(raw)}
    lowered = name.lower()

    if _re.fullmatch(r"NL\$\d+", name):
        summary.update(
            kind="Cached logon record",
            decoded=[f"Encrypted cached-logon blob: {len(raw)} bytes",
                     "Contents require LSA keys; no readable fields"])
        return summary
    if lowered in ("physicaladdress", "currentaddress", "permanentaddress") \
            and len(raw) == 6:
        summary.update(kind="MAC address",
                       decoded=":".join(f"{b:02X}" for b in raw))
        return summary
    if lowered == "failureactions":
        decoded = _decode_failure_actions(raw)
        if decoded is not None:
            summary.update(kind="Service failure actions", decoded=decoded)
            return summary
    if len(raw) == 16 and any(hint in lowered for hint in _GUID_NAME_HINTS):
        summary.update(kind="GUID", decoded=decode_guid(raw))
        return summary
    systemtime = _decode_systemtime(raw)
    if systemtime is not None:
        summary.update(kind="SYSTEMTIME", decoded=systemtime)
        return summary
    descriptor = _decode_security_descriptor(raw)
    if descriptor is not None:
        summary.update(kind="Security descriptor", decoded=descriptor)
        return summary

    if len(raw) == 8:
        value = _struct.unpack("<Q", raw)[0]
        if _MIN_FILETIME <= value < _MAX_FILETIME:
            iso = filetime_to_iso(value)
            if iso is not None:
                summary.update(kind="FILETIME", decoded=iso)
                return summary
    if len(raw) >= 8 and raw[0] == 1:
        count = raw[1]
        if 1 <= count <= 15 and len(raw) == 8 + 4 * count \
                and int.from_bytes(raw[2:8], "big") < (1 << 48):
            summary.update(kind="SID", decoded=decode_sid(raw))
            return summary
    if len(raw) in (4, 8):
        fmt = "<I" if len(raw) == 4 else "<Q"
        summary.update(
            kind="DWORD" if len(raw) == 4 else "QWORD",
            decoded=_struct.unpack(fmt, raw)[0],
            hex="0x" + raw.hex())
        return summary
    if raw and len(raw) <= 512:
        text = None
        if all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
            text = raw.decode("ascii", errors="replace")
        elif len(raw) % 2 == 0:
            candidate = raw.decode("utf-16le", errors="replace").rstrip("\x00")
            if candidate and all(c.isprintable() or c in "\t\r\n"
                                 for c in candidate) \
                    and any(c.isalpha() for c in candidate):
                text = candidate
        if text is not None:
            summary.update(kind="Text", decoded=text)
            return summary
    embedded = _extract_human_strings(raw)
    if embedded:
        summary.update(
            kind="Embedded text",
            decoded=[f"Embedded text: {text}" for text in embedded])
        return summary
    summary["preview"] = "0x" + raw[:16].hex() + ("…" if len(raw) > 16 else "")
    return summary


def _report_safe(value: Any, name: str = "") -> Any:
    """Shrink embedded data for the HTML report, decoding known binaries.

    Human-readable hints (FILETIME/SID/GUID/integer/text) are added next to
    the byte count; full raw values stay in the JSON/NDJSON exports only.
    """
    if isinstance(value, dict):
        if "base64" in value:
            try:
                raw = _base64.b64decode(str(value["base64"]))
            except Exception:
                raw = b""
            return _binary_summary(raw, name)
        return {k: _report_safe(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [_report_safe(v, name) for v in value]
    return value


def _strip_for_report(data: dict[str, Any]) -> dict[str, Any]:
    # Embed only what the page JS reads. Per-object `source` repeats the same
    # provenance dict on every record (the page only shows source_name), and
    # relationship `source` repeats the owning DN; metadata/stats/issues are
    # rendered into the static header by _render and need no second copy in
    # the payload. Slimming matters at 30k records for parse time and heap.
    def _slim_object(obj: dict[str, Any]) -> dict[str, Any]:
        slim = {k: v for k, v in _report_safe(obj).items()
                if k != "raw_attributes"}
        source = slim.get("source")
        if isinstance(source, dict):
            slim["source"] = {"source_name": source.get("source_name", "")}
        rels = slim.get("relationships")
        if isinstance(rels, list):
            slim["relationships"] = [
                {k: v for k, v in r.items()
                 if k in ("kind", "target", "evidence")}
                if isinstance(r, dict) else r for r in rels
            ]
        return slim

    return {
        "objects": [_slim_object(obj) for obj in data.get("objects", [])],
        "dns_records": _report_safe(data.get("dns_records", [])),
        "events": _report_safe(data.get("events", [])),
    }


# Reports with thousands of objects embed a multi-megabyte payload. Gzip
# compresses this AD data by ~14x (5.9 MB -> ~0.4 MB), which makes opening and
# transferring the report far cheaper. Small reports stay plain JSON so the
# file remains readable and works in any browser without DecompressionStream.
_EMBED_PLAIN_LIMIT = 500_000


def _embed_payload(data: dict[str, Any]) -> str:
    text = _escape_for_js(_strip_for_report(data))
    if len(text) < _EMBED_PLAIN_LIMIT:
        return text
    compressed = _gzip.compress(text.encode("utf-8"), 6)
    return "gzip:" + _base64.b64encode(compressed).decode("ascii")


def write_report_html(result: ExtractionResult, path: Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = result.to_dict()
    path.write_text(_render(data), encoding="utf-8")
    return path


def report_data_from_dir(target: Path) -> dict[str, Any]:
    """Load report data from a collection.json or .jsonl(+sidecar) export."""
    target = Path(target)
    candidates = [target, target / "collection.json",
                  target / "collection.report.json"]
    for candidate in candidates:
        if candidate.is_file() and candidate.suffix == ".json":
            return json.loads(candidate.read_text(encoding="utf-8"))
    jsonl = target if (target.is_file() and target.suffix == ".jsonl") \
        else target / "collection.jsonl"
    sidecar = jsonl.parent / "collection.report.json"
    if jsonl.is_file():
        data: dict[str, Any] = {"objects": [], "dns_records": [], "events": []}
        if sidecar.is_file():
            full = json.loads(sidecar.read_text(encoding="utf-8"))
            data["metadata"] = full.get("metadata", {})
            data["stats"] = full.get("stats", {})
            data["issues"] = full.get("issues", [])
        dropped = 0
        for line in jsonl.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            record = json.loads(line)
            if "dn" in record:
                data["objects"].append(record)
            elif "owner" in record and "type" in record:
                data["dns_records"].append(record)
            elif "event_id" in record:
                data["events"].append(record)
            else:
                dropped += 1
        if dropped:
            data.setdefault("issues", []).append({
                "severity": "warning", "code": "unrecognized_records",
                "message": f"{dropped} unrecognized record(s) skipped "
                           "(not objects/DNS/events)",
                "context": None,
            })
        return data
    raise ValueError(
        f"no collection.json/.jsonl found at {target} "
        f"(expected a collection directory or collection file)")


def write_report_html_from_dir(target: Path, path: Path) -> Path:
    data = report_data_from_dir(Path(target))
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_render(data), encoding="utf-8")
    return path


_CSS = """
:root{--bg:#0b0e14;--panel:#121824;--panel2:#161e2e;--border:#273042;--text:#e8eaed;--muted:#8b94a6;--accent:#38bdf8;--mono:ui-monospace,Menlo,Consolas,monospace}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:var(--bg);color:var(--text);font-size:13px;line-height:1.5;display:flex;flex-direction:column;height:100vh}
header{background:var(--panel);border-bottom:1px solid var(--border);padding:10px 14px}
h1{font-size:15px;color:var(--accent)}
.sub{color:var(--muted);font-size:12px;margin-top:2px}
.toolbar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;background:var(--panel2);border:1px solid var(--border);border-radius:8px;padding:6px 10px;margin-top:8px}
input[type=search],select{background:#0d1320;border:1px solid var(--border);color:var(--text);padding:3px 8px;border-radius:6px;font-size:12px;min-height:26px}
input[type=search]{flex:1 1 260px;min-width:180px}
input:focus,select:focus{outline:none;border-color:var(--accent)}
button{background:var(--panel);border:1px solid var(--border);color:var(--text);padding:3px 11px;border-radius:6px;font-size:12px;cursor:pointer;min-height:26px}
button:hover{border-color:var(--accent)}
button.active{border-color:var(--accent);color:var(--accent)}
label{font-size:10px;color:var(--muted);font-weight:700;text-transform:uppercase}
.chk{display:inline-flex;gap:4px;align-items:center;font-size:11.5px;cursor:pointer}
.chk input{accent-color:var(--accent)}
.tabs{display:flex;gap:6px;margin-top:8px;align-items:center;flex-wrap:wrap}
.stats{color:var(--muted);font-size:11.5px;margin:0 2px 0 auto;white-space:nowrap}
.main{display:flex;gap:0;padding:0 14px 14px;flex:1 1 auto;min-height:0}
.divider{flex:0 0 10px;cursor:col-resize;position:relative;z-index:2}
.divider::after{content:"";position:absolute;left:4px;top:0;bottom:0;width:2px;background:var(--border);border-radius:2px;transition:background .15s}
.divider:hover::after,.divider.dragging::after{background:var(--accent);width:3px;left:3.5px}
body.resizing{cursor:col-resize;user-select:none}
.tablewrap{flex:1 1 auto;overflow:auto;border:1px solid var(--border);border-radius:8px;max-height:calc(100vh - 182px)}
.tree-panel{flex:1 1 auto;display:flex;flex-direction:column;min-width:0;min-height:0}
.tree-panel.hidden{display:none}
.tree-tools{display:flex;gap:6px;align-items:center;padding:4px 10px;border:1px solid var(--border);border-bottom:0;border-radius:8px 8px 0 0;background:var(--panel2)}
.tree-tools .tcount{margin-left:auto;color:var(--muted);font-size:11.5px}
.treewrap{flex:1 1 auto;overflow:auto;border:1px solid var(--border);border-radius:0 0 8px 8px;min-height:0;background:#0d1320}
.tree-inner{position:relative;width:100%}
.tree-row{position:absolute;left:0;right:0;height:24px;display:flex;align-items:center;gap:4px;padding:0 10px;white-space:nowrap;font-size:12px;border-top:1px solid rgba(39,48,66,.6);user-select:none}
.tree-row.odd{background:rgba(255,255,255,.015)}
.tree-row:hover{background:rgba(56,189,248,.06)}
.tree-row.selected,.tree-row.selected:hover{background:#1e3a5f;box-shadow:inset 3px 0 0 var(--accent)}
.tree-row .tw{flex:0 0 auto;height:1px}
.tree-row .toggle{flex:0 0 24px;text-align:center;color:var(--muted);font-size:17px;line-height:1;cursor:pointer}
.tree-row .toggle.leaf{color:#5a6579;cursor:default;font-size:12px}
.tree-row .ico{flex:0 0 16px;text-align:center;font-size:12px}
.tree-row .objcount{flex:0 0 auto;min-width:22px;text-align:center;padding:0 6px;border-radius:9px;background:var(--panel2);color:var(--accent);font-size:10.5px;font-weight:700;line-height:16px;margin-left:6px}
.tree-row .objcount.zero{background:transparent;color:#8b94a6}
.tree-row.selected .objcount{background:#0b2238}
.tree-row.selected .objcount.zero{background:transparent;color:#8aa6c4}
.tree-row .tlabel{font-weight:600;overflow:hidden;text-overflow:ellipsis;flex:0 1 auto}
.tree-row .tmeta{color:var(--muted);font-size:11.5px;overflow:hidden;text-overflow:ellipsis;flex:0 1 auto;min-width:0;margin-left:6px}
.tk-root,.tk-container{color:#fbbf24}
.tk-domain{color:#f472b6}
.tk-ou{color:#a78bfa}
.tk-user{color:#38bdf8}
.tk-group{color:#34d399}
.tk-computer{color:#f59e0b}
.tk-record{color:#38bdf8}
.tk-gpo{color:#2dd4bf}
.tk-file{color:#fb7185}
.tree-row.fileroot{background:#16283f;border-top:2px solid #fb7185;font-weight:600}
.vmore{padding:0 8px;min-height:24px;font-size:11px;margin-left:6px}
table{border-collapse:collapse;width:100%;table-layout:fixed}
table.attr-table{table-layout:auto}
th{position:sticky;top:0;background:var(--panel2);text-align:left;padding:6px 10px;font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);cursor:pointer;white-space:nowrap;overflow:hidden;user-select:none}
th .resizer{display:block;float:right;width:14px;height:16px;margin:-2px -6px 0 4px;cursor:col-resize}
th .resizer:hover{background:var(--accent);border-radius:2px}
td{padding:5px 10px;border-top:1px solid var(--border);vertical-align:top;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
mark{background:#facc15;color:#111;border-radius:2px;padding:0 1px}
tbody tr:nth-child(even) td{background:rgba(255,255,255,.015)}
tbody tr:hover td{background:rgba(56,189,248,.06)}
/* Match the nth-child specificity above (and come later) so selection wins
   on every row instead of alternating on striped rows. */
tbody tr.selected td,tbody tr.selected:hover td{background:#1e3a5f;box-shadow:inset 3px 0 0 var(--accent)}
/* Virtual-scroll spacers: reserve vertical space without inheriting row styling. */
tbody tr.vspacer td{padding:0!important;border:0!important;line-height:0;font-size:0;background:transparent!important}
.mono{font-family:var(--mono);font-size:12px}
.nowrap{white-space:nowrap}
td.dn{font-weight:600}
.table-toggle{display:inline-block;width:14px;color:var(--muted);font-size:12px;cursor:pointer;user-select:none}
.table-toggle:hover{color:var(--accent)}
.table-toggle.leaf{color:#5a6579;cursor:default}
.table-indent{display:inline-block;flex:0 0 auto}
.table-folder{color:#fbbf24}
.detail{flex:0 0 var(--detail-w,480px);min-width:260px;max-width:72vw;overflow:auto;border:1px solid var(--border);border-radius:8px;background:var(--panel);padding:14px;max-height:none;align-self:stretch}
header{position:relative}
.toolbar select{max-width:170px}
#scope{max-width:140px}
.info-panel{position:absolute;top:46px;left:14px;z-index:60;box-shadow:0 12px 32px rgba(0,0,0,.55)}
.detail h3{font-size:14px;color:var(--accent);margin:0 0 4px;word-break:break-word}
.detail .meta{color:var(--muted);font-size:12px;margin-bottom:12px;word-break:break-word}
.detail h4{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;margin:14px 0 6px}
table.attr-table{width:100%;border-collapse:collapse;font-size:12.5px;table-layout:fixed}
table.attr-table td{border-top:1px solid var(--border);padding:5px 8px;vertical-align:top}
table.attr-table tbody tr:nth-child(even) td{background:rgba(255,255,255,.02)}
table.attr-table td.ak{font-family:var(--mono);font-size:11.5px;color:var(--accent);width:170px;max-width:170px;white-space:normal;overflow-wrap:anywhere;word-break:break-word;vertical-align:top}
table.attr-table td.av{width:auto;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;vertical-align:top}
.av-line{white-space:pre-wrap;word-break:break-word;padding:1px 0}
.av-line+.av-line{border-top:1px dotted var(--border)}
.av-more{color:var(--muted);font-size:11px;padding-top:3px}
table.attr-table td.av.empty{color:var(--muted)}
.rel{padding:5px 10px;border-radius:6px;background:var(--panel2);margin-bottom:4px;font-size:12.5px;word-break:break-word}
.rel .kind{color:var(--accent);font-weight:700}
.rel.jump,.rel.jumpnode,.rel.recitem{cursor:pointer}
.rel.jump:hover,.rel.jumpnode:hover,.rel.recitem:hover{border-color:var(--accent);background:var(--panel2)}
.jump-ico{color:var(--accent);font-weight:700}
button.rel{font:inherit;color:inherit;background:var(--panel2);border:1px solid transparent;text-align:left;width:100%}
button.rel:hover{border-color:var(--accent)}
.dnav{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px}
.dnavbtn{padding:2px 10px;min-height:24px;font-size:11.5px}
:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
.toast{position:fixed;left:50%;bottom:18px;transform:translateX(-50%) translateY(8px);background:#1e293b;border:1px solid var(--accent);color:var(--text);padding:8px 14px;border-radius:8px;font-size:12.5px;opacity:0;pointer-events:none;transition:opacity .18s,transform .18s;z-index:80;max-width:80vw;box-shadow:0 10px 28px rgba(0,0,0,.5)}
.toast.show{opacity:1;transform:translateX(-50%) translateY(0)}
.title-row{display:flex;align-items:center;gap:8px}
.info-btn{width:24px;height:24px;border-radius:50%;padding:0;font-size:13px;line-height:1;color:var(--accent)}
.info-panel{margin-top:8px;background:var(--panel2);border:1px solid var(--border);border-radius:8px;padding:10px 12px;max-width:760px}
.info-panel.hidden{display:none}
.info-row{display:flex;gap:10px;font-size:12px;padding:2px 0}
.info-row .k{color:var(--muted);flex:0 0 150px}
.info-row .v{word-break:break-all}
.info-row .v.mono{font-family:var(--mono);font-size:11.5px}
.info-row .v[title]{cursor:help;border-bottom:1px dotted var(--border)}
pre{background:#0d1320;border:1px solid var(--border);border-radius:6px;padding:8px;font-size:11.5px;overflow:auto;white-space:pre-wrap;word-break:break-word}
.empty-box{color:var(--muted);text-align:center;padding:30px 10px}
@media (max-width:1250px){
  body{height:auto;min-height:100vh}
  .main{flex-direction:column}
  .divider{display:none}
  .detail{flex:0 0 auto;width:100%!important;max-width:none;max-height:45vh;margin-top:10px}
  .tablewrap{max-height:45vh}
  .tree-panel{width:100%;flex:0 0 auto}
  .treewrap{max-height:45vh}
}
"""


_JS = r"""
const DATA = {};
const EVENT_INFO = __EVENT_ID_INFO__;
function eventMeaning(id){
  if(id===null||id===undefined||id==="") return "";
  return EVENT_INFO[String(id)]||"";
}
function eventInfoText(id){
  const m=eventMeaning(id);
  return m?`${id} — ${m}`:String(id==null?"":id);
}
let objects = [], dnsRecords = [], events = [];
let tab = "objects";
let sortKey = null, sortDir = 1, selectedIdx = null, currentFiltered = [];
// Virtualization: only rows inside the viewport (plus a small overscan) are
// inserted into the DOM. A 3000+ object report stays responsive because
// scrolling and arrow-key navigation never rebuild more than ~40 rows.
const ROW_H_DEFAULT = 24, OVERSCAN = 6;
let rowH = ROW_H_DEFAULT, treeRowH = ROW_H_DEFAULT, rafPending = false, colCount = 0;
let queryText = "", queryTerms = [], regexCache = {};
let curCaseSensitive=false, curRegex=false, curScope="all", curFType="", curFClass="";
let highlightPatterns=[], unknownFields=[], applyGen=0;
let tabCounts={objects:0,dns:0,events:0}, lastGoodTab=null;
// Directory tree visualizer state. The tree is flattened into a virtual list
// so even a 100k-object directory only renders the visible rows.
let visualMode = false, treeBuilt = false, treeRoot = null, treeFlat = [], treeSelectedId = null;
let nodeSeq = 0, treeRafPending = false, treeByPath = new Map();
let objectsFiltered = [], dnsFiltered = [], eventsFiltered = [], treeKind = "objects";
// Multi-file collections get one visual root per source file (sam /
// security / system, ...) so each file's tree stays separated.
let treeFileRoots = false, treeFileLabels = [];
let sidMap = new Map();
const treeCache={};
// Search scope strings are derived once per record/scope and reused; building
// them for every record on every keystroke was the search bottleneck. The
// cache is reset when scope/case changes so variants don't accumulate.
let fieldCache = new WeakMap();
const $ = id => document.getElementById(id);
const els = {q:$("q"), regex:$("regex"), caseSel:$("caseSel"), scope:$("scope"),
  fType:$("fType"), fClass:$("fClass"), tbody:$("tbody"), thead:$("thead"), colgroup:$("colgroup"), detail:$("detail"),
  stats:$("stats"), tabs:$("tabs"), wrap:$("tablewrap"), divider:$("divider"),
  visualBtn:$("visualBtn"), treePanel:$("treePanel"), treeWrap:$("treewrap"),
  treeInner:$("treeInner"), treeCount:$("treeCount"), toast:$("toast"), clearBtn:$("clearFilters")};

function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function fmtTime(v){
  // ISO 8601 and AD generalized time -> compact "YYYY-MM-DD HH:MM:SS".
  // The unmodified value stays available in the info-panel tooltip/export.
  const s=String(v==null?"":v).trim();
  if(!s) return "";
  if(/^\d{10}$/.test(s)){
    const n=Number(s);
    if(n>=946684800&&n<=4102444800) return new Date(n*1000).toISOString().slice(0,19).replace("T"," ");
  }
  let m=s.match(/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$/);
  if(m) return m[1]+"-"+m[2]+"-"+m[3]+" "+m[4]+":"+m[5]+":"+m[6];
  m=s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$/);
  if(m) return m[1]+"-"+m[2]+"-"+m[3]+" "+m[4]+":"+m[5]+":"+m[6];
  return s;
}
function escapeRegExp(s){return s.replace(/[.*+?^${}()|[\]\\]/g,"\\$&");}
const attrMapCache=new WeakMap();
function attrMap(o){
  // Parsers preserve source casing (BloodHound uses lowercase keys), so
  // attribute lookups fall back to a cached case-insensitive index.
  let m=attrMapCache.get(o);
  if(!m){
    m=new Map();
    for(const k of Object.keys((o&&o.attributes)||{})) m.set(k.toLowerCase(),o.attributes[k]);
    attrMapCache.set(o,m);
  }
  return m;
}
function firstAttr(o,name){
  const bag=(o&&o.attributes)||{};
  let v=bag[name];
  if(v===undefined) v=attrMap(o).get(String(name).toLowerCase());
  return (v&&v.length)?v[0]:"";
}
function objName(o){return firstAttr(o,"sAMAccountName")||firstAttr(o,"displayName")||firstAttr(o,"name")||firstAttr(o,"cn")||firstAttr(o,"dc")||"";}
function objClass(o){const c=o.object_classes||[];return c.length?c[c.length-1]:"";}
function rowsFor(t){
  if(t==="dns") return dnsRecords;
  if(t==="events") return events;
  return objects;
}
function cellVal(rec,key,forTab){
  const t=forTab||tab;
  if(t==="objects"){
    switch(key){
      case "dn": return rec.dn||"";
      case "type": return rec.object_type||"";
      case "class": return objClass(rec);
      case "sid": return rec.object_sid||"";
      case "name": return objName(rec);
      case "attrs": return Object.keys(rec.attributes||{}).length;
      case "created": return fmtTime(firstAttr(rec,"whenCreated"));
    }
  } else if(t==="dns"){
    switch(key){
      case "zone": return rec.zone||".";
      case "owner": return rec.owner||"";
      case "type": return rec.type||"";
      case "ttl": return rec.ttl;
      case "rdata": return rdataText(rec.rdata,rec.type);
    }
  } else {
    switch(key){
      case "timestamp": return fmtTime(rec.timestamp||"");
      case "channel": return rec.channel||"";
      case "provider": return rec.provider||"";
      case "event_id": return rec.event_id;
      case "computer": return rec.computer||"";
      case "level": return rec.level;
    }
  }
  return "";
}
function rdataText(rd,type){
  if(!rd) return "";
  const p=v=>(v===undefined||v===null)?"":String(v);
  if(rd.address) return rd.address;
  if(rd.target&&(rd.priority!==undefined||rd.weight!==undefined||rd.port!==undefined))
    return [p(rd.priority),p(rd.weight),p(rd.port),p(rd.target)].filter(Boolean).join(" ");
  if(rd.target) return rd.target;
  if(rd.exchange) return [p(rd.preference),p(rd.exchange)].filter(Boolean).join(" ");
  if(rd.mname) return [p(rd.mname),p(rd.rname),p(rd.serial)].filter(Boolean).join(" ");
  if(rd.strings) return rd.strings.join(" ");
  if(rd.tag!==undefined) return [p(rd.flags),p(rd.tag),'"'+p(rd.value)+'"'].filter(Boolean).join(" ");
  if(rd.key_tag!==undefined) return [p(rd.key_tag),p(rd.algorithm),p(rd.digest_type),p(rd.digest)].filter(Boolean).join(" ");
  if(rd.text) return rd.text;
  return JSON.stringify(rd);
}
const COLUMNS = {
  objects:[["dn","DN"],["type","Type"],["class","Class"],["sid","SID"],["name","Name"],["attrs","Attrs"],["created","Created"]],
  dns:[["zone","Zone"],["owner","Owner"],["type","Type"],["ttl","TTL"],["rdata","RDATA"]],
  events:[["timestamp","Timestamp"],["channel","Channel"],["provider","Provider"],["event_id","Event ID"],["computer","Computer"],["level","Level"]]
};
// Default pixel widths per column (last column flexes). Resized widths are
// persisted per tab in localStorage ("dexColWidths").
const COL_DEFAULTS = {
  objects:{dn:300,type:132,class:110,sid:165,name:150,attrs:56},
  dns:{zone:180,owner:300,type:80,ttl:80},
  events:{timestamp:190,channel:140,provider:220,event_id:90,computer:160}
};
let colWidths={};
try{colWidths=JSON.parse(localStorage.getItem("dexColWidths")||"{}");}catch(e){colWidths={};}
function saveColWidths(){try{localStorage.setItem("dexColWidths",JSON.stringify(colWidths));}catch(e){}}
function colWidthFor(t,key){
  const saved=(colWidths[t]||{})[key];
  return saved||COL_DEFAULTS[t][key]||null;
}

function buildFilters(){
  const typeCounts={};
  for(const o of objects){const t=o.object_type||"unknown";typeCounts[t]=(typeCounts[t]||0)+1;}
  const types=Object.keys(typeCounts).sort();
  els.fType.innerHTML='<option value="">All types</option>'+types.map(t=>`<option value="${esc(t)}">${esc(t)} (${typeCounts[t]})</option>`).join("");
  const classSet=new Set(), classCounts={};
  for(const o of objects) for(const c of (o.object_classes||[])) if(c){classSet.add(c);classCounts[c]=(classCounts[c]||0)+1;}
  const classes=[...classSet].sort();
  els.fClass.innerHTML='<option value="">All classes</option>'+classes.map(c=>`<option value="${esc(c)}">${esc(c)} (${classCounts[c]})</option>`).join("");
}
const TAB_DEFS=[["objects","Objects"],["dns","DNS"],["events","Events"]];
function tabLabel(id,filtered){
  const total=rowsFor(id).length;
  const activeSearch=els.q.value.trim()||els.fType.value||els.fClass.value;
  return TAB_DEFS.find(d=>d[0]===id)[1]+(filtered!==undefined&&activeSearch&&filtered!==total
    ?` (${filtered}/${total})`:` (${total})`);
}
function buildTabs(){
  // Keep the stats element inside the tabs row (re-append rather than
  // wiping #tabs) so it occupies no extra line of vertical space.
  const buttons=[];
  for(const [id,label] of TAB_DEFS){
    const b=document.createElement("button");
    b.dataset.tab=id;
    b.setAttribute("role","tab");
    b.setAttribute("aria-selected",id===tab?"true":"false");
    b.textContent=tabLabel(id); b.className = id===tab?"active":"";
    // Visual mode follows the active tab; apply() rebuilds the tree source.
    b.onclick=()=>{tab=id;sortKey=null;sortDir=1;selectedIdx=null;buildTabs();buildHeader();apply();};
    if(rowsFor(id).length===0&&id!==tab) b.disabled=true;
    buttons.push(b);
  }
  els.tabs.replaceChildren(...buttons, els.stats);
  $("fGroup").style.display = tab==="objects" ? "" : "none";
}
function cachedFields(rec,forTab){
  // Stored case-normalized unless case-sensitive search is on, so plain
  // substring searches can use fast includes() on the cached strings.
  let entry=fieldCache.get(rec);
  if(!entry){entry={};fieldCache.set(rec,entry);}
  const sensitive=curCaseSensitive;
  const key=forTab+"|"+curScope+(sensitive?"":"|l");
  let value=entry[key];
  if(value===undefined){
    value=scopeFields(rec,forTab);
    if(!sensitive) value=value.map(s=>String(s).toLowerCase());
    entry[key]=value;
    delete entry[forTab+"|"+curScope+(sensitive?"|l":"")];
  }
  return value;
}
function cachedField(rec,field,forTab){
  let entry=fieldCache.get(rec);
  if(!entry){entry={};fieldCache.set(rec,entry);}
  const sensitive=curCaseSensitive;
  const key=forTab+"|f:"+field+(sensitive?"":"|l");
  let value=entry[key];
  if(value===undefined){
    value=fieldValue(rec,field,forTab);
    if(!sensitive) value=String(value).toLowerCase();
    entry[key]=value;
    delete entry[forTab+"|f:"+field+(sensitive?"|l":"")];
  }
  return value;
}
function updateTabLabels(counts){
  document.querySelectorAll("#tabs button").forEach(b=>{
    const t=b.dataset.tab;
    b.textContent=tabLabel(t, counts?counts[t]:rowsFor(t).filter(r=>passes(r,t)).length);
  });
}
function buildHeader(){
  const cols=COLUMNS[tab];
  // Column widths via colgroup (table-layout:fixed); last column flexes.
  els.colgroup.innerHTML=cols.map(([key],i)=>{
    const w=colWidthFor(tab,key);
    return `<col data-key="${esc(key)}"${w&&i<cols.length-1?` style="width:${w}px"`:""}>`;
  }).join("");
  const tr=document.createElement("tr");
  tr.innerHTML="";
  cols.forEach(([key,label],idx)=>{
    const th=document.createElement("th");
    th.dataset.key=key; th.className="clickable"; th.setAttribute("scope","col");
    th.innerHTML=esc(label)+' <span class="sort-icon">↕</span><span class="resizer" title="Drag to resize column"></span>';
    th.onclick=(e)=>{ if(e.target.classList.contains("resizer"))return;
      if(sortKey===key){ if(sortDir===1) sortDir=-1; else {sortKey=null;sortDir=1;} }
      else {sortKey=key;sortDir=1;} apply(); };
    const rz=th.querySelector(".resizer");
    const colEl=els.colgroup.querySelector(`col[data-key="${key}"]`);
    rz.onmousedown=(e)=>{
      e.preventDefault(); e.stopPropagation();
      const startX=e.clientX;
      const startW=(colEl.getBoundingClientRect().width)||th.getBoundingClientRect().width;
      document.body.classList.add("resizing");
      const mv=(ev)=>{
        const nw=Math.max(40, Math.round(startW+(ev.clientX-startX)));
        colEl.style.width=nw+"px";
        colWidths[tab]=colWidths[tab]||{}; colWidths[tab][key]=nw;
      };
      const up=()=>{
        document.body.classList.remove("resizing");
        document.removeEventListener("mousemove",mv);
        document.removeEventListener("mouseup",up);
        saveColWidths();
      };
      document.addEventListener("mousemove",mv);
      document.addEventListener("mouseup",up);
    };
    rz.ondblclick=(e)=>{
      e.preventDefault(); e.stopPropagation();
      if(colWidths[tab]) delete colWidths[tab][key];
      saveColWidths(); buildHeader();
    };
    tr.appendChild(th);
  });
  els.thead.innerHTML=""; els.thead.appendChild(tr);
}
const FIELD_NAMES=new Set(["dn","type","class","sid","guid","name","zone","owner","ttl",
  "channel","provider","computer","event","eventid","event_id","level","created","timestamp","attr","rdata"]);
function parseQuery(q){
  // Tokens: "quoted phrase" or bare word. `field:value` is field-scoped when
  // field is a known name; everything else is a plain text term (AND-ed).
  const terms=[];
  const re=/"([^"]+)"|(\S+)/g; let m;
  while((m=re.exec(q))!==null){
    const tok=m[1]!==undefined?m[1]:m[2];
    const fm=tok.match(/^([A-Za-z_][\w-]*):(.+)$/);
    if(fm&&FIELD_NAMES.has(fm[1].toLowerCase())){
      terms.push({field:fm[1].toLowerCase(), text:fm[2], quoted:m[1]!==undefined});
    } else {
      terms.push({field:null, text:tok, quoted:m[1]!==undefined});
    }
  }
  return terms;
}
function fieldValue(rec,field,forTab){
  if(field==="attr"){
    // Matches attribute names or values (objects), rdata/data keys+values.
    const bag=(forTab==="objects")?(rec.attributes||{}):(forTab==="dns"?(rec.rdata||{}):(rec.data||{}));
    return Object.keys(bag).join(" ")+" "+Object.values(bag).map(v=>fmtVal(v)).join(" ");
  }
  if(forTab==="objects"){
    switch(field){
      case "dn": return rec.dn||"";
      case "type": return rec.object_type||"";
      case "class": return objClass(rec)+" "+(rec.object_classes||[]).join(" ");
      case "sid": return rec.object_sid||"";
      case "guid": return rec.object_guid||"";
      case "name": return objName(rec);
      case "created": return firstAttr(rec,"whenCreated");
    }
  } else if(forTab==="dns"){
    switch(field){
      case "zone": return rec.zone||".";
      case "owner": return rec.owner||"";
      case "type": return rec.type||"";
      case "ttl": return rec.ttl==null?"":String(rec.ttl);
      case "rdata": return fmtVal(rec.rdata||{});
    }
  } else {
    switch(field){
      case "timestamp": case "created": return rec.timestamp||"";
      case "channel": return rec.channel||"";
      case "provider": return rec.provider||"";
      case "computer": return rec.computer||"";
      case "event": case "eventid": case "event_id": return rec.event_id==null?"":String(rec.event_id);
      case "level": case "type": return rec.level==null?"":String(rec.level);
    }
  }
  return "";
}
function buildSearchText(rec,forTab){
  // Compact searchable text built from actual fields. The previous
  // JSON.stringify(rec) retained a second copy of every record in the
  // cache and matched structural noise (source hashes, key names).
  if(forTab==="objects"){
    const parts=[rec.dn||"",rec.object_type||"",rec.object_sid||"",
      rec.object_guid||"",objClass(rec),objName(rec),
      (rec.object_classes||[]).join(" ")];
    const attrs=rec.attributes||{};
    for(const k of Object.keys(attrs)) parts.push(k+" "+fmtVal(attrs[k]));
    for(const r of (rec.relationships||[])) parts.push((r.kind||"")+" "+(r.target||""));
    return parts.join(" ");
  }
  if(forTab==="dns"){
    return [(rec.zone||"."),rec.owner||"",rec.type||"",rec.class||"",
      rec.ttl==null?"":rec.ttl,fmtVal(rec.rdata||{}),rec.source_type||""].join(" ");
  }
  return [fmtTime(rec.timestamp||""),rec.channel||"",rec.provider||"",
    rec.event_id==null?"":rec.event_id,rec.computer||"",
    rec.level==null?"":rec.level,fmtVal(rec.data||{})].join(" ");
}
function scopeFields(rec,forTab){
  if(curScope==="visible"){
    return COLUMNS[forTab].map(([k])=>String(cellVal(rec,k,forTab)||""));
  }
  if(curScope==="detail"){
    if(forTab==="objects"){
      const parts=[...Object.values(rec.attributes||{}).map(v=>fmtVal(v))];
      for(const r of (rec.relationships||[])) parts.push(r.kind+" "+r.target);
      return parts;
    }
    if(forTab==="dns") return [fmtVal(rec.rdata||{})];
    return [fmtVal(rec.data||{})];
  }
  return [buildSearchText(rec,forTab)];
}
let prewarmGen=0, prevScope=null, prevCase=null;
function isComplexPattern(text){
  const total=objects.length+dnsRecords.length+events.length;
  return total>5000&&/(\([^)]*[*+][^)]*\))[*+]/.test(text);
}
function prepareQuery(){
  // Snapshot filter state once per apply: hot loops must not read the DOM
  // per record, and needles are lowercased once instead of per record.
  prewarmGen++;
  curCaseSensitive=els.caseSel.checked;
  curRegex=els.regex.checked;
  curScope=els.scope.value;
  curFType=els.fType.value;
  curFClass=els.fClass.value;
  if(prevScope!==null&&(prevScope!==curScope||prevCase!==curCaseSensitive))
    fieldCache=new WeakMap();
  prevScope=curScope; prevCase=curCaseSensitive;
  queryText=els.q.value.trim();
  queryTerms=queryText?parseQuery(queryText):[];
  for(const t of queryTerms) t.lower=curCaseSensitive?t.text:t.text.toLowerCase();
  unknownFields=[];
  for(const t of queryTerms){
    if(t.field||t.quoted) continue;
    const m=t.text.match(/^([A-Za-z_][\w-]*):/);
    if(m&&!FIELD_NAMES.has(m[1].toLowerCase())) unknownFields.push(m[1]);
  }
  regexErrorText=null;
  if(curRegex) for(const t of queryTerms) if(!compiled(t.text)){
    regexErrorText=isComplexPattern(t.text)?"pattern too complex for this collection size":t.text;
    break;
  }
  highlightPatterns=queryTerms.map(t=>({t,re:compiled(t.text,true)})).filter(x=>x.re);
  els.q.setAttribute("aria-invalid",regexErrorText?"true":"false");
  if(Object.keys(regexCache).length>80) regexCache={};
}
function compiled(text,global){
  // No "g" flag for membership tests: global regexes are stateful (lastIndex)
  // and .test() would intermittently miss across fields/records.
  const flags=(curCaseSensitive?"":"i")+(global?"g":"");
  const key=(curRegex?"r":"s")+flags+"|"+text;
  if(regexCache[key]!==undefined) return regexCache[key];
  let re=null;
  if(!(curRegex&&isComplexPattern(text))){
    try{ re=curRegex?new RegExp(text,flags):new RegExp(escapeRegExp(text),flags); }
    catch(e){ re=null; }
  }
  regexCache[key]=re;
  return re;
}
let regexErrorText=null;
function passes(rec,forTab){
  const t=forTab||tab;
  // Invalid/complex regex: keep last-good (unfiltered-by-query) results
  // instead of blanking every tab; the error is shown in the stats line.
  if(queryText&&!regexErrorText){
    for(const term of queryTerms){
      if(curRegex){
        const re=compiled(term.text);
        if(!re) return false;
        if(term.field){
          if(!re.test(cachedField(rec,term.field,t))) return false;
        } else if(!cachedFields(rec,t).some(f=>re.test(f))){
          return false;
        }
      } else {
        if(term.field){
          if(!cachedField(rec,term.field,t).includes(term.lower)) return false;
        } else if(!cachedFields(rec,t).some(f=>f.includes(term.lower))){
          return false;
        }
      }
    }
  }
  if(t==="objects"){
    if(curFType && (rec.object_type||"unknown")!==curFType) return false;
    if(curFClass && !(rec.object_classes||[]).includes(curFClass)) return false;
  }
  rec._m=applyGen;
  return true;
}
const FIELD_COLS={dn:["dn"],type:["type"],class:["class"],sid:["sid"],name:["name"],
  zone:["zone"],owner:["owner"],ttl:["ttl"],rdata:["rdata"],
  timestamp:["timestamp","created"],created:["created","timestamp"],
  channel:["channel"],provider:["provider"],computer:["computer"],
  event:["event_id"],eventid:["event_id"],event_id:["event_id"],level:["level"]};
function fieldMatchesKey(field,key){
  if(!key) return false;
  const cols=FIELD_COLS[field];
  return !!cols&&cols.includes(key);
}
function highlight(text,key){
  // Match on the raw text, then escape each segment: replacing inside
  // already-escaped output splits entities (&amp;) and can inject into marks.
  // Patterns are precompiled per query in prepareQuery(); field-scoped terms
  // only highlight the column they target.
  const raw=String(text==null?"":text);
  if(!queryText||!raw||regexErrorText) return esc(raw);
  const patterns=highlightPatterns
    .filter(x=>!x.t.field||fieldMatchesKey(x.t.field,key)).map(x=>x.re);
  const ranges=[];
  for(const re of patterns){
    re.lastIndex=0;
    let m;
    while((m=re.exec(raw))!==null){
      if(m[0].length) ranges.push([m.index,m.index+m[0].length]);
      if(!m[0].length) re.lastIndex++;
      if(ranges.length>500) break;
    }
  }
  if(!ranges.length) return esc(raw);
  ranges.sort((a,b)=>a[0]-b[0]||a[1]-b[1]);
  const merged=[];
  for(const r of ranges){
    const last=merged[merged.length-1];
    if(last&&r[0]<=last[1]) last[1]=Math.max(last[1],r[1]);
    else merged.push([r[0],r[1]]);
  }
  let out="",pos=0;
  for(const [a,b] of merged){
    out+=esc(raw.slice(pos,a))+"<mark>"+esc(raw.slice(a,b))+"</mark>";
    pos=b;
  }
  return out+esc(raw.slice(pos));
}
const sortKeyCache=new WeakMap();
function sortKeyFor(rec){
  let m=sortKeyCache.get(rec);
  if(!m){m=new Map();sortKeyCache.set(rec,m);}
  const key=tab+"|"+sortKey;
  let v=m.get(key);
  if(v===undefined){
    const raw=cellVal(rec,sortKey);
    const s=String(raw===undefined||raw===null?"":raw);
    v={s:s.toLowerCase(),num:(s.trim()!==""&&!isNaN(Number(s)))?Number(s):null};
    m.set(key,v);
  }
  return v;
}
// Registry hives already carry a directory structure in their DNs
// (sam\SAM\Domains\...). In table view show that structure as a
// regedit-like hierarchy: one indented row per key, expand/collapse.
let tableHierarchical=false, tableHierarchy=null, tableRows=[], tableNodeByPath=new Map();
function isHiveRec(rec){
  const dn=String((rec&&rec.dn)||"");
  if(dn.indexOf("=")>=0) return false;
  if(dn.indexOf("\\")>=0) return true;
  // The hive root object's DN is just the file name (sam, system, ...).
  const src=rec&&rec.source&&rec.source.source_name;
  return !!src&&dn.toLowerCase()===String(src).toLowerCase();
}
function rebuildTableHierarchy(){
  tableHierarchical=tab==="objects"&&currentFiltered.length>0
    &&currentFiltered.every(isHiveRec);
  tableNodeByPath=new Map();
  if(!tableHierarchical){
    tableRows=currentFiltered.map((rec,idx)=>({rec,idx}));
    return;
  }
  const root={label:"",depth:-1,children:new Map(),recs:[],expanded:true,
              pathKey:"",parent:null};
  for(let i=0;i<currentFiltered.length;i++){
    const rec=currentFiltered[i], segs=splitDn(rec.dn);
    let node=root;
    for(let d=0;d<segs.length;d++){
      const label=String(segs[d]).trim(), key=label.toLowerCase();
      let child=node.children.get(key);
      if(!child){
        child={label,depth:d,children:new Map(),recs:[],expanded:d<2,
               pathKey:node.pathKey?node.pathKey+"|"+key:key,parent:node};
        node.children.set(key,child);
        tableNodeByPath.set(child.pathKey,child);
      }
      node=child;
    }
    node.recs.push({rec,idx:i});
  }
  (function count(n){
    let total=n.recs.length;
    for(const c of n.children.values()) total+=count(c);
    n.count=total;
    n._kids=[...n.children.values()].sort((a,b)=>
      natCmp(a.label.toLowerCase(),b.label.toLowerCase()));
    return total;
  })(root);
  tableHierarchy=root;
  rebuildTableFlat();
  updateTableControls();
}
function rebuildTableFlat(){
  tableRows=[];
  (function walk(n){
    for(const c of n._kids){
      const first=c.recs[0];
      tableRows.push({node:c,rec:first?first.rec:null,idx:first?first.idx:-1});
      if(c.expanded) walk(c);
    }
  })(tableHierarchy||{_kids:[]});
}
function setTableExpanded(value){
  if(!tableHierarchical) return;
  (function walk(n){for(const c of n.children.values()){c.expanded=value;walk(c);}})(tableHierarchy);
  rebuildTableFlat(); els.wrap.scrollTop=0; renderVirtual(true);
}
function updateTableControls(){
  const show=tableHierarchical&&!visualMode;
  for(const id of ["tableExpandAll","tableCollapseAll"]){
    const el=$(id); if(el) el.hidden=!show;
  }
}
function scheduleOtherTabCounts(){
  // Other tabs' counts/filtered sets are filled in during idle frames so a
  // keystroke only pays for the visible tab synchronously. Aborted when a
  // newer apply() supersedes this generation.
  const gen=applyGen;
  const jobs=["objects","dns","events"].filter(k=>k!==tab)
    .map(k=>({k,src:rowsFor(k),i:0,count:0,out:[]}));
  (function step(){
    if(gen!==applyGen) return;
    const t0=performance.now();
    for(const job of jobs){
      while(job.i<job.src.length&&performance.now()-t0<8){
        const rec=job.src[job.i++];
        if(passes(rec,job.k)){job.count++;job.out.push(rec);}
      }
    }
    if(jobs.some(j=>j.i<j.src.length)){requestAnimationFrame(step);return;}
    for(const job of jobs){
      tabCounts[job.k]=job.count;
      if(job.k==="objects")objectsFiltered=job.out;
      else if(job.k==="dns")dnsFiltered=job.out;
      else eventsFiltered=job.out;
    }
    updateTabLabels(tabCounts);
  })();
}
function apply(){
  applyGen++;
  prepareQuery();
  // An invalid/complex regex keeps the last good result set visible rather
  // than silently showing everything; the error is announced in the stats.
  if(regexErrorText&&currentFiltered.length&&lastGoodTab===tab){
    updateStats();
    if(els.clearBtn) els.clearBtn.hidden=!(queryText||curFType||curFClass||curScope!=="all");
    return;
  }
  let filtered;
  if(!queryText&&!curFType&&!curFClass){
    objectsFiltered=objects; dnsFiltered=dnsRecords; eventsFiltered=events;
    tabCounts={objects:objects.length,dns:dnsRecords.length,events:events.length};
    for(const r of objects) r._m=applyGen;
    for(const r of dnsRecords) r._m=applyGen;
    for(const r of events) r._m=applyGen;
    filtered=rowsFor(tab);
  } else {
    const out=[];
    for(const rec of rowsFor(tab)) if(passes(rec,tab)) out.push(rec);
    tabCounts[tab]=out.length;
    if(tab==="objects")objectsFiltered=out;
    else if(tab==="dns")dnsFiltered=out;
    else eventsFiltered=out;
    filtered=out;
    scheduleOtherTabCounts();
  }
  updateTabLabels(tabCounts);
  if(sortKey){
    // Sort keys are cached per record/column; only the comparator runs here.
    const decorated=filtered.map(rec=>{const k=sortKeyFor(rec);return{rec,s:k.s,num:k.num};});
    decorated.sort((a,b)=>{
      let cmp=(a.num!==null&&b.num!==null)?a.num-b.num:natCmp(a.s,b.s);
      return sortDir*cmp;
    });
    filtered=decorated.map(d=>d.rec);
  }
  if(selectedIdx!==null && selectedIdx>=filtered.length) selectedIdx=null;
  currentFiltered=filtered;
  lastGoodTab=tab;
  rebuildTableHierarchy();
  els.wrap.scrollTop=0;
  renderVirtual(true);
  if(visualMode){
    ensureTreeBuilt();
    rebuildFlat(); ensureTreeSelection();
    renderTreeVirtual(); showTreeSelection();
  }
  if(els.clearBtn) els.clearBtn.hidden=!(queryText||curFType||curFClass||curScope!=="all");
  syncHashSoon();
}
function measureRowHeight(){
  // Rows are single-line (nowrap + ellipsis) so one measured height drives the
  // whole virtual window. Fall back to the CSS-derived default if hidden.
  const probe=document.createElement("tr");
  const td=document.createElement("td"); td.textContent="M";
  probe.appendChild(td); els.tbody.appendChild(probe);
  const h=probe.getBoundingClientRect().height;
  probe.remove();
  rowH=h>4?h:ROW_H_DEFAULT;
}
function spacerRow(height){
  const tr=document.createElement("tr");
  tr.className="vspacer"; tr.style.height=height+"px";
  const td=document.createElement("td"); td.colSpan=colCount||1;
  tr.appendChild(td); return tr;
}
function ensureVisible(idx){
  const v=els.wrap;
  let pos=idx;
  if(tableHierarchical){
    const found=tableRows.findIndex(r=>r.idx===idx);
    if(found>=0) pos=found;
  }
  const top=pos*rowH, bottom=top+rowH;
  if(top<v.scrollTop) v.scrollTop=top;
  else if(bottom>v.scrollTop+v.clientHeight) v.scrollTop=bottom-v.clientHeight;
}
function scheduleRender(){
  if(rafPending) return;
  rafPending=true;
  requestAnimationFrame(()=>{rafPending=false;renderVirtual();});
}
function updateSortIcons(){
  document.querySelectorAll("th.clickable").forEach(th=>{
    const icon=th.querySelector(".sort-icon");
    if(th.dataset.key===sortKey){
      icon.textContent=sortDir===-1?"▲":"▼";
      th.setAttribute("aria-sort",sortDir===-1?"descending":"ascending");
    } else {
      icon.textContent="↕";
      th.removeAttribute("aria-sort");
    }
  });
}
function natCmp(a,b){
  // Natural string compare (digit runs numerically) using fast < operators.
  let i=0,j=0;
  while(i<a.length&&j<b.length){
    const ca=a[i],cb=b[j];
    if(ca>="0"&&ca<="9"&&cb>="0"&&cb<="9"){
      let i2=i;while(i2<a.length&&a[i2]>="0"&&a[i2]<="9")i2++;
      let j2=j;while(j2<b.length&&b[j2]>="0"&&b[j2]<="9")j2++;
      const na=Number(a.slice(i,i2)),nb=Number(b.slice(j,j2));
      if(na!==nb) return na-nb;
      i=i2;j=j2;continue;
    }
    if(ca!==cb) return ca<cb?-1:1;
    i++;j++;
  }
  return (a.length-i)-(b.length-j);
}
function updateStats(){
  els.stats.innerHTML=`Showing <b>${currentFiltered.length}</b> of <b>${rowsFor(tab).length}</b> ${tab}`+(sortKey?` · sorted by ${esc(sortKey)}`:"")+(regexErrorText?` · <b style="color:#f87171">invalid regex: ${esc(regexErrorText)}</b>`:"")+(unknownFields.length?` · <b style="color:#fbbf24">unknown field(s): ${esc(unknownFields.join(", "))}</b>`:"");
}
let lastGeoKey=null;
function renderVirtual(force){
  const cols=COLUMNS[tab];
  colCount=cols.length;
  const frag=document.createDocumentFragment();
  if(!currentFiltered.length){
    const tr=document.createElement("tr");
    const td=document.createElement("td"); td.colSpan=cols.length;
    td.innerHTML='<div class="empty-box">'+(rowsFor(tab).length?('No matching '+esc(tab)+'.'):('No '+esc(tab)+' records in this collection.'))+'<br><button type="button" class="vmore clearbtn">Clear search &amp; filters</button></div>';
    tr.appendChild(td); frag.appendChild(tr);
    els.tbody.replaceChildren(frag);
    lastGeoKey=null;
    updateSortIcons(); updateStats();
    if(!visualMode) els.detail.innerHTML='<div class="empty-box">'+(rowsFor(tab).length?'Select a row or press ↑ / ↓ to navigate.':('No '+esc(tab)+' records in this collection.'))+'</div>';
    return;
  }
  const rows=tableRows;
  const viewH=els.wrap.clientHeight||600;
  const start=Math.max(0,Math.floor(els.wrap.scrollTop/rowH)-OVERSCAN);
  const end=Math.min(rows.length,start+Math.ceil(viewH/rowH)+OVERSCAN*2);
  // Scroll/resize renders of the same window are no-ops; forced renders
  // (apply/selection jumps) always rebuild and refresh stats/icons.
  const geoKey=applyGen+"|"+tab+"|"+start+"|"+end+"|"+rowH+"|"+rows.length;
  if(!force&&geoKey===lastGeoKey) return;
  lastGeoKey=geoKey;
  if(start>0) frag.appendChild(spacerRow(start*rowH));
  for(let i=start;i<end;i++){
    const row=rows[i], rec=row.rec, node=row.node;
    const tr=document.createElement("tr");
    if(row.idx>=0){
      tr.dataset.idx=String(row.idx);
      if(selectedIdx===row.idx) tr.className="selected";
    }
    tr.innerHTML=cols.map(([k])=>{
      if(tableHierarchical&&k==="dn"&&node){
        const kids=node.children.size;
        const toggle=kids
          ?`<span class="table-toggle" data-node="${esc(node.pathKey)}">${node.expanded?"▾":"▸"}</span>`
          :'<span class="table-toggle leaf">·</span>';
        const indent=`<span class="table-indent" style="width:${node.depth*16}px"></span>`;
        return `<td class="dn" title="${esc(rec?rec.dn:node.pathKey)}">${indent}${toggle}${highlight(node.label,k)}</td>`;
      }
      if(tableHierarchical&&!rec){
        const s=k==="type"?"folder":k==="name"&&node?node.count+" key(s)":"";
        return `<td class="mono">${esc(s)}</td>`;
      }
      const v=cellVal(rec,k);const s=(v===undefined||v===null)?"":String(v);
      let ttl=s;
      if(tab==="objects"&&k==="class"&&(rec.object_classes||[]).length)ttl=rec.object_classes.join(", ");
      else if(tab==="events"&&k==="event_id"&&eventMeaning(rec.event_id))ttl=s+" — "+eventMeaning(rec.event_id);
      return `<td class="${tab==="objects"&&k==="dn"?"dn":"mono"}" title="${esc(ttl)}">${highlight(s,k)}</td>`;
    }).join("");
    frag.appendChild(tr);
  }
  if(end<rows.length) frag.appendChild(spacerRow((rows.length-end)*rowH));
  els.tbody.replaceChildren(frag);
  if(force){
    updateSortIcons(); updateStats();
    if(selectedIdx===null&&!visualMode) els.detail.innerHTML='<div class="empty-box">Select a row or press ↑ / ↓ to navigate.</div>';
  }
}
function fmtVal(v){
  if(v===null) return "(null)";
  if(v===undefined||v==="") return "";
  if(Array.isArray(v)) return v.map(fmtVal).filter(x=>x!=="").join(", ");
  if(typeof v==="object"){
    if(v.binary_bytes!==undefined){
      // Binary summary from the report payload: byte count + decoded
      // hint (FILETIME / SID / GUID / DWORD / text / hex preview).
      const parts=[v.binary_bytes+" bytes"];
      if(v.kind) parts.push(v.kind);
      if(v.decoded!==undefined&&v.decoded!==null&&v.decoded!=="")
        parts.push(Array.isArray(v.decoded)?v.decoded.join("\n"):fmtVal(v.decoded));
      if(v.hex) parts.push(v.hex);
      if(v.preview) parts.push(v.preview);
      return parts.join(" · ");
    }
    return Object.entries(v).map(([k2,val])=>k2+": "+fmtVal(val)).join(" · ");
  }
  return fmtTime(v);
}
let lastDetailAttrs=null, lastDetailRec=null, lastDetailFmt=null;
// Multi-valued attributes (pending renames, DNS lists, privileges,
// members, ...) are shown one item per line instead of a single
// comma-joined run that is unreadable in the narrow detail panel.
function cleanDetailText(s){
  // Strip the Windows "\??\" device-namespace prefix from paths.
  return String(s).replace(/\\\?\?\\/g,"");
}
function fmtLines(v){
  if(Array.isArray(v)){
    const out=[];
    for(const item of v){
      if(Array.isArray(item)||(item&&typeof item==="object")) out.push(...fmtLines(item));
      else{const s=cleanDetailText(fmtVal(item)); if(s!=="") out.push(s);}
    }
    return out.length?out:["(empty)"];
  }
  if(v&&typeof v==="object"){
    if(v.binary_bytes!==undefined) return [cleanDetailText(fmtVal(v))];
    return Object.entries(v).map(([k2,val])=>k2+": "+cleanDetailText(fmtVal(val)));
  }
  const s=cleanDetailText(fmtVal(v));
  return s===""?["(empty)"]:[s];
}
function attrCellHtml(name,value,open){
  const lines=fmtLines(value);
  const limit=12, charLimit=600, full=lines.join("\n");
  const render=list=>list.map(l=>'<div class="av-line">'+esc(l)+'</div>').join("");
  if(lines.length<=limit&&full.length<=charLimit)
    return '<td class="av">'+render(lines)+'</td>';
  const shown=open?lines:lines.slice(0,limit);
  let html='<td class="av">'+render(shown);
  if(!open&&lines.length>limit)
    html+='<div class="av-more">… '+(lines.length-limit)+' more item(s)</div>';
  html+=' <button class="vmore" type="button" data-attr="'+esc(name)+'"'
      +(open?' data-open="1"':'')+'>'+(open?"show less":"show more")+'</button></td>';
  return html;
}
function attrBlocks(attrs){
  // Two-column detail table: attribute name | value. Lists get one
  // line per item; very long ones collapse behind "show more".
  lastDetailAttrs=attrs||{};
  let html='<table class="attr-table"><tbody>';
  const keys=Object.keys(attrs||{}).sort();
  if(!keys.length) html+='<tr><td class="av empty" colspan="2">(no attributes)</td></tr>';
  for(const k of keys){
    html+='<tr><td class="ak">'+esc(k)+'</td>'+attrCellHtml(k,attrs[k],false)+'</tr>';
  }
  html+="</tbody></table>";
  return html;
}
let detailRaf=false, detailPending=null;
function showDetail(rec,fmt){
  // Coalesce rapid selection changes (held arrow keys) into one render.
  detailPending=[rec,fmt];
  if(detailRaf) return;
  detailRaf=true;
  requestAnimationFrame(()=>{detailRaf=false;const p=detailPending;detailPending=null;if(p)renderDetail(p[0],p[1]);});
}
function renderDetail(rec,fmt){
  const t=fmt||tab;
  lastDetailRec=rec; lastDetailFmt=t;
  let html=`<div class="dnav"><button type="button" class="dnavbtn" data-dir="-1">‹ Prev</button><button type="button" class="dnavbtn" data-dir="1">Next ›</button><button type="button" class="dnavbtn" data-act="sync">${visualMode?"Show in table":"Show in tree"}</button>${t==="objects"?'<button type="button" class="dnavbtn" data-act="copy">Copy DN</button>':""}</div>`;
  if(t==="objects"){
    html+=`<h3>${esc(rec.dn||objName(rec)||"(no DN)")}</h3><div class="meta">type: ${esc(rec.object_type||"")} · class: ${esc(objClass(rec))}`+
      (rec.object_sid?` · sid: <span class="mono">${esc(rec.object_sid)}</span>`:"")+
      (rec.object_guid?` · guid: <span class="mono">${esc(rec.object_guid)}</span>`:"")+
      (rec.source&&rec.source.source_name?` · source: ${esc(rec.source.source_name)}`:"")+`</div>`;
    html+="<h4>Attributes</h4>"+attrBlocks(rec.attributes);
    const rels=rec.relationships||[];
    if(rels.length){
      html+="<h4>Relationships</h4>"+rels.map(r=>{
        const jump=relDn(r.target)||(sidMap.has(String(r.target||"").trim())?String(r.target):null);
        return `<button type="button" class="rel${jump?" jump":""}"${jump?` data-target="${esc(r.target)}"`:""}>`+
          `<span class="kind">${esc(r.kind)}</span> → ${esc(r.target)}`+
          (jump?` <span class="jump-ico" title="Jump to node">↗</span>`:"")+
          ` <span class="sub">(${esc(r.evidence||"")})</span></button>`;
      }).join("");
    }
  } else if(t==="dns"){
    html+=`<h3>${esc(rec.owner||"")}</h3><div class="meta">zone: ${esc(rec.zone||".")} · type: ${esc(rec.type||"")} · class: ${esc(rec.class||"")} · ttl: ${esc(rec.ttl==null?"":rec.ttl)}${rec.timestamp?` · ${esc(fmtTime(rec.timestamp))}`:""}</div>`;
    html+="<h4>RDATA</h4>"+attrBlocks(rec.rdata||{});
  } else {
    html+=`<h3>${esc(eventInfoText(rec.event_id))} · ${esc(rec.channel||"")}</h3><div class="meta">${esc(fmtTime(rec.timestamp))} · ${esc(rec.provider||"")} · ${esc(rec.computer||"")} · level: ${esc(rec.level==null?"":rec.level)}</div>`;
    html+="<h4>Event data</h4>"+attrBlocks(rec.data||{});
  }
  els.detail.innerHTML=html;
  els.detail.scrollTop=0;
}
/* ---------- Directory tree visualizer ---------- */
function splitDn(dn){
  if(!dn) return [];
  // Registry-hive paths are backslash-separated, already root-first
  // (sam\SAM\Domains\...) -- do NOT reverse them the way leaf-first
  // DNs below need. Key names are plain segments (no "attr=value"
  // RDNs) but may contain commas (e.g. display modes "1600,1200").
  if(dn.indexOf("\\")>=0 && dn.indexOf("=")<0) return dn.split("\\");
  if(dn.indexOf("\\")<0) return dn.split(",").reverse();
  const parts=[]; let cur="", esc=false;
  for(const ch of (dn||"")){
    if(esc){cur+=ch;esc=false;continue;}
    if(ch==="\\"){cur+=ch;esc=true;continue;}
    if(ch===","){parts.push(cur);cur="";continue;}
    cur+=ch;
  }
  if(cur) parts.push(cur);
  return parts.reverse(); // DN is leaf-first; tree walks root-first.
}
function unescapeRdn(s){
  if(s.indexOf("\\")<0) return s;
  return s.replace(/\\([0-9a-fA-F]{2})/g,(_,h)=>String.fromCharCode(parseInt(h,16)))
          .replace(/\\(.)/g,"$1");
}
function rdnLabel(rdn){
  const i=rdn.indexOf("=");
  if(i<0) return rdn.trim();
  return rdn.slice(0,i).trim().toUpperCase()+"="+unescapeRdn(rdn.slice(i+1).trim());
}
function rdnKey(rdn){
  const i=rdn.indexOf("=");
  const attr=i<0?"":rdn.slice(0,i).trim().toUpperCase();
  const val=i<0?rdn:rdn.slice(i+1).trim();
  return attr+":"+unescapeRdn(val).toLowerCase();
}
function nodeKind(rdn,obj){
  const attr=(((rdn||"").match(/^\s*([^=]+)=/)||[])[1]||"").trim().toUpperCase();
  if(attr==="DC") return "domain";
  if(attr==="OU") return "ou";
  if(obj){
    const ot=obj.object_type||"";
    if(ot==="gpo") return "gpo";
    if(ot==="user"||ot==="local_user") return "user";
    if(ot==="group"||ot==="local_group") return "group";
    if(ot==="computer") return "computer";
    const cs=obj.object_classes||[];
    // Exact "group" only: /group/i also matches groupPolicyContainer (GPOs).
    if(cs.includes("group")) return "group";
    if(cs.some(c=>/computer/i.test(c))) return "computer";
    if(attr==="CN"&&cs.some(c=>/user|person/i.test(c))) return "user";
  }
  return "container";
}
function treeTabKind(){
  return tab==="dns"?"dns":tab==="events"?"events":"objects";
}
function treeSourceForTab(){
  // Always the filtered set: falling back to all records when a search
  // matches nothing made the tree ignore empty search results entirely.
  if(tab==="dns") return dnsFiltered;
  if(tab==="events") return eventsFiltered;
  return objectsFiltered;
}
function makeTreeNode(parent,key,label,kind,fmt,pk){
  let child=parent.children.get(key);
  if(!child){
    // Default: expand level 1 (the per-file roots) only; deeper levels
    // stay collapsed until the user opens them.
    child={id:"n"+(nodeSeq++),label,objs:[],children:new Map(),childObjCount:0,
           kind,depth:parent.depth+1,expanded:parent.depth<0,parent,pathKey:pk,fmt};
    parent.children.set(key,child);
    treeByPath.set(pk,child);
  }
  return child;
}
// Hive records are regrouped in visual mode under their source file
// (sam / security / system) into analyst categories (Users, Services,
// Network, USB devices, Shimcache, LSA Secrets, ...) instead of the raw
// registry hierarchy. Non-hive records keep their DN tree.
function visualParts(rec){
  const t=rec.object_type||"";
  const dn=String(rec.dn||"");
  const isHive=dn.indexOf("\\")>=0&&dn.indexOf("=")<0;
  const SEMANTIC={"local_user":1,"local_group":1,"domain_policy":1,
    "windows_service":1,"driver":1,"network_interface":1,"usb_device":1,
    "network_share":1,"shimcache_entry":1,"bam_entry":1,"lsa_secret":1,
    "lsa_policy":1,"security_account":1,"cached_logons":1,"computer":1,
    "lsa_config":1,"safeboot_group":1,"mounted_devices":1};
  if(!isHive&&!SEMANTIC[t]) return null;
  const file=rec.source&&rec.source.source_name?String(rec.source.source_name):"hive";
  const leaf=dn.split("\\").pop()||dn;
  const F=(label,key,kind)=>({key,label,kind:kind||"container"});
  // Key matches rdnKey(fileName) so the hive-root object (dn == file
  // name, handled by the plain path logic) merges into this same root.
  const filePart=F(file,":"+file.toLowerCase(),"file");
  const attr=(n)=>{const v=firstAttr(rec,n);return v==null?"":String(v);};
  const nameOr=(n,fallback)=>attr(n)||fallback;
  switch(t){
    case "local_user":
      return [filePart,F("Users","cat:users"),F(nameOr("sAMAccountName",leaf),"u:"+leaf.toLowerCase(),"user")];
    case "local_group":
      return [filePart,F("Groups","cat:groups"),F(nameOr("sAMAccountName",leaf),"g:"+leaf.toLowerCase(),"group")];
    case "domain_policy":
      return [filePart,F("Password Policy","cat:password-policy")];
    case "windows_service":
      return [filePart,F("Services","cat:services"),F(nameOr("serviceName",leaf),"s:"+leaf.toLowerCase(),"container")];
    case "driver":
      return [filePart,F("Drivers","cat:drivers"),F(nameOr("serviceName",leaf),"d:"+leaf.toLowerCase(),"container")];
    case "network_interface":
      return [filePart,F("Network","cat:network"),F(nameOr("ipAddress",leaf),"n:"+leaf.toLowerCase(),"container")];
    case "usb_device":
      return [filePart,F("USB devices","cat:usb"),F(nameOr("serialNumber",leaf),"usb:"+dn.toLowerCase(),"container")];
    case "network_share":
      return [filePart,F("Shares","cat:shares"),F(nameOr("shareName",leaf),"sh:"+leaf.toLowerCase(),"container")];
    case "shimcache_entry":
      return [filePart,F("Shimcache","cat:shimcache"),F(nameOr("executablePath",leaf),"sc:"+leaf.toLowerCase(),"record")];
    case "bam_entry":
      return [filePart,F("BAM","cat:bam"),F(nameOr("userSid","unknown"),"bamuser:"+nameOr("userSid","unknown").toLowerCase(),"container"),F(nameOr("executablePath",leaf),"bam:"+dn.toLowerCase(),"record")];
    case "lsa_secret":
      return [filePart,F("LSA Secrets","cat:lsa-secrets"),F(nameOr("secretName",leaf),"sec:"+leaf.toLowerCase(),"container")];
    case "lsa_policy":
      return [filePart,F("Security Policy","cat:security-policy"),F(nameOr("domainName","Policy"),"pol:main","domain")];
    case "security_account":
      return [filePart,F("Security Policy","cat:security-policy"),F("Accounts","pol:accounts"),F(nameOr("accountSid",leaf),"sa:"+leaf.toLowerCase(),"container")];
    case "cached_logons":
      return [filePart,F("Cached Logons","cat:cache")];
    case "computer":
      return [filePart,F("Machine","cat:machine"),F(nameOr("hostname",leaf),"pc:"+leaf.toLowerCase(),"computer")];
    case "lsa_config":
      return [filePart,F("Security","cat:security"),F("LSA (SYSTEM)","lsa:system","container")];
    case "safeboot_group":
      return [filePart,F("SafeBoot","cat:safeboot"),F(nameOr("safeBootGroup",leaf),"sb:"+leaf.toLowerCase(),"container")];
    case "mounted_devices":
      return [filePart,F("Mounted Devices","cat:mounted")];
  }
  if(isHive){
    // Generic registry keys split into Readable (intel-bearing values)
    // vs Malformed (binary/empty junk only), classified at parse time;
    // older collections without the attribute fall back to inspecting
    // the decoded values shipped in this payload.
    let bucket=attr("readability");
    if(bucket!=="Readable"&&bucket!=="Malformed"){
      bucket="Malformed";
      const bag=rec.attributes||{};
      let hasValue=false;
      for(const k of Object.keys(bag)){
        if(k==="last_write_time") continue;
        const vals=bag[k]||[];
        for(const v of vals){
          if(typeof v==="string"&&v.trim()) bucket="Readable";
          else if(typeof v==="number") bucket="Readable";
          else if(Array.isArray(v)&&v.some(x=>typeof x==="string"&&x.trim())) bucket="Readable";
          if(v!==null&&v!==undefined&&v!=="") hasValue=true;
        }
      }
      if(!hasValue) bucket="Readable";
    }
    const segs=splitDn(dn).filter((s,i)=>!(i===0&&s.toLowerCase()===file.toLowerCase()));
    return [filePart,F("Registry","cat:registry"),
            F(bucket,"cat:registry-"+bucket.toLowerCase())].concat(
      segs.map(s=>({key:rdnKey(s),label:rdnLabel(s),kind:nodeKind(s,rec)})));
  }
  return null;
}
function buildTree(source,kind){
  const src=source||objects;
  const fmt=kind||"objects";
  treeKind=fmt;
  const rootLabel=fmt==="dns"?"DNS zones":fmt==="events"?"Event log":"Directory";
  treeRoot={id:"n0",label:rootLabel,fmt,children:new Map(),objs:[],childObjCount:0,
            kind:"root",depth:-1,expanded:true,parent:null,pathKey:""};
  nodeSeq=1; treeByPath=new Map();
  const rdnCache=new Map(), kindCache=new Map();
  // Multi-file collections (e.g. sam + security + system hives merged
  // into one report) get one root node per source file, so each file's
  // tree stays separated instead of flattening into a single list.
  // Single-file collections keep the plain DN tree unchanged.
  const fileSet=new Set();
  let hivePresent=false;
  if(fmt==="objects"){
    for(const rec of src){
      const fl=rec&&rec.source&&rec.source.source_name?String(rec.source.source_name):"";
      if(fl) fileSet.add(fl);
      if(rec&&String(rec.dn||"").indexOf("\\")>=0
         &&String(rec.dn||"").indexOf("=")<0) hivePresent=true;
    }
  }
  treeFileLabels=(fileSet.size>1||hivePresent)?[...fileSet]:[];
  treeFileRoots=treeFileLabels.length>0;
  for(const rec of src){
    let path;
    if(fmt==="dns"){
      const zone=rec.zone||".", owner=rec.owner||"(no owner)", type=String(rec.type||"?");
      path=[{key:"z:"+zone.toLowerCase(),label:zone,kind:"domain"},
            {key:"o:"+owner.toLowerCase(),label:owner,kind:"container"},
            {key:"r:"+type,label:type,kind:"record"}];
    } else if(fmt==="events"){
      const ch=rec.channel||"(no channel)", prov=rec.provider||"(no provider)";
      const id="Event "+(rec.event_id==null?"?":String(rec.event_id));
      path=[{key:"c:"+ch.toLowerCase(),label:ch,kind:"container"},
            {key:"p:"+prov.toLowerCase(),label:prov,kind:"ou"},
            {key:"e:"+id,label:id,kind:"record"}];
    } else {
      const visual=visualParts(rec);
      if(visual){
        path=visual;
      } else {
      const segs=splitDn(rec.dn||"");
      path=segs.map(rdn=>{
        let ent=rdnCache.get(rdn);
        if(!ent){ent={key:rdnKey(rdn),label:rdnLabel(rdn)};rdnCache.set(rdn,ent);}
        const ck=rdn+"|"+(rec.object_type||"");
        let kind=kindCache.get(ck);
        if(kind===undefined){kind=nodeKind(rdn,rec);kindCache.set(ck,kind);}
        return {key:ent.key,label:ent.label,kind};
      });
      const srcName=rec.source&&rec.source.source_name?String(rec.source.source_name):"";
      const isFileSeg=srcName&&segs.length===1
        &&String(segs[0]).trim().toLowerCase()===srcName.toLowerCase();
      if(!path.length||(path.length===1&&!path[0].label.includes("=")&&!isFileSeg)){
        // Non-DN identifiers (BloodHound "NAME@DOMAIN", sqlite row ids,
        // empty DNs) would otherwise flatten into one misleading root list.
        const type=rec.object_type||"unknown", leaf=rec.dn||"(empty DN)";
        path=[{key:"nodn",label:"(no DN)",kind:"container"},
              {key:"nodntype:"+type,label:type,kind:"container"},
              {key:"nodnleaf:"+leaf.toLowerCase(),label:leaf,kind:nodeKind("",rec)}];
      }
      if(treeFileRoots){
        // Separate this record under its source file's root node. Hive
        // paths already start with the file name (sam\SAM\...), so that
        // segment becomes the file root instead of being duplicated.
        const fl=rec.source&&rec.source.source_name?String(rec.source.source_name):"";
        if(fl&&fileSet.has(fl)){
          const head=segs.length?String(segs[0]).trim():"";
          if(head.toLowerCase()===fl.toLowerCase()&&path.length){
            path[0]={key:path[0].key,label:fl,kind:"file"};
          } else {
            path.unshift({key:"file:"+fl.toLowerCase(),label:fl,kind:"file"});
          }
        }
      }
      }
    }
    let node=treeRoot, pk="";
    for(const part of path){
      pk=pk?pk+"|"+part.key:part.key;
      node=makeTreeNode(node,part.key,part.label,part.kind,fmt,pk);
    }
    node.objs.push(rec);
    if(fmt==="objects"&&path.length) node.kind=path[path.length-1].kind;
  }
  // Badge semantics: childObjCount is the total number of objects in
  // this node's subtree (all levels below it), excluding the node's own
  // objects. Intermediate container levels (e.g. DeviceClasses, file
  // roots) hold no records themselves, so a one-level count would
  // wrongly show 0 for them.
  (function count(n){
    if(n.fmt==="objects"&&n.depth>=0&&n.kind!=="file"){
      if(n.objs.length) n.kind=nodeKind(n.label,n.objs[0]);
      else{
        const a=(String(n.label).match(/^([^=]+)=/)||[])[1];
        if(a&&a.trim().toUpperCase()==="CN") n.kind="container";
      }
    }
    // Cache sorted children once in this same walk: rebuildFlat runs on
    // every toggle/search and re-sorting every parent each time dominated
    // tree updates at 30k nodes.
    n._kids=n.children.size
      ?[...n.children.values()].map(c=>({c,s:c.label.toLowerCase()}))
        .sort((x,y)=>natCmp(x.s,y.s)).map(x=>x.c)
      :[];
    n._vis=true; n._objs=n.objs;
    let t=n.objs.length;
    for(const c of n.children.values()) t+=count(c);
    n.childObjCount=t-n.objs.length;
    return t;
  })(treeRoot);
  treeBuilt=true;
  rebuildFlat();
  treeSelectedId=treeFlat.length?treeFlat[0].node.id:null;
}
function treeFullForTab(){
  if(tab==="dns") return dnsRecords;
  if(tab==="events") return events;
  return objects;
}
function ensureTreeBuilt(){
  // The tree is built once per tab kind from ALL records and cached across
  // tab switches; filtering then marks visibility/counts in place using the
  // generation stamps passes() leaves on matched records. Rebuilding the
  // whole tree from the filtered set on every keystroke cost ~200ms at 30k.
  const kind=treeTabKind();
  if(treeBuilt&&treeKind!==kind){
    treeCache[treeKind]={root:treeRoot,byPath:treeByPath,flat:treeFlat,seq:nodeSeq,sel:treeSelectedId,fileRoots:treeFileRoots,fileLabels:treeFileLabels};
    const cached=treeCache[kind];
    if(cached){
      treeRoot=cached.root; treeByPath=cached.byPath; treeFlat=cached.flat;
      nodeSeq=cached.seq; treeSelectedId=cached.sel; treeKind=kind;
      treeFileRoots=!!cached.fileRoots; treeFileLabels=cached.fileLabels||[];
    } else {
      buildTree(treeFullForTab(),kind);
      treeCache[kind]={root:treeRoot,byPath:treeByPath,flat:treeFlat,seq:nodeSeq,sel:treeSelectedId,fileRoots:treeFileRoots,fileLabels:treeFileLabels};
    }
  } else if(!treeBuilt){
    buildTree(treeFullForTab(),kind);
    treeCache[kind]={root:treeRoot,byPath:treeByPath,flat:treeFlat,seq:nodeSeq,sel:treeSelectedId,fileRoots:treeFileRoots,fileLabels:treeFileLabels};
  }
  applyTreeFilter();
}
function applyTreeFilter(){
  (function mark(n){
    let list=n.objs;
    if(n.objs.length){
      list=[];
      for(const rec of n.objs) if(rec._m===applyGen) list.push(rec);
    }
    n._objs=list;
    let vis=list.length>0, subtree=list.length;
    for(const c of n.children.values()){
      subtree+=mark(c);
      if(c._vis) vis=true;
    }
    n._vis=vis;
    // Badge = objects in the whole subtree below this node (not just
    // the immediate child level), matching buildTree's count().
    n.childObjCount=subtree-list.length;
    return subtree;
  })(treeRoot);
}
function nodeMeta(node){
  const list=node._objs||node.objs;
  if(!list.length) return "";
  const rec=list[0];
  if(node.fmt==="dns") return rdataText(rec.rdata,rec.type)+" ("+(rec.type||"")+")";
  if(node.fmt==="events") return String(rec.provider||"")+" · "+String(rec.computer||"");
  const nm=objName(rec);
  return nm===node.label?"":nm;
}
function sortedChildren(node){
  return node._kids||[...node.children.values()].sort((a,b)=>
    a.label.localeCompare(b.label,undefined,{numeric:true,sensitivity:"base"}));
}
function rebuildFlat(){
  treeFlat=[];
  const stack=[];
  // Seed in reverse so LIFO pop yields sorted order at the root too
  // (multi-file roots: sam before security before system).
  const roots=sortedChildren(treeRoot);
  for(let i=roots.length-1;i>=0;i--) if(roots[i]._vis!==false) stack.push(roots[i]);
  while(stack.length){
    const node=stack.pop();
    if(node._vis===false) continue;
    treeFlat.push({node});
    if(node.expanded){
      const kids=sortedChildren(node);
      for(let i=kids.length-1;i>=0;i--) if(kids[i]._vis!==false) stack.push(kids[i]);
    }
  }
  if(els.treeCount) els.treeCount.textContent=treeFlat.length+" visible · "+(nodeSeq-1)+" nodes";
}
function treeIndex(){return treeFlat.findIndex(e=>e.node.id===treeSelectedId);}
function ensureTreeSelection(){
  if(!treeFlat.some(e=>e.node.id===treeSelectedId))
    treeSelectedId=treeFlat.length?treeFlat[0].node.id:null;
}
function ensureTreeVisible(i){
  const v=els.treeWrap, top=i*treeRowH, bottom=top+treeRowH;
  if(top<v.scrollTop) v.scrollTop=top;
  else if(bottom>v.scrollTop+v.clientHeight) v.scrollTop=bottom-v.clientHeight;
}
function scheduleTreeRender(){
  if(treeRafPending) return;
  treeRafPending=true;
  requestAnimationFrame(()=>{treeRafPending=false;renderTreeVirtual();});
}
function renderTreeVirtual(){
  if(!visualMode) return;
  const v=els.treeWrap;
  if(!treeFlat.length){
    const total=treeKind==="dns"?dnsRecords.length:treeKind==="events"?events.length:objects.length;
    els.treeInner.style.height="auto";
    els.treeInner.innerHTML='<div class="empty-box" style="padding-top:24px">'+(total?"No matching records.":"No "+esc(treeKind)+" records in this collection.")+'<br><button type="button" class="vmore clearbtn">Clear search &amp; filters</button></div>';
    return;
  }
  els.treeInner.style.height=(treeFlat.length*treeRowH)+"px";
  const start=Math.max(0,Math.floor(v.scrollTop/treeRowH)-OVERSCAN);
  const end=Math.min(treeFlat.length,start+Math.ceil(v.clientHeight/treeRowH)+OVERSCAN*2);
  const frag=document.createDocumentFragment();
  for(let i=start;i<end;i++){
    const node=treeFlat[i].node;
    const row=document.createElement("div");
    row.className="tree-row"+(i%2?" odd":"")+(node.id===treeSelectedId?" selected":"")+(node.kind==="file"?" fileroot":"");
    row.dataset.idx=i; row.style.top=(i*treeRowH)+"px";
    const kids=node.children.size;
    row.setAttribute("role","treeitem");
    row.setAttribute("aria-selected",node.id===treeSelectedId?"true":"false");
    if(kids) row.setAttribute("aria-expanded",node.expanded?"true":"false");
    row.innerHTML=`<span class="tw" style="width:${node.depth*18}px"></span>`+
      `<span class="toggle${kids?"":" leaf"}">${kids?(node.expanded?"▾":"▸"):"·"}</span>`+
      `<span class="ico tk-${node.kind}">${node.kind==="file"?"▦":node.kind==="domain"?"◉":node.kind==="ou"?"▣":node.kind==="user"?"●":node.kind==="group"?"◍":node.kind==="computer"?"▤":node.kind==="gpo"?"❖":"◆"}</span>`+
      `<span class="tlabel">${esc(node.label)}</span>`+
      ((node._objs||node.objs).length?`<span class="tmeta">${esc(nodeMeta(node))}</span>`:"")+
      // Badge = total objects in this node's subtree (all levels inside).
      `<span class="objcount${node.childObjCount?"":" zero"}" title="${node.childObjCount} object(s) inside">${node.childObjCount}</span>`;
    frag.appendChild(row);
  }
  els.treeInner.replaceChildren(frag);
}
let detailShowAll=false;
function showTreeSelection(){
  const item=treeFlat.find(e=>e.node.id===treeSelectedId);
  if(!item){els.detail.innerHTML='<div class="empty-box">Select a row or press ↑ / ↓ to navigate.</div>';return;}
  const node=item.node;
  const list=node._objs||node.objs;
  const cap=detailShowAll?list.length:40;
  if(list.length>1){
    let html=`<h3>${esc(node.label)}</h3><div class="meta">level: ${node.depth} · ${list.length} records at this node · objects inside: ${node.childObjCount}</div><h4>Records</h4>`;
    html+=list.slice(0,cap).map((rec,i)=>{
      const txt=node.fmt==="dns"?(esc(rec.owner||"")+" "+esc(rec.type||"")+" "+esc(rdataText(rec.rdata,rec.type)))
        :node.fmt==="events"?(esc(rec.event_id==null?"?":rec.event_id)+" · "+esc(fmtTime(rec.timestamp))+" · "+esc(rec.channel||""))
        :esc(rec.dn||"(no DN)");
      return `<button type="button" class="rel recitem" data-rec="${i}">${txt}</button>`;
    }).join("");
    if(list.length>cap) html+=`<button type="button" class="rel morebtn">Show all ${list.length} records</button>`;
    els.detail.innerHTML=html; els.detail.scrollTop=0; return;
  }
  if(list.length){showDetail(list[0],node.fmt||"objects");return;}
  if(node.objs.length){showDetail(node.objs[0],node.fmt||"objects");return;}
  const path=[];
  for(let p=node;p&&p!==treeRoot;p=p.parent) path.unshift(p.label);
  let html=`<h3>${esc(node.label)}</h3><div class="meta">level: ${node.depth} · child nodes: ${node.children.size} · objects inside: ${node.childObjCount} · own objects: ${list.length} · path: ${esc(path.join(" › "))}</div>`;
  if(node.children.size){
    const kids=sortedChildren(node);
    html+="<h4>Child nodes</h4>"+kids.slice(0,cap)
      .map(c=>`<button type="button" class="rel jumpnode" data-path="${esc(c.pathKey)}" data-label="${esc(c.label)}">${esc(c.label)} <span class="sub">(${c.children.size} children)</span></button>`).join("");
    if(kids.length>cap) html+=`<button type="button" class="rel morebtn">Show all ${kids.length} child nodes</button>`;
  }
  els.detail.innerHTML=html; els.detail.scrollTop=0;
}
function setAllExpanded(value){
  (function walk(n){for(const c of n.children.values()){c.expanded=value;walk(c);}})(treeRoot);
  rebuildFlat(); ensureTreeSelection(); els.treeWrap.scrollTop=0; renderTreeVirtual();
}
function relDn(target){
  // Relationships arrive as plain DNs or [LDAP://<dn>;<flags>].
  let s=String(target||"").trim();
  if(s.startsWith("[")&&s.endsWith("]")) s=s.slice(1,-1);
  s=s.replace(/^LDAP:\/\//i,"").replace(/;\d+$/,"").trim();
  return /^\s*[^=,]+=/.test(s)?s:null;
}
let toastTimer=null;
function showToast(msg){
  if(!els.toast) return;
  els.toast.textContent=msg; els.toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer=setTimeout(()=>els.toast.classList.remove("show"),3200);
}
function goToPathKey(pk,display,silent){
  let node=treeByPath.get(pk);
  if(!node){
    // Longest matching prefix when the exact leaf is not in the collection.
    const parts=pk.split("|");
    for(let n=parts.length-1;n>0;n--){
      const k=parts.slice(0,n).join("|");
      if(treeByPath.has(k)){node=treeByPath.get(k);break;}
    }
  }
  if(!node){if(!silent)showToast("Target node not in this collection: "+(display||pk));return false;}
  const wasFilteredOut=node._vis===false;
  for(let p=node;p&&p!==treeRoot;p=p.parent){p.expanded=true;p._vis=true;}
  rebuildFlat();
  treeSelectedId=node.id; detailShowAll=false;
  const i=treeIndex();
  if(i>=0) els.treeWrap.scrollTop=Math.max(0,i*treeRowH-Math.floor(els.treeWrap.clientHeight/2));
  renderTreeVirtual(); showTreeSelection();
  if(wasFilteredOut) showToast("Target is outside the current filter: "+(display||pk));
  return true;
}
function goToDn(dn,fileLabel){
  const segs=splitDn(dn||"");
  const keys=segs.map(rdnKey).join("|");
  if(treeFileRoots){
    // Hive objects live under visual category paths; a bare DN can
    // still resolve through the generic Registry category.
    const vparts=visualParts({dn:dn,object_type:"registry_key",
      attributes:{},source:{source_name:segs.length?String(segs[0]):""}});
    if(vparts){
      const vpk=vparts.map(p=>p.key).join("|");
      if(treeByPath.has(vpk)&&goToPathKey(vpk,dn,true)) return true;
    }
    // In multi-file trees each path sits under its file root; try the
    // caller's file first, then the plain path (hives already start
    // with the file name), then any other file root.
    const head=segs.length?String(segs[0]).trim().toLowerCase():"";
    const fl=fileLabel?String(fileLabel):"";
    if(fl&&head!==fl.toLowerCase()
       &&goToPathKey("file:"+fl.toLowerCase()+"|"+keys,dn,true)) return true;
    if(goToPathKey(keys,dn,true)) return true;
    for(const label of treeFileLabels){
      if(head===label.toLowerCase()) continue;
      if(fl&&label.toLowerCase()===fl.toLowerCase()) continue;
      if(goToPathKey("file:"+label.toLowerCase()+"|"+keys,dn,true)) return true;
    }
    showToast("Target node not in this collection: "+dn);
    return false;
  }
  return goToPathKey(keys,dn);
}
function goToVisual(rec){
  const parts=visualParts(rec);
  if(!parts) return false;
  const pk=parts.map(p=>p.key).join("|");
  if(!treeByPath.has(pk)) return false;
  return goToPathKey(pk,rec.dn||"");
}
function followRelation(target){
  let dn=relDn(target), fileLabel="", bySid=null;
  if(!dn){
    // BloodHound relationships reference SIDs, not DNs.
    bySid=sidMap.get(String(target||"").trim());
    if(bySid){dn=bySid.dn;fileLabel=(bySid.source&&bySid.source.source_name)||"";}
  }
  if(!dn){showToast("Target not in this collection: "+String(target||""));return;}
  if(!visualMode) setVisual(true);
  if(!treeBuilt) ensureTreeBuilt();
  if(bySid&&goToVisual(bySid)) return;
  goToDn(dn,fileLabel);
}
function showInTree(rec,fmt){
  const f=fmt||tab;
  if(tab!==f){tab=f;buildTabs();buildHeader();apply();}
  if(!visualMode) setVisual(true);
  if(f==="dns"){
    goToPathKey("z:"+(rec.zone||".").toLowerCase()+"|o:"+(rec.owner||"").toLowerCase()+"|r:"+(rec.type||"?"),rec.owner||"");
  } else if(f==="events"){
    goToPathKey("c:"+(rec.channel||"(no channel)").toLowerCase()+"|p:"+(rec.provider||"(no provider)").toLowerCase()+"|e:Event "+(rec.event_id==null?"?":rec.event_id),rec.channel||"");
  } else {
    if(!goToVisual(rec)) goToDn(rec.dn||"", (rec.source&&rec.source.source_name)||"");
  }
}
function showInTable(rec,fmt){
  const f=fmt||"objects";
  if(tab!==f){tab=f;buildTabs();buildHeader();}
  apply();
  const idx=currentFiltered.indexOf(rec);
  if(idx<0){showToast("Record is outside the current filter — clear search to show it in the table");return;}
  selectedIdx=idx;
  if(visualMode) setVisual(false);
  ensureVisible(idx);
  renderVirtual(true);
  showDetail(rec,f);
}
function selectTableIndex(idx){
  selectedIdx=idx;
  ensureVisible(idx);
  const row=els.tbody.querySelector('tr[data-idx="'+idx+'"]');
  if(row){
    els.tbody.querySelectorAll("tr.selected").forEach(r=>r.classList.remove("selected"));
    row.classList.add("selected");
  } else {
    renderVirtual(true);
  }
  showDetail(currentFiltered[idx]);
}
function clearFilters(){
  els.q.value=""; els.fType.value=""; els.fClass.value=""; els.scope.value="all";
  selectedIdx=null; treeSelectedId=null;
  apply();
}
function copyText(txt,label){
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(txt).then(()=>showToast("Copied "+label),
      ()=>showToast("Copy failed — select the text and copy manually"));
  } else showToast("Copy unavailable in this browser context");
}
function copyDetailText(){
  const rec=lastDetailRec;
  if(!rec) return;
  if(lastDetailFmt==="objects") copyText(rec.dn||objName(rec),"DN");
  else if(lastDetailFmt==="dns") copyText((rec.owner||"")+" "+(rec.type||"")+" "+rdataText(rec.rdata,rec.type),"record");
  else copyText([fmtTime(rec.timestamp),rec.channel||"",rec.event_id==null?"":rec.event_id].join(" "),"event");
}
els.detail.addEventListener("click",(e)=>{
  const nav=e.target.closest(".dnavbtn");
  if(nav){
    if(nav.dataset.dir){
      const d=Number(nav.dataset.dir);
      if(visualMode) moveTree(d);
      else if(currentFiltered.length){
        const idx=selectedIdx===null?(d>0?0:currentFiltered.length-1)
          :Math.min(Math.max(selectedIdx+d,0),currentFiltered.length-1);
        selectTableIndex(idx);
      }
      return;
    }
    if(nav.dataset.act==="sync"&&lastDetailRec){
      if(visualMode) showInTable(lastDetailRec,lastDetailFmt);
      else showInTree(lastDetailRec,lastDetailFmt);
      return;
    }
    if(nav.dataset.act==="copy"){copyDetailText();return;}
    return;
  }
  const vm=e.target.closest(".vmore");
  if(vm){
    const td=vm.closest("td"), key=vm.dataset.attr;
    if(td&&lastDetailAttrs&&key in lastDetailAttrs)
      td.outerHTML=attrCellHtml(key,lastDetailAttrs[key],vm.dataset.open!=="1");
    return;
  }
  const mb=e.target.closest(".morebtn");
  if(mb){detailShowAll=true;showTreeSelection();return;}
  const jn=e.target.closest(".rel.jumpnode");
  if(jn){goToPathKey(jn.dataset.path,jn.dataset.label);return;}
  const ri=e.target.closest(".rel.recitem");
  if(ri){
    const item=treeFlat.find(x=>x.node.id===treeSelectedId);
    const rec=item&&(item.node._objs||item.node.objs)[Number(ri.dataset.rec)];
    if(rec) showDetail(rec,item.node.fmt||"objects");
    return;
  }
  const rel=e.target.closest(".rel.jump");
  if(rel) followRelation(rel.dataset.target);
});
function setVisual(on){
  visualMode=on;
  els.visualBtn.classList.toggle("active",on);
  els.visualBtn.setAttribute("aria-pressed",on?"true":"false");
  els.visualBtn.textContent=on?"🌳 Table":"🌳 Visual";
  els.wrap.style.display=on?"none":"";
  els.divider.style.display=on?"none":"";
  els.treePanel.classList.toggle("hidden",!on);
  if(on){
    ensureTreeBuilt();
    rebuildFlat(); ensureTreeSelection();
    els.treeWrap.scrollTop=0;
    renderTreeVirtual(); showTreeSelection();
  } else if(selectedIdx!==null){
    showDetail(currentFiltered[selectedIdx]);
  } else {
    els.detail.innerHTML='<div class="empty-box">Select a row or press ↑ / ↓ to navigate.</div>';
  }
  updateTableControls();
  if(!on) renderVirtual(true);
  syncHashSoon();
}
els.visualBtn.onclick=()=>setVisual(!visualMode);
$("tableExpandAll").onclick=()=>setTableExpanded(true);
$("tableCollapseAll").onclick=()=>setTableExpanded(false);
if(els.clearBtn) els.clearBtn.onclick=()=>clearFilters();
$("expandAll").onclick=()=>setAllExpanded(true);
$("collapseAll").onclick=()=>setAllExpanded(false);
els.treeWrap.addEventListener("scroll",scheduleTreeRender,{passive:true});
let resizeTimer=null;
window.addEventListener("resize",()=>{clearTimeout(resizeTimer);resizeTimer=setTimeout(()=>{measureRowHeight();scheduleRender();scheduleTreeRender();},120);});
function toggleTreeRow(i){
  const node=treeFlat[i].node;
  if(!node.children.size) return;
  node.expanded=!node.expanded;
  rebuildFlat(); treeSelectedId=node.id; detailShowAll=false;
  els.treeWrap.scrollTop=Math.min(els.treeWrap.scrollTop,Math.max(0,(i-3)*treeRowH));
  renderTreeVirtual(); showTreeSelection();
}
function selectTreeRow(i){
  treeSelectedId=treeFlat[i].node.id; detailShowAll=false;
  // Update classes in place: replacing the row on click would detach the node
  // before the browser could fire dblclick on it.
  els.treeInner.querySelectorAll(".tree-row.selected").forEach(r=>r.classList.remove("selected"));
  const row=els.treeInner.querySelector('.tree-row[data-idx="'+i+'"]');
  if(row) row.classList.add("selected");
  showTreeSelection();
}
els.treeInner.addEventListener("click",(e)=>{
  const cb=e.target.closest(".clearbtn");
  if(cb){clearFilters();return;}
  const row=e.target.closest(".tree-row");
  if(!row) return;
  const i=Number(row.dataset.idx), node=treeFlat[i].node;
  if(e.target.classList.contains("toggle")&&node.children.size){
    toggleTreeRow(i);
    return;
  }
  selectTreeRow(i);
});
els.treeInner.addEventListener("dblclick",(e)=>{
  if(e.target.classList&&e.target.classList.contains("toggle")) return;
  const row=e.target.closest(".tree-row");
  if(!row) return;
  e.preventDefault();
  toggleTreeRow(Number(row.dataset.idx));
});
// Leading-and-trailing throttle: a single keystroke applies immediately,
// bursts coalesce into one trailing pass so huge collections never queue up
// one full scan per character.
let searchTimer=null, searchDirty=false;
function requestApply(){
  selectedIdx=null;
  if(searchTimer){searchDirty=true;return;}
  apply();
  searchTimer=setTimeout(()=>{
    searchTimer=null;
    if(searchDirty){searchDirty=false;apply();}
  },40);
}
// One listener per control type: registering both input+change on selects
// and checkboxes ran the full filter twice per interaction.
els.q.addEventListener("input",requestApply);
["regex","caseSel","scope","fType","fClass"].forEach(id=>{
  $(id).addEventListener("change",requestApply);
});
// Delegated clicks work with virtual rows (which are recreated on scroll).
els.tbody.addEventListener("click",(e)=>{
  const cb=e.target.closest(".clearbtn");
  if(cb){clearFilters();return;}
  const tg=e.target.closest(".table-toggle[data-node]");
  if(tg){
    const node=tableNodeByPath.get(tg.dataset.node);
    if(node&&node.children.size){
      node.expanded=!node.expanded;
      rebuildTableFlat(); renderVirtual(true);
    }
    return;
  }
  // Don't steal clicks that were actually text selections (rebuilding the
  // tbody would destroy the selection the user is making).
  if(window.getSelection&&window.getSelection().toString()) return;
  const tr=e.target.closest("tr[data-idx]");
  if(!tr) return;
  const idx=Number(tr.dataset.idx);
  if(selectedIdx===idx){
    selectedIdx=null; tr.classList.remove("selected");
    els.detail.innerHTML='<div class="empty-box">Select a row or press ↑ / ↓ to navigate.</div>';
    return;
  }
  selectTableIndex(idx);
});
els.tbody.addEventListener("dblclick",(e)=>{
  const tr=e.target.closest("tr[data-idx]");
  if(!tr) return;
  const rec=currentFiltered[Number(tr.dataset.idx)];
  if(rec) showInTree(rec,tab);
});
els.wrap.addEventListener("scroll",scheduleRender,{passive:true});
function moveTreeTo(i){
  if(!treeFlat.length)return;
  i=Math.min(Math.max(i,0),treeFlat.length-1);
  treeSelectedId=treeFlat[i].node.id; detailShowAll=false;
  ensureTreeVisible(i);
  renderTreeVirtual(); showTreeSelection();
}
function moveTree(delta){
  if(!treeFlat.length)return;
  let i=treeIndex();
  if(i<0) i=delta>0?0:treeFlat.length-1;
  else i=Math.min(Math.max(i+delta,0),treeFlat.length-1);
  moveTreeTo(i);
}
function clearSelection(){
  if(visualMode){
    treeSelectedId=null; renderTreeVirtual(); showTreeSelection();
  } else {
    selectedIdx=null;
    els.tbody.querySelectorAll("tr.selected").forEach(r=>r.classList.remove("selected"));
    els.detail.innerHTML='<div class="empty-box">Select a row or press ↑ / ↓ to navigate.</div>';
  }
}
document.addEventListener("keydown",(e)=>{
  const tag=e.target.tagName;
  const isField=tag==="INPUT"||tag==="SELECT"||tag==="TEXTAREA";
  if(e.key==="Escape"){
    if(e.target===els.q){clearFilters();els.q.blur();return;}
    if(infoPanel&&!infoPanel.classList.contains("hidden")){
      infoPanel.classList.add("hidden");infoBtn.setAttribute("aria-expanded","false");return;
    }
    if(isField) return;
    clearSelection(); return;
  }
  if(isField) return;
  if(e.key==="/"||((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="k")){
    e.preventDefault(); els.q.focus(); els.q.select(); return;
  }
  if(e.key==="Enter"&&tag==="BUTTON") return;
  if(visualMode){
    if(e.key==="ArrowDown"||e.key==="ArrowUp"){
      e.preventDefault(); moveTree(e.key==="ArrowDown"?1:-1); return;
    }
    if(e.key==="Home"||e.key==="End"||e.key==="PageDown"||e.key==="PageUp"){
      e.preventDefault(); if(!treeFlat.length)return;
      const page=Math.max(1,Math.floor(els.treeWrap.clientHeight/treeRowH)-1);
      let i=treeIndex();
      if(e.key==="Home") i=0;
      else if(e.key==="End") i=treeFlat.length-1;
      else if(e.key==="PageDown") i=(i<0?0:i+page);
      else i=(i<0?treeFlat.length-1:i-page);
      moveTreeTo(i); return;
    }
    if(e.key==="Enter"){
      const item=treeFlat.find(x=>x.node.id===treeSelectedId);
      const rec=item&&(item.node._objs||item.node.objs)[0];
      if(rec){e.preventDefault();showInTable(rec,item.node.fmt||"objects");}
      return;
    }
    if(e.key==="ArrowRight"||e.key==="ArrowLeft"){
      e.preventDefault();
      const i=treeIndex(); if(i<0)return;
      const node=treeFlat[i].node;
      if(e.key==="ArrowRight"){
        if(node.children.size&&!node.expanded){node.expanded=true;rebuildFlat();renderTreeVirtual();}
        else if(node.children.size) moveTree(1);
      } else if(node.children.size&&node.expanded){
        node.expanded=false;rebuildFlat();ensureTreeSelection();
        renderTreeVirtual(); showTreeSelection();
      } else if(node.parent&&node.parent!==treeRoot){
        treeSelectedId=node.parent.id; detailShowAll=false;
        ensureTreeVisible(Math.max(0,treeIndex()));
        renderTreeVirtual(); showTreeSelection();
      }
      return;
    }
    return;
  }
  if(e.key==="ArrowDown"||e.key==="ArrowUp"||e.key==="PageDown"||e.key==="PageUp"||e.key==="Home"||e.key==="End"||e.key==="Enter"){
    e.preventDefault();
    if(!currentFiltered.length)return;
    if(e.key==="Enter"){if(selectedIdx!==null)showInTree(currentFiltered[selectedIdx],tab);return;}
    const page=Math.max(1,Math.floor(els.wrap.clientHeight/rowH)-1);
    let idx=selectedIdx;
    if(idx===null) idx=(e.key==="ArrowUp"||e.key==="PageUp"||e.key==="End")?currentFiltered.length-1:0;
    else if(e.key==="ArrowDown")idx++;
    else if(e.key==="ArrowUp")idx--;
    else if(e.key==="PageDown")idx+=page;
    else if(e.key==="PageUp")idx-=page;
    else if(e.key==="Home")idx=0;
    else if(e.key==="End")idx=currentFiltered.length-1;
    idx=Math.min(Math.max(idx,0),currentFiltered.length-1);
    selectTableIndex(idx);
  }
});
// Resizable divider between results table and detail panel (persisted).
(function initDivider(){
  const divider=$("divider");
  const root=document.documentElement;
  const DEFAULT_W=480, MIN_W=260;
  function applyW(w,persist){
    const maxW=Math.max(MIN_W, Math.floor(window.innerWidth*0.72));
    w=Math.min(Math.max(Math.round(w),MIN_W),maxW);
    root.style.setProperty("--detail-w", w+"px");
    if(persist!==false){try{localStorage.setItem("dexDetailWidth", String(w));}catch(e){}}
    return w;
  }
  try{
    const saved=parseInt(localStorage.getItem("dexDetailWidth")||"",10);
    if(saved>0) applyW(saved);
  }catch(e){}
  divider.addEventListener("mousedown",(e)=>{
    e.preventDefault();
    const startX=e.clientX;
    const startW=els.detail.getBoundingClientRect().width;
    let curW=startW;
    divider.classList.add("dragging"); document.body.classList.add("resizing");
    const mv=(ev)=>{curW=applyW(startW+(startX-ev.clientX),false);};
    const up=()=>{divider.classList.remove("dragging");document.body.classList.remove("resizing");
      document.removeEventListener("mousemove",mv);document.removeEventListener("mouseup",up);
      try{localStorage.setItem("dexDetailWidth",String(curW));}catch(e){}};
    document.addEventListener("mousemove",mv);document.addEventListener("mouseup",up);
  });
  divider.addEventListener("dblclick",()=>applyW(DEFAULT_W));
  divider.addEventListener("keydown",(e)=>{
    if(e.key!=="ArrowLeft"&&e.key!=="ArrowRight")return;
    e.preventDefault();
    const cur=els.detail.getBoundingClientRect().width;
    applyW(cur+(e.key==="ArrowLeft"?24:-24),true);
  });
})();
const infoBtn=$("infoBtn"), infoPanel=$("infoPanel");
infoBtn.onclick=(e)=>{e.stopPropagation();infoPanel.classList.toggle("hidden");infoBtn.setAttribute("aria-expanded",String(!infoPanel.classList.contains("hidden")));};
document.addEventListener("click",(e)=>{if(!infoPanel.contains(e.target)&&e.target!==infoBtn){infoPanel.classList.add("hidden");infoBtn.setAttribute("aria-expanded","false");}});
let hashTimer=null;
function syncHashSoon(){clearTimeout(hashTimer);hashTimer=setTimeout(syncHash,250);}
function syncHash(){
  const p=new URLSearchParams();
  if(els.q&&els.q.value)p.set("q",els.q.value);
  if(tab!=="objects")p.set("tab",tab);
  if(sortKey){p.set("sort",sortKey);p.set("dir",String(sortDir));}
  // Visual mode is the default, so persist the explicit table opt-out.
  p.set("view",visualMode?"tree":"table");
  const h=p.toString();
  try{history.replaceState(null,"",h?"#"+h:location.pathname+location.search);}catch(e){}
}
function setToolbarEnabled(on){
  document.querySelectorAll(".toolbar input,.toolbar select,.toolbar button").forEach(el=>{el.disabled=!on;});
}
function schedulePrewarm(){
  // Warm the active tab's search-string cache during idle frames so the
  // first keystroke doesn't pay the full build cost. Cancelled by typing.
  const src=rowsFor(tab);
  if(src.length<5000) return;
  const gen=++prewarmGen;
  let i=0;
  (function step(){
    if(gen!==prewarmGen) return;
    const t0=performance.now();
    while(i<src.length&&performance.now()-t0<8){cachedFields(src[i],tab);i++;}
    if(i<src.length) requestAnimationFrame(step);
  })();
}
async function boot(){
  setToolbarEnabled(false);
  els.stats.textContent="Loading report data…";
  await new Promise(r=>setTimeout(r,0));
  const node=$("report-data");
  let text=(node&&node.textContent)||"";
  if(node) node.textContent="";
  let restoreVisual=false;
  try{
    if(text.startsWith("gzip:")){
      if(typeof DecompressionStream==="undefined"){
        throw new Error("compressed report needs a modern browser (Chrome 80+, Firefox 113+, Safari 16.4+)");
      }
      const bin=atob(text.slice(5));
      const bytes=new Uint8Array(bin.length);
      for(let i=0;i<bin.length;i++) bytes[i]=bin.charCodeAt(i);
      const stream=new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"));
      text=await new Response(stream).text();
    }
    Object.assign(DATA,JSON.parse(text));
    text=null;
    objects=DATA.objects||[]; dnsRecords=DATA.dns_records||[]; events=DATA.events||[];
    sidMap=new Map();
    for(const o of objects) if(o.object_sid&&!sidMap.has(o.object_sid)) sidMap.set(o.object_sid,o);
    if(!objects.length&&dnsRecords.length) tab="dns";
    else if(!objects.length&&!dnsRecords.length&&events.length) tab="events";
    try{
      const hp=new URLSearchParams(location.hash.slice(1));
      if(hp.get("q")) els.q.value=hp.get("q");
      const ht=hp.get("tab");
      if(ht&&(ht==="dns"||ht==="events")&&rowsFor(ht).length) tab=ht;
      const hs=hp.get("sort");
      if(hs&&COLUMNS[tab].some(c=>c[0]===hs)){sortKey=hs;sortDir=hp.get("dir")==="-1"?-1:1;}
      // Tree is the default; only an explicit ?...view=table opts out.
      restoreVisual=hp.get("view")!=="table";
    }catch(e){}
  }catch(err){
    const raw=String(err&&err.message||err);
    const friendly=/DecompressionStream|gzip|compressed/i.test(raw)
      ?"This report is compressed and needs a browser with DecompressionStream (Chrome 80+, Firefox 113+, Safari 16.4+). Re-export a plain report or open it in a modern browser."
      :raw;
    const msg='Could not load report data: '+esc(friendly);
    els.stats.innerHTML='<b style="color:#f87171">'+msg+'</b>';
    els.detail.innerHTML='<div class="empty-box">'+msg+'</div>';
    return;
  }
  buildFilters(); buildTabs(); buildHeader(); measureRowHeight(); apply();
  setToolbarEnabled(true);
  if(restoreVisual) setVisual(true);
  else setVisual(false);
  schedulePrewarm();
}
boot();
"""


def _render(data: dict[str, Any]) -> str:
    meta = data.get("metadata", {}) or {}
    stats = data.get("stats", {}) or {}
    _TITLES = {
        "ldif": "LDAP (LDIF)",
        "dns_zone": "DNS zone",
        "bloodhound_json": "BloodHound",
        "sqlite_ldap": "SQLite LDAP",
        "sysvol": "SYSVOL GPO",
        "adexplorer_snapshot": "AD Explorer snapshot",
        "live_ldap": "Live LDAP",
    }
    _label = _TITLES.get(str(meta.get("parser_name")
                             or meta.get("source_type") or ""),
                         "Directory & DNS")
    title = f"{_label} extraction report"
    info_rows: list[tuple[str, str, bool, str | None]] = []
    for label, key in (("Parser", "parser_name"), ("Source", "source_name"),
                       ("Collected", "collected_at"), ("Artifact time", "artifact_time"),
                       ("Parser version", "parser_version"),
                       ("Schema version", "schema_version")):
        if meta.get(key):
            raw = str(meta[key])
            value = _pretty_time(raw) if key in ("collected_at", "artifact_time") else raw
            info_rows.append((label, value, False, raw if raw != value else None))
    for key, value in stats.items():
        if value or key in ("parsing_failures", "warnings"):
            info_rows.append((key, str(value), False, None))
    issues = data.get("issues") or []
    if issues:
        msgs = []
        for issue in issues[:5]:
            if isinstance(issue, dict):
                msgs.append(str(issue.get("message")
                                or issue.get("code") or issue))
            else:
                msgs.append(str(issue))
        info_rows.append(("Parse issues", str(len(issues)), False,
                          "\n".join(msgs)))
    info_parts = []
    for label, value, mono, raw in info_rows:
        title_attr = f' title="{_html.escape(raw, quote=True)}"' if raw else ""
        info_parts.append(
            f'<div class="info-row"><span class="k">{_html.escape(label)}</span>'
            f'<span class="v{" mono" if mono else ""}"{title_attr}>'
            f'{_html.escape(value)}</span></div>'
        )
    info_html = "".join(info_parts) or '<div class="info-row"><span class="v">No collection metadata.</span></div>'
    html = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="data:,">
<title>__TITLE__</title>
<style>__CSS__</style>
</head>
<body>
<header>
  <div class="title-row">
    <h1>__TITLE__</h1>
    <button id="infoBtn" class="info-btn" title="Collection info" aria-label="Collection info" aria-expanded="false" aria-controls="infoPanel">ⓘ</button>
  </div>
  <div id="infoPanel" class="info-panel hidden">__INFO_ROWS__</div>
  <div class="toolbar">
    <input type="search" id="q" aria-label="Search records" title="Fields: dn type class sid guid name zone owner ttl channel provider computer event level created timestamp attr rdata. Use quotes for phrases. This box searches everything; browser Find (Ctrl+F) only sees visible rows." placeholder='Search… e.g. type:user  sid:S-1-5  "domain admins"  owner:dc01'>
    <label class="chk" for="regex"><input type="checkbox" id="regex"> Regex</label>
    <label class="chk" for="caseSel"><input type="checkbox" id="caseSel"> Case</label>
    <label for="scope">Scope</label>
    <select id="scope">
      <option value="all" selected>All fields</option>
      <option value="visible">Visible columns</option>
      <option value="detail">Detail values only</option>
    </select>
    <span id="fGroup">
      <label for="fType">Type</label> <select id="fType"></select>
      <label for="fClass">Class</label> <select id="fClass"></select>
    </span>
    <button id="clearFilters" hidden>Clear search</button>
    <button id="tableExpandAll" hidden title="Expand all registry keys in the table">Expand all</button>
    <button id="tableCollapseAll" hidden title="Collapse all registry keys in the table">Collapse all</button>
    <button id="visualBtn" aria-pressed="false" title="Toggle directory tree view (↑/↓ navigate, ←/→ collapse/expand, Enter syncs to table)">🌳 Visual</button>
  </div>
  <div class="tabs" id="tabs" role="tablist"><span class="stats" id="stats" aria-live="polite"></span></div>
</header>
<div class="main">
  <div class="tree-panel hidden" id="treePanel">
    <div class="tree-tools">
      <button id="expandAll">Expand all</button>
      <button id="collapseAll">Collapse all</button>
      <span class="tcount" id="treeCount"></span>
    </div>
    <div class="treewrap" id="treewrap" role="tree" aria-label="Directory tree" tabindex="0"><div class="tree-inner" id="treeInner"></div></div>
  </div>
  <div class="tablewrap" id="tablewrap" tabindex="0" aria-label="Results table"><table><colgroup id="colgroup"></colgroup><thead id="thead"></thead><tbody id="tbody"></tbody></table></div>
  <div class="divider" id="divider" tabindex="0" role="separator" aria-label="Resize detail panel" title="Drag to resize detail panel · double-click to reset · arrow keys when focused"></div>
  <aside class="detail" id="detail" tabindex="0" aria-label="Record details"><div class="empty-box">Select a row or press ↑ / ↓ to navigate.</div></aside>
</div>
<div id="toast" class="toast" role="status" aria-live="polite"></div>
<script type="application/json" id="report-data">__PAYLOAD__</script>
<script>__JS__</script>
</body>
</html>
"""
    # Single-pass substitution: inserted content (CSS/JS/payload/info) is
    # never rescanned, so AD values containing "__JS__" etc. cannot inject.
    event_info_json = json.dumps(
        EVENT_ID_INFO, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
    replacements = {
        "__TITLE__": title,
        "__INFO_ROWS__": info_html,
        "__CSS__": _CSS,
        "__PAYLOAD__": _embed_payload(data),
        # The token lives inside _JS, which single-pass substitution never
        # rescans — pre-substitute it there.
        "__JS__": _JS.replace("__EVENT_ID_INFO__", event_info_json),
        "__EVENT_ID_INFO__": event_info_json,
    }
    return _re.sub(r"__(?:TITLE|INFO_ROWS|CSS|PAYLOAD|JS|EVENT_ID_INFO)__",
                   lambda m: replacements[m.group(0)], html)

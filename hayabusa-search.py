#!/usr/bin/env python3
"""Build a self-contained, interactive HTML search page from a hayabusa-handler report.

Usage:
    hayabusa-search.py <report_dir> [output.html]

Scans the report directory for JSONL timelines/search results and CSV metrics,
embeds them into a single offline HTML file with:
  * keyword / regex search across all fields
  * filters by Level, Channel, Computer, Event ID
  * time-range picker
  * sortable, draggable-resizable columns
  * expandable row details (AllFieldInfo)
  * export matches to JSON / CSV

Only Python stdlib is required. The output HTML opens in any browser.
"""

from __future__ import annotations

import argparse
import base64
import csv
import gzip
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

JSONL_KEYS = (
    "Timestamp", "RuleTitle", "Level", "Computer", "Channel",
    "EventID", "RecordID", "RuleFile", "RuleID", "EvtxFile",
)


def _parse_ts(ts: str) -> datetime | None:
    """Parse Hayabusa timestamps like '2025-01-10 15:08:55.622 +00:00'."""
    if not ts:
        return None
    for fmt in (
        "%Y-%m-%d %H:%M:%S.%f %z",
        "%Y-%m-%d %H:%M:%S %z",
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S%z",
    ):
        try:
            return datetime.strptime(ts.strip(), fmt)
        except ValueError:
            continue
    return None


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    """Load a .jsonl file whose objects may be compact (one per line) or
    pretty-printed across multiple lines (hayabusa `search` output)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    records: list[dict[str, Any]] = []
    decoder = json.JSONDecoder()
    idx, n = 0, len(text)
    while idx < n:
        while idx < n and text[idx] in " \t\r\n":
            idx += 1
        if idx >= n:
            break
        try:
            obj, end = decoder.raw_decode(text, idx)
        except json.JSONDecodeError:
            nxt = text.find("{", idx + 1)
            if nxt == -1:
                break
            idx = nxt
            continue
        if isinstance(obj, dict):
            obj["_source_file"] = path.name
            obj["_source_path"] = str(path)
            records.append(obj)
        idx = end
    return records


def _normalize_csv_record(rec: dict[str, Any]) -> dict[str, Any]:
    """Map CSV column aliases (metrics/summaries) onto the table fields
    (Timestamp/RuleTitle/Computer/Channel/EventID) without dropping any
    original columns — originals still show in the detail panel."""
    def first(*keys: str):
        for k in keys:
            v = rec.get(k)
            if v not in (None, "", "-"):
                return v
        return None

    if not rec.get("Timestamp"):
        ts = first("First Timestamp", "First Logon", "First Attempt")
        if ts:
            rec["Timestamp"] = ts
    if not rec.get("Computer") and not rec.get("Hostname"):
        comp = first("Computer", "Computers", "Target Computer")
        if comp:
            rec["Computer"] = comp
    ch = rec.get("Channel") or first("Channels")
    if ch:
        rec["Channel"] = "Security" if str(ch).strip() == "Sec" else ch
    if rec.get("EventID") is None and rec.get("Event ID") is None:
        eid = first("ID")
        if eid is None and rec.get("Event"):
            m = re.search(r"(\d+)", str(rec["Event"]))
            if m:
                eid = m.group(1)
        if eid is not None:
            try:
                rec["EventID"] = int(eid)
            except (TypeError, ValueError):
                rec["EventID"] = eid
    if not rec.get("RuleTitle"):
        ev = rec.get("Event")
        chan = rec.get("Channel") or rec.get("Channels")
        title = None
        if rec.get("ID") and ev:
            title = f"{chan} {rec['ID']}: {ev}" if chan else f"ID {rec['ID']}: {ev}"
        elif ev and rec.get("Target Account"):
            title = f"{ev} · {rec['Target Account']}"
        elif ev:
            title = ev
        elif rec.get("Filename"):
            title = rec["Filename"]
        elif rec.get("Computer"):
            title = f"Computer: {rec['Computer']}"
        if title:
            rec["RuleTitle"] = title
    return rec


def load_csv(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        if reader.fieldnames is None:
            return records
        for row in reader:
            if row is None:
                continue
            row = {k: v for k, v in row.items() if k is not None}
            if not any(v not in (None, "") for v in row.values()):
                continue
            row = _normalize_csv_record(row)
            row["_source_file"] = path.name
            row["_source_path"] = str(path)
            records.append(row)
    return records


def _eid_of(rec: dict[str, Any]) -> int | None:
    v = rec.get("EventID", rec.get("Event ID", rec.get("ID")))
    try:
        return int(v)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _channel_norm(ch: Any) -> str:
    s = str(ch or "").strip().lower()
    return {"sec": "security"}.get(s, s)


def _computer_of(rec: dict[str, Any]) -> str:
    for k in ("Computer", "Hostname", "Computers", "Target Computer"):
        v = rec.get(k)
        if v not in (None, "", "-"):
            return str(v).strip().lower()
    return ""


def enrich_missing_timestamps(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate CSVs (event-id-metrics, computer-metrics) have no timestamp
    column. Cross-reference the timestamped records in the same report:
    set Timestamp to the earliest matching event and record the full range."""
    by_id_channel: dict[tuple[int, str], list[str]] = {}
    by_id: dict[int, list[str]] = {}
    by_computer: dict[str, list[str]] = {}
    for r in records:
        ts = r.get("Timestamp")
        if not ts:
            continue
        eid = _eid_of(r)
        if eid is not None:
            by_id_channel.setdefault((eid, _channel_norm(r.get("Channel") or r.get("Channels"))), []).append(str(ts))
            by_id.setdefault(eid, []).append(str(ts))
        comp = _computer_of(r)
        if comp:
            by_computer.setdefault(comp, []).append(str(ts))

    for r in records:
        if r.get("Timestamp"):
            continue
        stamps: list[str] = []
        eid = _eid_of(r)
        if eid is not None:
            stamps = by_id_channel.get((eid, _channel_norm(r.get("Channel") or r.get("Channels"))), [])
            if not stamps:
                stamps = by_id.get(eid, [])
        if not stamps:
            comp = _computer_of(r)
            if comp:
                stamps = by_computer.get(comp, [])
        if stamps:
            stamps = sorted(set(stamps))
            r["Timestamp"] = stamps[0]
            r["First seen in this report"] = stamps[0]
            r["Last seen in this report"] = stamps[-1]
            r["Timestamp note"] = (
                "Derived: source file has no timestamp column; "
                "earliest matching event in this report."
            )
    return records


def _exact_row_key(rec: dict[str, Any]) -> str:
    body = {k: v for k, v in rec.items()
            if k not in ("_source_file", "_source_path", "_dup")}
    return json.dumps(body, sort_keys=True, default=str)


def deduplicate_exact_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep the first of each completely identical row; drop the rest.

    A duplicate is a row identical in every field (Timestamp included):
    n identical copies collapse to exactly one (n-1 removed). Rows that
    differ in any way - different time/RecordID, or a different rule
    matching the same event - are distinct records and are all kept.
    Only the private source provenance (_source_file/_source_path),
    which says which output file a copy came from, is ignored.
    """
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for rec in records:
        key = _exact_row_key(rec)
        if key in seen:
            continue
        seen.add(key)
        unique.append(rec)
    return unique


def collect_records(report_dir: Path) -> list[dict[str, Any]]:
    all_records: list[dict[str, Any]] = []
    for jsonl in sorted(report_dir.rglob("*.jsonl")):
        all_records.extend(load_jsonl(jsonl))
    for csv_file in sorted(report_dir.rglob("*.csv")):
        all_records.extend(load_csv(csv_file))
    # Multi-file handler runs stage inputs as symlinks under evtx-input/;
    # resolve them so detail shows the real source paths.
    for r in all_records:
        ev = r.get("EvtxFile")
        if ev and "evtx-input" in str(ev):
            resolved_parts = []
            for part in str(ev).split("¦"):
                part = part.strip()
                try:
                    resolved_parts.append(str(Path(part).resolve()))
                except OSError:
                    resolved_parts.append(part)
            r["EvtxFile"] = " ¦ ".join(resolved_parts)
    # The same row is typically written to several overlapping outputs
    # (timeline variants, slack-recovery pass, search results, metrics).
    # Embed each distinct row once in report.html: identical copies
    # collapse to the first occurrence (n copies -> 1 kept, n-1 removed).
    return deduplicate_exact_records(enrich_missing_timestamps(all_records))


# ---------------------------------------------------------------------------
# HTML / CSS / JS
# ---------------------------------------------------------------------------

CSS = """
:root {
  --bg: #0b0e14;
  --panel: #121824;
  --panel-2: #161e2e;
  --border: #273042;
  --border-hover: #3d4a60;
  --text: #e8eaed;
  --muted: #8b94a6;
  --accent: #38bdf8;
  --accent-dim: #2b6cb0;
  --danger: #f87171;
  --warn: #fbbf24;
  --ok: #4ade80;
  --row-alt: rgba(255,255,255,0.02);
  --selected: #1e3a5f;
  --font: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
html, body { height: 100%; }
body {
  font-family: var(--font);
  background: var(--bg);
  color: var(--text);
  font-size: 13px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.app { display: flex; flex-direction: column; height: 100vh; overflow: hidden; }

/* ---------- header ---------- */
header {
  background: var(--panel);
  border-bottom: 1px solid var(--border);
  padding: 9px 14px 7px;
  display: flex; flex-direction: column; gap: 7px;
  flex: 0 0 auto;
}
.title-row { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; position: relative; }
h1 {
  font-size: 15px; font-weight: 700; letter-spacing: 0.03em;
  color: var(--accent); display: flex; align-items: center; gap: 8px;
}
.sub { color: var(--muted); font-size: 12px; }
.stats-inline { color: var(--muted); font-size: 11px; margin-left: 14px; }

/* ---------- toolbar ---------- */
.toolbar {
  display: flex; gap: 10px; align-items: center; flex-wrap: wrap;
  background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px;
  padding: 6px 10px; flex: 0 0 auto;
}
.tb-group { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; }
.tb-search { flex: 1 1 280px; min-width: 220px; max-width: 540px; flex-wrap: nowrap; }
.tb-search input[type=search] { flex: 1 1 auto; width: 100%; min-width: 0; }
.tb-sep { width: 1px; align-self: stretch; background: var(--border); margin: 1px 1px; flex: 0 0 auto; }
.tb-actions { margin-left: auto; display: flex; gap: 6px; align-items: center; flex: 0 0 auto; }
.tb-actions button.active { border-color: var(--accent); color: var(--accent); background: #161e2e; }
.fld { display: inline-flex; align-items: center; gap: 5px; white-space: nowrap; }
.fld select { max-width: 132px; }
.fld.wide select { max-width: 168px; }
.fld input[type=text] { width: 104px; font-family: var(--mono); font-size: 11.5px; }
label { font-size: 10px; color: var(--muted); font-weight: 700; text-transform: uppercase; letter-spacing: 0.06em; }
.chk {
  display: inline-flex; align-items: center; gap: 4px; white-space: nowrap;
  color: var(--text); font-weight: 400; text-transform: none; letter-spacing: 0;
  font-size: 11.5px; cursor: pointer; user-select: none;
}
.chk input { margin: 0; width: 13px; height: 13px; accent-color: var(--accent); cursor: pointer; }
input[type=text], input[type=search], select {
  background: #0d1320; border: 1px solid var(--border);
  color: var(--text); padding: 3px 8px; border-radius: 6px;
  font: inherit; font-size: 12px; min-height: 26px;
}
input[type=text]:focus, input[type=search]:focus, select:focus {
  outline: none; border-color: var(--accent);
}
input::placeholder { color: #4b5563; }
button {
  background: var(--panel); border: 1px solid var(--border);
  color: var(--text); padding: 3px 11px; border-radius: 6px;
  font: inherit; font-size: 12px; cursor: pointer; min-height: 26px; white-space: nowrap;
}
button:hover { border-color: var(--border-hover); }
button.primary { background: var(--accent); color: #00171f; border-color: var(--accent); font-weight: 700; }
button.primary:hover { background: #7dd3fc; }
button.secondary { background: var(--panel-2); }
button.danger { color: var(--danger); border-color: var(--danger); }
button.danger:hover { background: rgba(248,113,113,0.1); }
.info-btn {
  background: var(--panel); border: 1px solid var(--border);
  color: var(--muted); width: 28px; height: 28px; border-radius: 6px;
  font-size: 14px; cursor: pointer; display: flex; align-items: center; justify-content: center;
  margin-left: 10px;
}
.info-btn:hover { border-color: var(--accent); color: var(--accent); background: #161e2e; }
.info-btn.active { border-color: var(--accent); color: var(--accent); background: #161e2e; }

.source-tooltip {
  position: absolute; top: 100%; left: 0;
  background: var(--panel-2); border: 1px solid var(--border);
  color: var(--text); font-size: 11.5px; padding: 10px 14px;
  border-radius: 8px; max-width: 420px; white-space: pre-wrap; word-break: break-word;
  z-index: 40; display: none; box-shadow: 0 10px 30px rgba(0,0,0,0.4);
}
.source-tooltip::before {
  content: ""; position: absolute; top: -6px; left: 20px;
  border-width: 0 6px 6px 6px; border-style: solid;
  border-color: transparent transparent var(--border) transparent;
}
button:disabled { opacity: 0.5; cursor: not-allowed; }

/* ---------- main layout ---------- */
.main { flex: 1 1 auto; overflow: hidden; display: flex; flex-direction: column; }
.stats {
  background: var(--panel); border-bottom: 1px solid var(--border);
  padding: 7px 20px; color: var(--muted); font-size: 12px; display: flex; gap: 16px; flex: 0 0 auto;
}
.stats b { color: var(--text); }

.table-wrap {
  flex: 1 1 auto; overflow: auto; position: relative;
}
table {
  border-collapse: collapse;
  table-layout: fixed;
  width: max-content;
  min-width: 100%;
}
.colgroup col { min-width: 90px; user-select: none; }
thead th {
  background: var(--panel-2);
  color: var(--muted);
  font-size: 11px;
  text-align: left;
  padding: 8px 10px;
  border-bottom: 2px solid var(--border);
  position: sticky; top: 0; z-index: 6;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  user-select: none;
  cursor: default;
}
thead th.clickable { cursor: pointer; }
thead th.clickable:hover { color: var(--accent); background: #1a2438; }
thead th.sorted { color: var(--accent); }
.sort-icon { margin-left: 6px; font-size: 10px; opacity: 0.5; }
thead th.sorted .sort-icon { opacity: 1; }

.resizer {
  position: absolute;
  right: -4px;
  top: 0;
  bottom: 0;
  width: 6px;
  cursor: col-resize;
  z-index: 12;
  user-select: none;
  background: transparent;
}
.resizer:hover { background: var(--accent); width: 8px; right: -5px; }
.resizer.is-dragging { background: var(--accent); width: 8px; right: -5px; }

td {
  padding: 7px 10px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
  font-size: 12.5px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
tr:nth-child(even) td { background: var(--row-alt); }
tr.selected td { background: var(--selected); }
tr:hover:not(.selected) td { background: rgba(255,255,255,0.03); }
td.mono { font-family: var(--mono); white-space: pre-wrap; word-break: break-word; overflow-wrap: break-word; }
td.nowrap { white-space: nowrap; }
.table-wrap td { white-space: nowrap; }
tbody tr.vspacer td { padding: 0 !important; border: 0 !important; line-height: 0; font-size: 0; }

/* badges */
.badge {
  display: inline-block; font-size: 10px; font-weight: 700; padding: 1px 7px;
  border-radius: 10px; text-transform: uppercase; letter-spacing: 0.04em; border: 1px solid;
}
.badge-informational { background: #1e293b; color: #94a3b8; border-color: #334155; }
.badge-low { background: #064e3b; color: #4ade80; border-color: #10b981; }
.badge-medium { background: #1e3a5f; color: #22d3ee; border-color: #06b6d4; }
.badge-high { background: #4d2a0a; color: #fbbf24; border-color: #f59e0b; }
.badge-critical, .badge-emergency { background: #450a0a; color: #f87171; border-color: #ef4444; }

/* ---------- detail panel ---------- */
.detail {
  background: var(--panel-2);
  border-top: 1px solid var(--border);
  font-size: 12.5px;
  flex: 0 1 27vh;
  min-height: 110px;
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
.detail.empty {
  color: var(--muted);
  justify-content: center;
  align-items: center;
  text-align: center;
  flex: 1 1 auto;
}
.detail.empty .empty-box {
  display: flex; flex-direction: column; align-items: center; gap: 8px;
  pointer-events: none; user-select: none;
}
.detail.hidden { display: none !important; }
.detail-resizer {
  display: none;
  flex: 0 0 auto;
  height: 9px;
  background: var(--panel-2);
  border-top: 1px solid var(--border);
  cursor: ns-resize;
  position: relative;
  z-index: 20;
  touch-action: none;
  user-select: none;
}
.detail-resizer.active { display: block; }
.detail-resizer::after {
  content: "";
  position: absolute; left: 50%; top: 50%;
  transform: translate(-50%, -50%);
  width: 46px; height: 3px; border-radius: 2px;
  background: var(--border);
  transition: background 0.12s ease, width 0.12s ease;
}
.detail-resizer:hover::after,
.detail-resizer.dragging::after { background: var(--accent); width: 72px; }
body.detail-resizing { cursor: ns-resize !important; user-select: none !important; }
body.detail-resizing-side { cursor: col-resize !important; user-select: none !important; }

/* ---------- layout: bottom (default) vs side-by-side ---------- */
.main.side { flex-direction: row; }
.main.side .table-wrap { flex: 1 1 auto; min-width: 0; }
.main.side .detail {
  flex: 0 0 38%;
  min-height: 0;
  height: auto;
  border-top: none;
  border-left: 1px solid var(--border);
}
.main.side .detail.empty { flex: 1 1 auto; }
.main.side .detail-resizer {
  width: 9px; height: auto;
  border-top: none;
  border-left: 1px solid var(--border);
  cursor: col-resize;
}
.main.side .detail-resizer::after { width: 3px; height: 46px; }
.main.side .detail-resizer:hover::after,
.main.side .detail-resizer.dragging::after { width: 3px; height: 72px; }
/* side mode: flow fields into 2+ columns as panel widens (bottom mode stays 1 column) */
.main.side .detail .body {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
  gap: 0 22px;
  align-content: start;
}
.detail-head {
  display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
  padding: 6px 12px; border-bottom: 1px solid var(--border);
  flex: 0 0 auto;
}
.detail-head .title {
  font-size: 12px; font-weight: 700; color: var(--accent);
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 55%;
}
.detail-head .src { font-size: 11px; color: var(--muted); font-family: var(--mono); }
.detail-head .spacer { flex: 1; }
.meta-strip {
  display: flex; flex-wrap: wrap; gap: 4px;
  padding: 5px 12px; border-bottom: 1px solid var(--border);
  background: rgba(0,0,0,0.18); flex: 0 0 auto;
}
.meta-chip {
  display: inline-flex; align-items: center; gap: 5px;
  background: #0d1320; border: 1px solid var(--border); border-radius: 999px;
  padding: 1px 8px; font-size: 11px; color: var(--text);
  max-width: 100%;
}
.meta-chip .k { color: var(--muted); font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em; font-weight: 700; }
.meta-chip .v { font-family: var(--mono); overflow-wrap: anywhere; }
.detail .body {
  padding: 4px 12px 8px;
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 0 18px;
  align-content: start;
  overflow-y: auto;
  flex: 1 1 auto;
}
/* stacked list: LABEL line, then value line — one field per row */
.field {
  min-width: 0;
  padding: 4px 0;
  border-bottom: 1px solid #1b2436;
}
.field:last-child { border-bottom: none; }
.field .k {
  font-size: 9.5px; font-weight: 700; color: var(--muted);
  text-transform: uppercase; letter-spacing: 0.08em; margin-bottom: 1px;
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.field .v {
  /* no colour here: semantic hl-* classes (lower specificity) must win */
  display: block;
  font-size: 12px;
  overflow-wrap: anywhere; white-space: pre-wrap; line-height: 1.35;
  cursor: pointer;
  border-radius: 4px;
  padding: 1px 6px; margin: 0 -6px;
  transition: background 0.1s ease;
}
.field .v:hover { background: #1c2942; }
.field .v:active { background: #24365a; }
.tz { color: var(--muted); font-size: 10px; font-weight: 700; letter-spacing: 0.04em; }
.field .v.copied { background: #14532d; }
.field .v.mono { font-family: var(--mono); font-size: 12px; }
/* semantic value colours (detail panel) */
.hl-ip     { color: #fbbf24; font-weight: 700; }
.hl-user   { color: #38bdf8; font-weight: 600; }
.hl-host   { color: #c084fc; font-weight: 600; }
.hl-domain { color: #34d399; font-weight: 600; }
.hl-path   { color: #fb7185; }
.hl-hash   { color: #fb923c; font-family: var(--mono); font-size: 11.5px; overflow-wrap: anywhere; }
.hl-sid    { color: #e879f9; font-family: var(--mono); font-size: 11.5px; }
.hl-guid   { color: #f472b6; font-family: var(--mono); font-size: 11.5px; }
.hl-num    { color: #a5b4fc; font-family: var(--mono); font-size: 11.5px; }
.field.wide { grid-column: 1 / -1; }
.detail pre {
  margin: 0; font-size: 11px; font-family: var(--mono);
  background: #0d1320; border: 1px solid var(--border); border-radius: 6px;
  padding: 8px 10px; overflow-x: auto; white-space: pre-wrap; overflow-wrap: anywhere;
}

.level-chip { display: inline-flex; align-items: center; gap: 6px; }
.level-dot { width: 8px; height: 8px; border-radius: 50%; display: inline-block; }

/* ---------- misc ---------- */
.empty-state { padding: 60px 20px; text-align: center; color: var(--muted); }
.toast {
  position: fixed; bottom: 24px; right: 24px; background: var(--panel);
  border: 1px solid var(--border); color: var(--text); padding: 10px 16px;
  border-radius: 8px; font-size: 12px; display: none; z-index: 50;
  box-shadow: 0 10px 30px rgba(0,0,0,0.4);
}
.copy-btn {
  font-size: 11px; padding: 2px 8px; margin-left: 8px; border: none;
  background: var(--border); color: var(--muted); border-radius: 4px; cursor: pointer;
}
.copy-btn:hover { background: var(--accent); color: #00171f; }
.hl { background: #fef08a; color: #713f12; padding: 0 2px; border-radius: 2px; }
.eid-info { padding: 6px 12px; font-size: 12px; color: var(--muted); border-bottom: 1px solid var(--border); }
"""

JS = r"""
let records = [];
// Canonical Event ID meanings (Ultimate Windows Security encyclopedia +
// Sysmon/System IDs). Keep in sync with directory_extractor/core/event_ids.py.
const EVENT_INFO = {"1":"ProcessCreate - a process was created","3":"NetworkConnection - network connection detected","5":"ProcessTerminate - process terminated","6":"DriverLoad - driver loaded","7":"ImageLoad - image loaded","8":"CreateRemoteThread - remote thread created","9":"RawAccessRead - raw access read","10":"ProcessAccess - process access","11":"FileCreate - file created","12":"RegistryEvent - registry object added or deleted","13":"RegistryEvent - registry value set","14":"RegistryEvent - registry object renamed","15":"FileCreateStreamHash - file stream created","16":"ServiceConfigurationChange - service configuration changed","17":"PipeEvent - named pipe created","18":"PipeEvent - named pipe connected","19":"WmiEventFilter - WMI permanent event filter created","20":"WmiEventConsumer - WMI permanent event consumer created","21":"WmiEventConsumerToFilter - WMI event consumer-to-filter binding created","22":"DNSQuery - DNS query","23":"FileDelete - file deleted","24":"ClipboardChange - clipboard content captured","25":"ProcessTampering - process tampering detected","26":"FileDeleteDetected - file deleted (detected)","27":"FileBlockExecutable - executable file creation blocked","41":"The system has rebooted without cleanly shutting down first (Kernel-Power)","1001":"The computer has rebooted from a bugcheck","1074":"The process initiated a shutdown or restart","1100":"The event logging service has shut down","1101":"Audit events have been dropped by the transport.","1102":"The audit log was cleared","1104":"The security Log is now full","1105":"Event log automatic backup","1108":"The event logging service encountered an error","4103":"PowerShell pipeline execution details","4104":"PowerShell script block logging - new script block created","4608":"Windows is starting up","4609":"Windows is shutting down","4610":"An authentication package has been loaded by the Local Security Authority","4611":"A trusted logon process has been registered with the Local Security Authority","4612":"Internal resources allocated for the queuing of audit messages have been exhausted, leading to the loss of some audits.","4614":"A notification package has been loaded by the Security Account Manager.","4615":"Invalid use of LPC port","4616":"The system time was changed.","4618":"A monitored security event pattern has occurred","4621":"Administrator recovered system from CrashOnAuditFail","4622":"A security package has been loaded by the Local Security Authority.","4624":"An account was successfully logged on","4625":"An account failed to log on","4626":"User/Device claims information","4627":"Group membership information.","4634":"An account was logged off","4646":"IKE DoS-prevention mode started","4647":"User initiated logoff","4648":"A logon was attempted using explicit credentials","4649":"A replay attack was detected","4650":"An IPsec Main Mode security association was established","4651":"An IPsec Main Mode security association was established","4652":"An IPsec Main Mode negotiation failed","4653":"An IPsec Main Mode negotiation failed","4654":"An IPsec Quick Mode negotiation failed","4655":"An IPsec Main Mode security association ended","4656":"A handle to an object was requested","4657":"A registry value was modified","4658":"The handle to an object was closed","4659":"A handle to an object was requested with intent to delete","4660":"An object was deleted","4661":"A handle to an object was requested","4662":"An operation was performed on an object","4663":"An attempt was made to access an object","4664":"An attempt was made to create a hard link","4665":"An attempt was made to create an application client context.","4666":"An application attempted an operation","4667":"An application client context was deleted","4668":"An application was initialized","4670":"Permissions on an object were changed","4671":"An application attempted to access a blocked ordinal through the TBS","4672":"Special privileges assigned to new logon","4673":"A privileged service was called","4674":"An operation was attempted on a privileged object","4675":"SIDs were filtered","4688":"A new process has been created","4689":"A process has exited","4690":"An attempt was made to duplicate a handle to an object","4691":"Indirect access to an object was requested","4692":"Backup of data protection master key was attempted","4693":"Recovery of data protection master key was attempted","4694":"Protection of auditable protected data was attempted","4695":"Unprotection of auditable protected data was attempted","4696":"A primary token was assigned to process","4697":"A service was installed in the system","4698":"A scheduled task was created","4699":"A scheduled task was deleted","4700":"A scheduled task was enabled","4701":"A scheduled task was disabled","4702":"A scheduled task was updated","4703":"A token right was adjusted","4704":"A user right was assigned","4705":"A user right was removed","4706":"A new trust was created to a domain","4707":"A trust to a domain was removed","4709":"IPsec Services was started","4710":"IPsec Services was disabled","4711":"PAStore Engine (1%)","4712":"IPsec Services encountered a potentially serious failure","4713":"Kerberos policy was changed","4714":"Encrypted data recovery policy was changed","4715":"The audit policy (SACL) on an object was changed","4716":"Trusted domain information was modified","4717":"System security access was granted to an account","4718":"System security access was removed from an account","4719":"System audit policy was changed","4720":"A user account was created","4722":"A user account was enabled","4723":"An attempt was made to change an account's password","4724":"An attempt was made to reset an accounts password","4725":"A user account was disabled","4726":"A user account was deleted","4727":"A security-enabled global group was created","4728":"A member was added to a security-enabled global group","4729":"A member was removed from a security-enabled global group","4730":"A security-enabled global group was deleted","4731":"A security-enabled local group was created","4732":"A member was added to a security-enabled local group","4733":"A member was removed from a security-enabled local group","4734":"A security-enabled local group was deleted","4735":"A security-enabled local group was changed","4737":"A security-enabled global group was changed","4738":"A user account was changed","4739":"Domain Policy was changed","4740":"A user account was locked out","4741":"A computer account was created","4742":"A computer account was changed","4743":"A computer account was deleted","4744":"A security-disabled local group was created","4745":"A security-disabled local group was changed","4746":"A member was added to a security-disabled local group","4747":"A member was removed from a security-disabled local group","4748":"A security-disabled local group was deleted","4749":"A security-disabled global group was created","4750":"A security-disabled global group was changed","4751":"A member was added to a security-disabled global group","4752":"A member was removed from a security-disabled global group","4753":"A security-disabled global group was deleted","4754":"A security-enabled universal group was created","4755":"A security-enabled universal group was changed","4756":"A member was added to a security-enabled universal group","4757":"A member was removed from a security-enabled universal group","4758":"A security-enabled universal group was deleted","4759":"A security-disabled universal group was created","4760":"A security-disabled universal group was changed","4761":"A member was added to a security-disabled universal group","4762":"A member was removed from a security-disabled universal group","4763":"A security-disabled universal group was deleted","4764":"A groups type was changed","4765":"SID History was added to an account","4766":"An attempt to add SID History to an account failed","4767":"A user account was unlocked","4768":"A Kerberos authentication ticket (TGT) was requested","4769":"A Kerberos service ticket was requested","4770":"A Kerberos service ticket was renewed","4771":"Kerberos pre-authentication failed","4772":"A Kerberos authentication ticket request failed","4773":"A Kerberos service ticket request failed","4774":"An account was mapped for logon","4775":"An account could not be mapped for logon","4776":"The domain controller attempted to validate the credentials for an account","4777":"The domain controller failed to validate the credentials for an account","4778":"A session was reconnected to a Window Station","4779":"A session was disconnected from a Window Station","4780":"The ACL was set on accounts which are members of administrators groups","4781":"The name of an account was changed","4782":"The password hash an account was accessed","4783":"A basic application group was created","4784":"A basic application group was changed","4785":"A member was added to a basic application group","4786":"A member was removed from a basic application group","4787":"A non-member was added to a basic application group","4788":"A non-member was removed from a basic application group..","4789":"A basic application group was deleted","4790":"An LDAP query group was created","4791":"A basic application group was changed","4792":"An LDAP query group was deleted","4793":"The Password Policy Checking API was called","4794":"An attempt was made to set the Directory Services Restore Mode administrator password","4797":"An attempt was made to query the existence of a blank password for an account","4798":"A user's local group membership was enumerated.","4799":"A security-enabled local group membership was enumerated","4800":"The workstation was locked","4801":"The workstation was unlocked","4802":"The screen saver was invoked","4803":"The screen saver was dismissed","4816":"RPC detected an integrity violation while decrypting an incoming message","4817":"Auditing settings on object were changed.","4818":"Proposed Central Access Policy does not grant the same access permissions as the current Central Access Policy","4819":"Central Access Policies on the machine have been changed","4820":"A Kerberos Ticket-granting-ticket (TGT) was denied because the device does not meet the access control restrictions","4821":"A Kerberos service ticket was denied because the user, device, or both does not meet the access control restrictions","4822":"NTLM authentication failed because the account was a member of the Protected User group","4823":"NTLM authentication failed because access control restrictions are required","4824":"Kerberos preauthentication by using DES or RC4 failed because the account was a member of the Protected User group","4825":"A user was denied the access to Remote Desktop. By default, users are allowed to connect only if they are members of the Remote Desktop Users group or Administrators group","4826":"Boot Configuration Data loaded","4830":"SID History was removed from an account","4864":"A namespace collision was detected","4865":"A trusted forest information entry was added","4866":"A trusted forest information entry was removed","4867":"A trusted forest information entry was modified","4868":"The certificate manager denied a pending certificate request","4869":"Certificate Services received a resubmitted certificate request","4870":"Certificate Services revoked a certificate","4871":"Certificate Services received a request to publish the certificate revocation list (CRL)","4872":"Certificate Services published the certificate revocation list (CRL)","4873":"A certificate request extension changed","4874":"One or more certificate request attributes changed.","4875":"Certificate Services received a request to shut down","4876":"Certificate Services backup started","4877":"Certificate Services backup completed","4878":"Certificate Services restore started","4879":"Certificate Services restore completed","4880":"Certificate Services started","4881":"Certificate Services stopped","4882":"The security permissions for Certificate Services changed","4883":"Certificate Services retrieved an archived key","4884":"Certificate Services imported a certificate into its database","4885":"The audit filter for Certificate Services changed","4886":"Certificate Services received a certificate request","4887":"Certificate Services approved a certificate request and issued a certificate","4888":"Certificate Services denied a certificate request","4889":"Certificate Services set the status of a certificate request to pending","4890":"The certificate manager settings for Certificate Services changed.","4891":"A configuration entry changed in Certificate Services","4892":"A property of Certificate Services changed","4893":"Certificate Services archived a key","4894":"Certificate Services imported and archived a key","4895":"Certificate Services published the CA certificate to Active Directory Domain Services","4896":"One or more rows have been deleted from the certificate database","4897":"Role separation enabled","4898":"Certificate Services loaded a template","4899":"A Certificate Services template was updated","4900":"Certificate Services template security was updated","4902":"The Per-user audit policy table was created","4904":"An attempt was made to register a security event source","4905":"An attempt was made to unregister a security event source","4906":"The CrashOnAuditFail value has changed","4907":"Auditing settings on object were changed","4908":"Special Groups Logon table modified","4909":"The local policy settings for the TBS were changed","4910":"The group policy settings for the TBS were changed","4911":"Resource attributes of the object were changed","4912":"Per User Audit Policy was changed","4913":"Central Access Policy on the object was changed","4928":"An Active Directory replica source naming context was established","4929":"An Active Directory replica source naming context was removed","4930":"An Active Directory replica source naming context was modified","4931":"An Active Directory replica destination naming context was modified","4932":"Synchronization of a replica of an Active Directory naming context has begun","4933":"Synchronization of a replica of an Active Directory naming context has ended","4934":"Attributes of an Active Directory object were replicated","4935":"Replication failure begins","4936":"Replication failure ends","4937":"A lingering object was removed from a replica","4944":"The following policy was active when the Windows Firewall started","4945":"A rule was listed when the Windows Firewall started","4946":"A change has been made to Windows Firewall exception list. A rule was added","4947":"A change has been made to Windows Firewall exception list. A rule was modified","4948":"A change has been made to Windows Firewall exception list. A rule was deleted","4949":"Windows Firewall settings were restored to the default values","4950":"A Windows Firewall setting has changed","4951":"A rule has been ignored because its major version number was not recognized by Windows Firewall","4952":"Parts of a rule have been ignored because its minor version number was not recognized by Windows Firewall","4953":"A rule has been ignored by Windows Firewall because it could not parse the rule","4954":"Windows Firewall Group Policy settings has changed. The new settings have been applied","4956":"Windows Firewall has changed the active profile","4957":"Windows Firewall did not apply the following rule","4958":"Windows Firewall did not apply the following rule because the rule referred to items not configured on this computer","4960":"IPsec dropped an inbound packet that failed an integrity check","4961":"IPsec dropped an inbound packet that failed a replay check","4962":"IPsec dropped an inbound packet that failed a replay check","4963":"IPsec dropped an inbound clear text packet that should have been secured","4964":"Special groups have been assigned to a new logon","4965":"IPsec received a packet from a remote computer with an incorrect Security Parameter Index (SPI).","4976":"During Main Mode negotiation, IPsec received an invalid negotiation packet.","4977":"During Quick Mode negotiation, IPsec received an invalid negotiation packet.","4978":"During Extended Mode negotiation, IPsec received an invalid negotiation packet.","4979":"IPsec Main Mode and Extended Mode security associations were established.","4980":"IPsec Main Mode and Extended Mode security associations were established","4981":"IPsec Main Mode and Extended Mode security associations were established","4982":"IPsec Main Mode and Extended Mode security associations were established","4983":"An IPsec Extended Mode negotiation failed","4984":"An IPsec Extended Mode negotiation failed","4985":"The state of a transaction has changed","5024":"The Windows Firewall Service has started successfully","5025":"The Windows Firewall Service has been stopped","5027":"The Windows Firewall Service was unable to retrieve the security policy from the local storage","5028":"The Windows Firewall Service was unable to parse the new security policy.","5029":"The Windows Firewall Service failed to initialize the driver","5030":"The Windows Firewall Service failed to start","5031":"The Windows Firewall Service blocked an application from accepting incoming connections on the network.","5032":"Windows Firewall was unable to notify the user that it blocked an application from accepting incoming connections on the network","5033":"The Windows Firewall Driver has started successfully","5034":"The Windows Firewall Driver has been stopped","5035":"The Windows Firewall Driver failed to start","5037":"The Windows Firewall Driver detected critical runtime error. Terminating","5038":"Code integrity determined that the image hash of a file is not valid","5039":"A registry key was virtualized.","5040":"A change has been made to IPsec settings. An Authentication Set was added.","5041":"A change has been made to IPsec settings. An Authentication Set was modified","5042":"A change has been made to IPsec settings. An Authentication Set was deleted","5043":"A change has been made to IPsec settings. A Connection Security Rule was added","5044":"A change has been made to IPsec settings. A Connection Security Rule was modified","5045":"A change has been made to IPsec settings. A Connection Security Rule was deleted","5046":"A change has been made to IPsec settings. A Crypto Set was added","5047":"A change has been made to IPsec settings. A Crypto Set was modified","5048":"A change has been made to IPsec settings. A Crypto Set was deleted","5049":"An IPsec Security Association was deleted","5050":"An attempt to programmatically disable the Windows Firewall using a call to INetFwProfile.FirewallEnabled(FALSE","5051":"A file was virtualized","5056":"A cryptographic self test was performed","5057":"A cryptographic primitive operation failed","5058":"Key file operation","5059":"Key migration operation","5060":"Verification operation failed","5061":"Cryptographic operation","5062":"A kernel-mode cryptographic self test was performed","5063":"A cryptographic provider operation was attempted","5064":"A cryptographic context operation was attempted","5065":"A cryptographic context modification was attempted","5066":"A cryptographic function operation was attempted","5067":"A cryptographic function modification was attempted","5068":"A cryptographic function provider operation was attempted","5069":"A cryptographic function property operation was attempted","5070":"A cryptographic function property operation was attempted","5071":"Key access denied by Microsoft key distribution service","5120":"OCSP Responder Service Started","5121":"OCSP Responder Service Stopped","5122":"A Configuration entry changed in the OCSP Responder Service","5123":"A configuration entry changed in the OCSP Responder Service","5124":"A security setting was updated on OCSP Responder Service","5125":"A request was submitted to OCSP Responder Service","5126":"Signing Certificate was automatically updated by the OCSP Responder Service","5127":"The OCSP Revocation Provider successfully updated the revocation information","5136":"A directory service object was modified","5137":"A directory service object was created","5138":"A directory service object was undeleted","5139":"A directory service object was moved","5140":"A network share object was accessed","5141":"A directory service object was deleted","5142":"A network share object was added.","5143":"A network share object was modified","5144":"A network share object was deleted.","5145":"A network share object was checked to see whether client can be granted desired access","5146":"The Windows Filtering Platform has blocked a packet","5147":"A more restrictive Windows Filtering Platform filter has blocked a packet","5148":"The Windows Filtering Platform has detected a DoS attack and entered a defensive mode; packets associated with this attack will be discarded.","5149":"The DoS attack has subsided and normal processing is being resumed.","5150":"The Windows Filtering Platform has blocked a packet.","5151":"A more restrictive Windows Filtering Platform filter has blocked a packet.","5152":"The Windows Filtering Platform blocked a packet","5153":"A more restrictive Windows Filtering Platform filter has blocked a packet","5154":"The Windows Filtering Platform has permitted an application or service to listen on a port for incoming connections","5155":"The Windows Filtering Platform has blocked an application or service from listening on a port for incoming connections","5156":"The Windows Filtering Platform has allowed a connection","5157":"The Windows Filtering Platform has blocked a connection","5158":"The Windows Filtering Platform has permitted a bind to a local port","5159":"The Windows Filtering Platform has blocked a bind to a local port","5168":"Spn check for SMB/SMB2 fails.","5169":"A directory service object was modified","5170":"A directory service object was modified during a background cleanup task","5376":"Credential Manager credentials were backed up","5377":"Credential Manager credentials were restored from a backup","5378":"The requested credentials delegation was disallowed by policy","5379":"Credential Manager credentials were read","5380":"Vault Find Credential","5381":"Vault credentials were read","5382":"Vault credentials were read","5440":"The following callout was present when the Windows Filtering Platform Base Filtering Engine started","5441":"The following filter was present when the Windows Filtering Platform Base Filtering Engine started","5442":"The following provider was present when the Windows Filtering Platform Base Filtering Engine started","5443":"The following provider context was present when the Windows Filtering Platform Base Filtering Engine started","5444":"The following sub-layer was present when the Windows Filtering Platform Base Filtering Engine started","5446":"A Windows Filtering Platform callout has been changed","5447":"A Windows Filtering Platform filter has been changed","5448":"A Windows Filtering Platform provider has been changed","5449":"A Windows Filtering Platform provider context has been changed","5450":"A Windows Filtering Platform sub-layer has been changed","5451":"An IPsec Quick Mode security association was established","5452":"An IPsec Quick Mode security association ended","5453":"An IPsec negotiation with a remote computer failed because the IKE and AuthIP IPsec Keying Modules (IKEEXT) service is not started","5456":"PAStore Engine applied Active Directory storage IPsec policy on the computer","5457":"PAStore Engine failed to apply Active Directory storage IPsec policy on the computer","5458":"PAStore Engine applied locally cached copy of Active Directory storage IPsec policy on the computer","5459":"PAStore Engine failed to apply locally cached copy of Active Directory storage IPsec policy on the computer","5460":"PAStore Engine applied local registry storage IPsec policy on the computer","5461":"PAStore Engine failed to apply local registry storage IPsec policy on the computer","5462":"PAStore Engine failed to apply some rules of the active IPsec policy on the computer","5463":"PAStore Engine polled for changes to the active IPsec policy and detected no changes","5464":"PAStore Engine polled for changes to the active IPsec policy, detected changes, and applied them to IPsec Services","5465":"PAStore Engine received a control for forced reloading of IPsec policy and processed the control successfully","5466":"PAStore Engine polled for changes to the Active Directory IPsec policy, determined that Active Directory cannot be reached, and will use the cached copy of the Active Directory IPsec policy instead","5467":"PAStore Engine polled for changes to the Active Directory IPsec policy, determined that Active Directory can be reached, and found no changes to the policy","5468":"PAStore Engine polled for changes to the Active Directory IPsec policy, determined that Active Directory can be reached, found changes to the policy, and applied those changes","5471":"PAStore Engine loaded local storage IPsec policy on the computer","5472":"PAStore Engine failed to load local storage IPsec policy on the computer","5473":"PAStore Engine loaded directory storage IPsec policy on the computer","5474":"PAStore Engine failed to load directory storage IPsec policy on the computer","5477":"PAStore Engine failed to add quick mode filter","5478":"IPsec Services has started successfully","5479":"IPsec Services has been shut down successfully","5480":"IPsec Services failed to get the complete list of network interfaces on the computer","5483":"IPsec Services failed to initialize RPC server. IPsec Services could not be started","5484":"IPsec Services has experienced a critical failure and has been shut down","5485":"IPsec Services failed to process some IPsec filters on a plug-and-play event for network interfaces","5632":"A request was made to authenticate to a wireless network","5633":"A request was made to authenticate to a wired network","5712":"A Remote Procedure Call (RPC) was attempted","5888":"An object in the COM+ Catalog was modified","5889":"An object was deleted from the COM+ Catalog","5890":"An object was added to the COM+ Catalog","6005":"The Event Log service was started","6006":"The Event Log service was stopped","6009":"Microsoft Windows operating system version information","6013":"The system uptime is reported","6144":"Security policy in the group policy objects has been applied successfully","6145":"One or more errors occured while processing security policy in the group policy objects","6272":"Network Policy Server granted access to a user","6273":"Network Policy Server denied access to a user","6274":"Network Policy Server discarded the request for a user","6275":"Network Policy Server discarded the accounting request for a user","6276":"Network Policy Server quarantined a user","6277":"Network Policy Server granted access to a user but put it on probation because the host did not meet the defined health policy","6278":"Network Policy Server granted full access to a user because the host met the defined health policy","6279":"Network Policy Server locked the user account due to repeated failed authentication attempts","6280":"Network Policy Server unlocked the user account","6281":"Code Integrity determined that the page hashes of an image file are not valid...","6400":"BranchCache: Received an incorrectly formatted response while discovering availability of content.","6401":"BranchCache: Received invalid data from a peer. Data discarded.","6402":"BranchCache: The message to the hosted cache offering it data is incorrectly formatted.","6403":"BranchCache: The hosted cache sent an incorrectly formatted response to the client's message to offer it data.","6404":"BranchCache: Hosted cache could not be authenticated using the provisioned SSL certificate.","6405":"BranchCache: %2 instance(s) of event id %1 occurred.","6406":"%1 registered to Windows Firewall to control filtering for the following:","6407":"%1","6408":"Registered product %1 failed and Windows Firewall is now controlling the filtering for %2.","6409":"BranchCache: A service connection point object could not be parsed","6410":"Code integrity determined that a file does not meet the security requirements to load into a process. This could be due to the use of shared sections or other issues","6416":"A new external device was recognized by the system.","6417":"The FIPS mode crypto selftests succeeded","6418":"The FIPS mode crypto selftests failed","6419":"A request was made to disable a device","6420":"A device was disabled","6421":"A request was made to enable a device","6422":"A device was enabled","6423":"The installation of this device is forbidden by system policy","6424":"The installation of this device was allowed, after having previously been forbidden by policy","7000":"A service failed to start","7001":"A service depends on another service that failed to start","7009":"A timeout was reached while waiting for the service to connect","7023":"A service terminated with error","7024":"A service terminated with a service-specific error","7036":"A service entered the stopped or running state","7045":"A service was installed in the system","8191":"Highest System-Defined Audit Message Value"};
const ROW_H_DEFAULT = 30, OVERSCAN = 8;
let rowH = ROW_H_DEFAULT, rafPending = false, renderGen = 0, lastGeoKey = null;
const searchCache = new WeakMap();
const tsCache = new WeakMap();
const sortKeyCache = new WeakMap();
let curQ = "", curRe = null, curInvalid = false, curCaseS = false, curSearchAll = true, curNeedle = "";
let fLevelV = "", fChannelV = "", fComputerV = "", fEventIdV = "", tFromV = "", tToV = "";
let dupBuilt = false, dupBuilding = false;
let sortKey = "Timestamp";
let sortDir = -1; // -1 = desc (newest first), 1 = asc
let selectedIdx = null;
let currentFiltered = [];
let detailHidden = true;
let layoutSide = false;
let hideDups = false;
const dupGroups = new Map();
try { layoutSide = localStorage.getItem("hayabusa-layout") === "side"; } catch (_) {}
let colWidths = {}; // data-key -> px

const els = {
  tbody: document.getElementById("tbody"),
  wrap: document.querySelector(".table-wrap"),
  detail: document.getElementById("detail"),
  detailResizer: document.getElementById("detailResizer"),
  main: document.getElementById("main"),
  btnLayout: document.getElementById("btnLayout"),
  btnHideDups: document.getElementById("btnHideDups"),
  statsLine: document.getElementById("statsLine"),
  toast: document.getElementById("toast"),
  q: document.getElementById("q"),
  regex: document.getElementById("regex"),
  caseSel: document.getElementById("case"),
  searchAll: document.getElementById("searchAll"),
  fLevel: document.getElementById("fLevel"),
  fChannel: document.getElementById("fChannel"),
  fComputer: document.getElementById("fComputer"),
  fEventId: document.getElementById("fEventId"),
  tFrom: document.getElementById("tFrom"),
  tTo: document.getElementById("tTo"),
};

window.onerror = function(msg, url, line, col, error){
  const d = document.createElement('div');
  d.style.cssText = 'position:fixed;top:10px;left:10px;right:10px;color:#f87171;background:#450a0a;border:1px solid #ef4444;padding:12px;margin:0;z-index:10000;font-family:monospace;font-size:11px;white-space:pre-wrap;';
  d.innerHTML = '<strong>JS Error:</strong> '+esc(String(msg))+' at line '+line+(error?'\n'+esc(error.stack||''):'');
  document.body.insertAdjacentElement('afterbegin', d);
  return true;
};

function esc(s){ return String(s==null?"":s).replace(/[&<>"']/g, c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }

function levelBadge(level){
  const l = String(level||"").toLowerCase();
  const cls = {informational:"badge-informational", low:"badge-low", medium:"badge-medium",
    high:"badge-high", critical:"badge-critical", emergency:"badge-emergency"}[l] || "badge-informational";
  return `<span class="badge ${cls}">${esc(level||"-")}</span>`;
}

function levelDot(level){
  const l = String(level||"").toLowerCase();
  const col = {informational:"#94a3b8", low:"#22d3ee", medium:"#06b6d4",
    high:"#f59e0b", critical:"#ef4444", emergency:"#ef4444"}[l] || "#64748b";
  return `<span class="level-dot" style="background:${col}"></span>`;
}

function getVal(rec, key){
  if (key === "Computer") return rec.Computer || rec.Hostname || "-";
  if (key === "Channel") return rec.Channel || "-";
  if (key === "EventID") return rec.EventID !== undefined ? rec.EventID : rec["Event ID"] !== undefined ? rec["Event ID"] : "-";
  if (key === "RecordID") return rec.RecordID !== undefined ? rec.RecordID : rec["Record ID"] !== undefined ? rec["Record ID"] : "-";
  if (key === "_source_file") return rec._source_file || "-";
  if (key === "Timestamp") return rec.Timestamp || "-";
  if (key === "Level") return rec.Level || "-";
  if (key === "RuleTitle") return rec.RuleTitle || rec["Event Title"] || rec.EventTitle || "-";
  return rec[key] !== undefined ? rec[key] : "-";
}

function buildFilters(){
  const sets = {Level:new Set(), Channel:new Set(), Computer:new Set(), EventID:new Set()};
  for (const rec of records){
    const L = String(rec.Level||"");
    const C = String(rec.Channel||"");
    const comp = String(rec.Computer || rec.Hostname || "-");
    const eid = rec.EventID !== undefined ? String(rec.EventID) : rec["Event ID"] !== undefined ? String(rec["Event ID"]) : "-";
    if (L) sets.Level.add(L);
    if (C) sets.Channel.add(C);
    if (comp) sets.Computer.add(comp);
    sets.EventID.add(eid);
  }
  const fill = (id, set) => {
    const sel = document.getElementById(id);
    [...set].sort().forEach(v => {
      const o = document.createElement("option"); o.value = v; o.textContent = v; sel.appendChild(o);
    });
  };
  fill("fLevel", sets.Level);
  fill("fChannel", sets.Channel);
  fill("fComputer", sets.Computer);
  fill("fEventId", sets.EventID);
  document.querySelectorAll("#fEventId option").forEach(o => {
    const m = EVENT_INFO[o.value];
    if (m) o.textContent = o.value + " — " + m;
  });
}

function searchTextRaw(rec, all){
  if (all){
    const parts = Object.values(rec).map(String);
    const afi = rec.AllFieldInfo;
    if (afi && typeof afi === "object"){
      for (const v of Object.values(afi)) parts.push(String(v));
    }
    return parts.join(" ");
  }
  return [
    String(rec.Timestamp||""), String(rec.RuleTitle||rec["Event Title"]||rec.EventTitle||""),
    String(rec.Level||""), String(rec.Computer||rec.Hostname||""),
    String(rec.Channel||""), String(rec.EventID||rec["Event ID"]||""),
    String(rec.RecordID||rec["Record ID"]||""), String(rec.RuleFile||""),
    String(rec.RuleID||"")
  ].join(" ");
}
function searchText(rec){
  // Cached per record (case-normalized unless case-sensitive search is on):
  // building Object.values(...).map(String) per record per keystroke was
  // the hayabusa-search filter bottleneck at 100k records.
  let e = searchCache.get(rec);
  if (!e){ e = {}; searchCache.set(rec, e); }
  const key = (curSearchAll ? "all" : "vis") + (curCaseS ? "" : "|l");
  let v = e[key];
  if (v === undefined){
    v = searchTextRaw(rec, curSearchAll);
    if (!curCaseS) v = v.toLowerCase();
    e[key] = v;
    delete e[(curSearchAll ? "all" : "vis") + (curCaseS ? "|l" : "")];
  }
  return v;
}
function cachedTs(rec){
  let v = tsCache.get(rec);
  if (v === undefined){
    v = new Date(rec.Timestamp || "").getTime();
    tsCache.set(rec, v);
  }
  return v;
}
function prepareFilters(){
  // Snapshot controls once per filter run; the regex is compiled once
  // (without the stateful "g" flag) instead of per record.
  curQ = els.q.value.trim();
  curCaseS = els.caseSel.checked;
  curSearchAll = els.searchAll.checked;
  curNeedle = curCaseS ? curQ : curQ.toLowerCase();
  curInvalid = false; curRe = null;
  if (curQ && els.regex.checked){
    try { curRe = new RegExp(curQ, curCaseS ? "" : "i"); }
    catch (e){ curInvalid = true; }
  }
  fLevelV = els.fLevel.value; fChannelV = els.fChannel.value;
  fComputerV = els.fComputer.value; fEventIdV = els.fEventId.value;
  tFromV = els.tFrom.value.trim(); tToV = els.tTo.value.trim();
  els.q.setAttribute("aria-invalid", curInvalid ? "true" : "false");
}
function passesFilters(rec){
  if (curQ && !curInvalid){
    const text = searchText(rec);
    const hit = curRe ? curRe.test(text) : text.includes(curNeedle);
    if (!hit) return false;
  }
  if (fLevelV && String(rec.Level||"") !== fLevelV) return false;
  if (fChannelV && String(rec.Channel||"") !== fChannelV) return false;
  if (fComputerV && String(rec.Computer||rec.Hostname||"-") !== fComputerV) return false;
  const eid = rec.EventID !== undefined ? String(rec.EventID) : rec["Event ID"] !== undefined ? String(rec["Event ID"]) : "-";
  if (fEventIdV && eid !== fEventIdV) return false;
  if (tFromV || tToV){
    const t = cachedTs(rec);
    if (isNaN(t)) return false;
    if (tFromV && t < new Date(tFromV + "T00:00:00").getTime()) return false;
    if (tToV && t > new Date(tToV + "T23:59:59").getTime()) return false;
  }
  return true;
}

function escapeRegExp(s){ return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }

function natCmp(a, b){
  let i = 0, j = 0;
  while (i < a.length && j < b.length){
    const ca = a[i], cb = b[j];
    if (ca >= "0" && ca <= "9" && cb >= "0" && cb <= "9"){
      let i2 = i; while (i2 < a.length && a[i2] >= "0" && a[i2] <= "9") i2++;
      let j2 = j; while (j2 < b.length && b[j2] >= "0" && b[j2] <= "9") j2++;
      const na = Number(a.slice(i, i2)), nb = Number(b.slice(j, j2));
      if (na !== nb) return na - nb;
      i = i2; j = j2; continue;
    }
    if (ca !== cb) return ca < cb ? -1 : 1;
    i++; j++;
  }
  return (a.length - i) - (b.length - j);
}
function sortKeyFor(rec, key){
  let m = sortKeyCache.get(rec);
  if (!m){ m = {}; sortKeyCache.set(rec, m); }
  let v = m[key];
  if (v === undefined){
    const raw = getVal(rec, key);
    const s = String(raw === undefined || raw === null ? "" : raw);
    v = { s: s.toLowerCase(), num: (s.trim() !== "" && !isNaN(Number(s))) ? Number(s) : null };
    m[key] = v;
  }
  return v;
}

function dupKey(rec){
  // A duplicate is a row completely identical to another row - every
  // field, Timestamp included. Rows differing in any way are distinct
  // records and must never be grouped/hidden as duplicates: the same
  // event matched by two rules (different RuleTitle/Level/RuleFile),
  // or the same content recurring at a different time/RecordID.
  // Only the page's private provenance fields are excluded; the
  // canonical JSON form also avoids separator collisions that a
  // "k=v&k=v" join would allow in free-text values.
  const skip = new Set(["_source_file","_source_path","_dup"]);
  const canon = (o) => {
    if (o && typeof o === "object"){
      if (Array.isArray(o)) return o.map(canon);
      const out = {};
      for (const k of Object.keys(o).sort()){
        if (skip.has(k)) continue;
        out[k] = canon(o[k]);
      }
      return out;
    }
    return o;
  };
  return JSON.stringify(canon(rec));
}

function buildDupGroups(){
  dupGroups.clear();
  for (const r of records){
    r._dup = dupKey(r);
    if (!dupGroups.has(r._dup)) dupGroups.set(r._dup, []);
    dupGroups.get(r._dup).push(r);
  }
  dupBuilt = true;
}
function ensureDupGroups(){
  if (!dupBuilt) buildDupGroups();
}
function scheduleDupBuild(){
  // Duplicate grouping walks every record; do it in idle slices after the
  // first paint instead of blocking startup (detail dup info fills in when
  // it finishes; the Hide-duplicates toggle finishes it synchronously).
  if (dupBuilt || dupBuilding) return;
  dupBuilding = true;
  let i = 0;
  (function step(){
    const t0 = performance.now();
    while (i < records.length && performance.now() - t0 < 8){
      const r = records[i++];
      r._dup = dupKey(r);
      if (!dupGroups.has(r._dup)) dupGroups.set(r._dup, []);
      dupGroups.get(r._dup).push(r);
    }
    if (i < records.length){ requestAnimationFrame(step); return; }
    dupBuilt = true; dupBuilding = false;
  })();
}
function scheduleSearchPrewarm(){
  if (records.length < 5000) return;
  let i = 0;
  (function step(){
    const t0 = performance.now();
    while (i < records.length && performance.now() - t0 < 8){
      searchText(records[i]); i++;
    }
    if (i < records.length) requestAnimationFrame(step);
  })();
}

function filterAndSort(){
  prepareFilters();
  renderGen++;
  let filtered = records.filter(passesFilters);
  const decorated = filtered.map(rec => ({ rec, k: sortKeyFor(rec, sortKey) }));
  decorated.sort((a, b) => {
    const cmp = (a.k.num !== null && b.k.num !== null) ? a.k.num - b.k.num : natCmp(a.k.s, b.k.s);
    return sortDir * cmp;
  });
  filtered = decorated.map(d => d.rec);
  if (hideDups){
    ensureDupGroups();
    const seen = new Set();
    filtered = filtered.filter((r) => {
      if (seen.has(r._dup)) return false;
      seen.add(r._dup);
      return true;
    });
  }
  render(filtered, true);
}

function measureRowHeight(){
  const probe = document.createElement("tr");
  for (let i = 0; i < 8; i++){
    const td = document.createElement("td");
    td.className = i === 0 ? "mono nowrap" : "";
    td.textContent = "M";
    probe.appendChild(td);
  }
  els.tbody.appendChild(probe);
  const h = probe.getBoundingClientRect().height;
  probe.remove();
  rowH = h > 4 ? h : ROW_H_DEFAULT;
}
function spacerRow(height){
  const tr = document.createElement("tr");
  tr.className = "vspacer"; tr.style.height = height + "px";
  const td = document.createElement("td"); td.colSpan = 8;
  tr.appendChild(td);
  return tr;
}
function ensureVisible(idx){
  const v = els.wrap, top = idx * rowH, bottom = top + rowH;
  if (top < v.scrollTop) v.scrollTop = top;
  else if (bottom > v.scrollTop + v.clientHeight) v.scrollTop = bottom - v.clientHeight;
}
function scheduleRender(){
  if (rafPending) return;
  rafPending = true;
  requestAnimationFrame(() => { rafPending = false; render(currentFiltered, false); });
}
function hideDetailPanel(){
  els.detail.classList.remove("empty");
  els.detail.classList.add("hidden");
  syncDetailResizer();
}
function selectRow(i){
  selectedIdx = i; detailHidden = false;
  ensureVisible(i);
  const row = els.tbody.querySelector('tr[data-idx="' + i + '"]');
  if (row){
    els.tbody.querySelectorAll("tr.selected").forEach(r => r.classList.remove("selected"));
    row.classList.add("selected");
  } else {
    render(currentFiltered, false);
  }
  showDetail(currentFiltered[i]);
}
function render(filtered, force){
  currentFiltered = filtered;
  if (force){
    els.statsLine.innerHTML = (curInvalid ? '<b style="color:#f87171">invalid regex</b> · ' : '')
      + `Showing <b>${filtered.length}</b> of <b>${records.length}</b> records${hideDups ? ' · <span style="color:var(--accent)">duplicates hidden</span>' : ''}`;
  }
  if (!filtered.length){
    els.tbody.innerHTML = '<tr><td colspan="8" class="empty-box" style="padding:24px;text-align:center;color:var(--muted)">No matching records.</td></tr>';
    lastGeoKey = null;
    if (force){ updateSortIcons(); syncDetailResizer(); }
    return;
  }
  const viewH = els.wrap.clientHeight || 600;
  const start = Math.max(0, Math.floor(els.wrap.scrollTop / rowH) - OVERSCAN);
  const end = Math.min(filtered.length, start + Math.ceil(viewH / rowH) + OVERSCAN * 2);
  const geoKey = renderGen + "|" + start + "|" + end + "|" + rowH;
  if (!force && geoKey === lastGeoKey) return;
  lastGeoKey = geoKey;

  const frag = document.createDocumentFragment();
  if (start > 0) frag.appendChild(spacerRow(start * rowH));
  for (let i = start; i < end; i++){
    const rec = filtered[i];
    const tr = document.createElement("tr");
    tr.dataset.idx = i;
    tr.className = selectedIdx === i ? "selected" : "";
    tr.onclick = () => {
      if (window.getSelection && window.getSelection().toString()) return;
      if (selectedIdx === i){ selectedIdx = null; detailHidden = true; tr.classList.remove("selected"); hideDetailPanel(); }
      else selectRow(i);
    };
    const level = getVal(rec, "Level");
    const tsp = fmtTsParts(getVal(rec, "Timestamp"));
    const eidRaw = getVal(rec, "EventID");
    const eidTitle = EVENT_INFO[String(eidRaw)] ? eidRaw + " — " + EVENT_INFO[String(eidRaw)] : eidRaw;
    tr.innerHTML = `
      <td class="mono nowrap" title="${esc(getVal(rec,"Timestamp"))}">${esc(tsp.main)}${tsp.tz ? ` <span class="tz">${esc(tsp.tz)}</span>` : ""}</td>
      <td><span class="level-chip">${levelDot(level)}${levelBadge(level)}</span></td>
      <td class="mono" title="${esc(getVal(rec,"RuleTitle"))}">${esc(getVal(rec,"RuleTitle"))}</td>
      <td class="mono nowrap" title="${esc(getVal(rec,"Computer"))}">${esc(getVal(rec,"Computer"))}</td>
      <td class="mono nowrap" title="${esc(getVal(rec,"Channel"))}">${esc(getVal(rec,"Channel"))}</td>
      <td class="mono nowrap" title="${esc(eidTitle)}">${esc(getVal(rec,"EventID"))}</td>
      <td class="mono nowrap" title="${esc(getVal(rec,"RecordID"))}">${esc(getVal(rec,"RecordID"))}</td>
      <td class="mono nowrap" title="${esc(getVal(rec,"_source_file"))}" style="font-size:11px">${esc(getVal(rec,"_source_file"))}</td>
    `;
    frag.appendChild(tr);
  }
  if (end < filtered.length) frag.appendChild(spacerRow((filtered.length - end) * rowH));
  els.tbody.replaceChildren(frag);
  if (force){
    updateSortIcons();
    if (selectedIdx !== null && selectedIdx < filtered.length){
      showDetail(filtered[selectedIdx]);
    } else if (detailHidden){
      hideDetailPanel();
    } else {
      els.detail.classList.remove("hidden");
      els.detail.classList.add("empty");
      els.detail.innerHTML = '<div class="empty-box"><div style="font-size:28px;">📭</div><div>Select a row or press ↑ / ↓ to navigate.</div></div>';
      syncDetailResizer();
    }
  }
}

function updateSortIcons(){
  document.querySelectorAll("th.clickable").forEach(th => {
    const key = th.dataset.key;
    const icon = th.querySelector(".sort-icon");
    if (key === sortKey){
      th.classList.add("sorted");
      th.setAttribute("aria-sort", sortDir === -1 ? "descending" : "ascending");
      icon.textContent = sortDir === -1 ? "▲" : "▼";
    } else {
      th.classList.remove("sorted");
      th.removeAttribute("aria-sort");
      icon.textContent = "↕";
    }
  });
}

function fmtTs(s){
  // All timestamps are UTC (handler passes -U); drop the redundant +00:00 offset for display.
  return String(s == null ? "" : s).replace(/(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?) \+00:00$/, "$1");
}

function fmtTsParts(s){
  // Split "2025-01-10 15:08:55.622 +00:00" -> {main:"2025-01-10 15:08:55.622", tz:"UTC"}
  const str = String(s == null ? "" : s);
  let m = str.match(/^(.*\d)\s\+00:00$/);
  if (m) return { main: m[1], tz: "UTC" };
  m = str.match(/^(.*\d)\s([+-]\d{2}:\d{2})$/);
  if (m) return { main: m[1], tz: m[2] };
  m = str.match(/^(.*\d)\s(UTC|GMT|Z)$/);
  if (m) return { main: m[1], tz: m[2] === "Z" ? "UTC" : m[2] };
  return { main: str, tz: "" };
}

function semanticClass(label, val){
  const s = String(val == null ? "" : val);
  const k = String(label || "").toLowerCase();
  if (/^\d{4}-\d{2}-\d{2}/.test(s)) return "";                       // timestamps stay plain
  if (/\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(s)) return "hl-ip";          // IPv4 anywhere in value
  if (/^(?:[0-9a-f]{0,4}:){2,}[0-9a-f]{0,4}$/i.test(s) && s.includes(":")) return "hl-ip"; // IPv6
  if (/^S-1-\d+(-\d+)*$/.test(s)) return "hl-sid";                    // Windows SID
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s)) return "hl-guid";
  if (/^[0-9a-f]{32,64}$/i.test(s)) return "hl-hash";                 // MD5/SHA1/SHA256 hashes
  if (/(user|account|logon|subject|creator|caller|owner)/.test(k) && !/(ip|address|computer|host|domain|sid|id\b)/.test(k)) return "hl-user";
  if (/(computer|hostname|host|machine|workstation)/.test(k)) return "hl-host";
  if (/(domain|group)/.test(k)) return "hl-domain";
  if (/(process|application|app|image|executable|command|program|module|file(name)?|path|targetobject|sharename)/.test(k)
      || /\.(exe|dll|sys|drv|bat|cmd|ps1|vbs|js|jar|msi)\b/i.test(s)) return "hl-path";
  if (/(port|status|code|type|logonid|record|event|sequence|protocol|layer|direction|filter|layername)/.test(k) || /^0x[0-9a-f]+$/i.test(s)) return "hl-num";
  if (/^%%\d+$/.test(s) || /^-?\d+$/.test(s)) return "hl-num";          // %%14593 resource ids, plain numbers/counts/ports
  return "";
}

function flattenFields(rec){
  const primary = new Set(["Timestamp","Level","RuleTitle","EventTitle","Event Title","Computer","Hostname","Channel","EventID","Event ID","RecordID","Record ID","_source_file"]);
  const title = String(rec.RuleTitle || rec["Event Title"] || rec.EventTitle || "Event details");
  const chips = [];
  const chip = (label, val, cls) => {
    if (val === null || val === undefined || val === "") return;
    chips.push(`<span class="meta-chip"><span class="k">${esc(label)}</span><span class="v${cls ? " " + cls : ""}">${esc(String(val))}</span></span>`);
  };
  chip("Time", rec.Timestamp ? fmtTs(rec.Timestamp) : rec.Timestamp);
  if (rec.Level) chips.push(`<span class="meta-chip">${levelDot(rec.Level)}${levelBadge(rec.Level)}</span>`);
  chip("Computer", rec.Computer || rec.Hostname, "hl-host");
  chip("Channel", rec.Channel);
  const eidVal = rec.EventID !== undefined ? rec.EventID : rec["Event ID"];
  const eidMeaning = eidVal !== undefined && eidVal !== null && eidVal !== "" ? (EVENT_INFO[String(eidVal)] || "") : "";
  // With a known meaning, renderDetail already shows it in the eid-info
  // line ("Event 7045 — A service was installed"); an Event ID meta-chip
  // would repeat the same text. Only chip the bare id when there is no
  // meaning (and therefore no eid-info line).
  if (!eidMeaning){
    chip("Event ID", eidVal);
  }
  chip("Record ID", rec.RecordID !== undefined ? rec.RecordID : rec["Record ID"]);
  chip("Source", rec._source_file);

  const dupGroup = (rec._dup && dupGroups.has(rec._dup)) ? dupGroups.get(rec._dup) : [rec];
  const dupPaths = [...new Set(dupGroup.flatMap((r) => String(r.EvtxFile || "").split("¦").map((x) => x.trim()).filter(Boolean)))];

  const fields = [];
  const seen = new Set();
  const addField = (label, val) => {
    if (val === null || val === undefined || val === "") return;
    const key = label + "=" + String(val);
    if (seen.has(key)) return;
    seen.add(key);
    if (typeof val === "object") val = JSON.stringify(val);
    const s = fmtTs(String(val));
    const wide = s.length > 90 ? " wide" : "";
    const mono = /[\/\\.:]|^[0-9a-fx]+$/i.test(s) && s.length > 12 ? " mono" : "";
    fields.push(`<div class="field${wide}"><div class="k" title="${esc(label)}">${esc(label)}</div><div class="v${mono} ${semanticClass(label, s)}" title="Click to copy">${esc(s)}</div></div>`);
  };
  const walk = (obj, prefix) => {
    for (const [k, v] of Object.entries(obj)){
      if (k.startsWith("_")) continue;
      if (primary.has(k)) continue;
      if (v && typeof v === "object" && !Array.isArray(v)){
        walk(v, prefix ? prefix + " · " : "");
      } else if (Array.isArray(v)){
        addField(prefix + k, v.join(", "));
      } else if (k === "EvtxFile" && dupPaths.length > 1){
        addField(prefix + k, dupPaths.join("\n"));
      } else {
        addField(prefix + k, v);
      }
    }
  };
  walk(rec, "");
  if (dupGroup.length > 1){
    addField("Duplicate rows", dupGroup.length + " (completely identical rows in multiple outputs/files)");
    const srcs = [...new Set(dupGroup.map((r) => r._source_file).filter(Boolean))];
    if (srcs.length > 1) addField("Also in outputs", srcs.join("\n"));
    if (!rec.EvtxFile && dupPaths.length) addField("EVTXFILE", dupPaths.join("\n"));
  }
  return { title, chips: chips.join(""), fields: fields.join("") };
}

let detailRaf = false, detailPending = null;
function showDetail(rec){
  detailPending = rec;
  if (detailRaf) return;
  detailRaf = true;
  requestAnimationFrame(() => {
    detailRaf = false;
    const r = detailPending; detailPending = null;
    if (r) renderDetail(r);
  });
}
function renderDetail(rec){
  els.detail.classList.remove("empty", "hidden");
  detailHidden = false;
  const d = flattenFields(rec);
  const src = rec._source_file || "-";
  const eidVal = rec.EventID !== undefined ? rec.EventID : rec["Event ID"];
  const eidMeaning = eidVal !== undefined && eidVal !== null && eidVal !== "" ? (EVENT_INFO[String(eidVal)] || "") : "";
  const eidHtml = eidMeaning ? `<div class="eid-info">Event ${esc(eidVal)} — ${esc(eidMeaning)}</div>` : "";
  els.detail.innerHTML = `
    <div class="detail-head">
      <span class="title" title="${esc(d.title)}">${esc(d.title)}</span>
      <span class="src">${esc(src)}</span>
      <span class="spacer"></span>
      <button class="copy-btn" id="btnCopyInline" type="button">Copy</button>
    </div>
    ${d.chips ? `<div class="meta-strip">${d.chips}</div>` : ""}
    ${eidHtml}
    <div class="body">${d.fields || '<div class="field"><div class="v" style="color:var(--muted)">No additional fields.</div></div>'}</div>
  `;
  const b = document.getElementById("btnCopyInline");
  if (b) b.addEventListener("click", copyDetail);

  // click a value -> copy it
  els.detail.querySelectorAll(".field .v").forEach((el) => {
    el.addEventListener("click", () => {
      copyText(el.textContent.trim(), () => {
        el.classList.add("copied");
        setTimeout(() => el.classList.remove("copied"), 700);
      });
    });
  });
}

function copyText(text, onDone){
  const done = () => {
    toastMsg("Copied: " + (text.length > 56 ? text.slice(0, 56) + "…" : text));
    if (onDone) onDone();
  };
  const fallback = () => {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.cssText = "position:fixed;opacity:0;";
    document.body.appendChild(ta);
    ta.focus(); ta.select();
    try { document.execCommand("copy"); done(); }
    catch (e) { toastMsg("Copy failed — select the text manually"); }
    if (ta.remove) ta.remove(); else ta.style.display = "none";
  };
  if (navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(text).then(done).catch(fallback);
  } else {
    fallback();
  }
}

function copyDetail(){
  if (selectedIdx === null || selectedIdx >= currentFiltered.length) return;
  const r = currentFiltered[selectedIdx];
  const text = Object.entries(r)
    .filter(([k]) => !k.startsWith("_"))
    .map(([k,v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v, null, 2) : v}`)
    .join("\n");
  copyText(text);
}

function toastMsg(msg){
  els.toast.textContent = msg; els.toast.style.display = "block";
  setTimeout(() => { els.toast.style.display = "none"; }, 2500);
}

/* ---------- column resizing ---------- */
function initResizers(){
  const resizers = document.querySelectorAll(".resizer");
  const table = document.querySelector("table");
  const cols = table.querySelectorAll("colgroup col");
  let isResizing = false;
  let activeCol = null;
  let startX = 0;
  let startWidth = 0;

  const onMouseMove = (e) => {
    if (!isResizing || !activeCol) return;
    const w = Math.max(60, startWidth + (e.pageX - startX));
    activeCol.style.width = w + "px";
    colWidths[activeCol.dataset.key || activeCol.getAttribute("data-key")] = w;
  };
  const onMouseUp = () => {
    isResizing = false;
    activeCol = null;
    document.body.style.userSelect = "";
    document.removeEventListener("mousemove", onMouseMove);
    document.removeEventListener("mouseup", onMouseUp);
  };

  resizers.forEach((resizer, i) => {
    resizer.addEventListener("mousedown", (e) => {
      e.preventDefault();
      isResizing = true;
      activeCol = cols[i];
      startX = e.pageX;
      startWidth = activeCol.getBoundingClientRect().width;
      resizer.classList.add("is-dragging");
      document.body.style.userSelect = "none";
      document.addEventListener("mousemove", onMouseMove);
      document.addEventListener("mouseup", onMouseUp);
    });
  });
}

/* ---------- detail panel resizer (drag top border) ---------- */
function syncDetailResizer(){
  if (!els.detailResizer || !els.detail) return;
  const show = !els.detail.classList.contains("hidden") && !els.detail.classList.contains("empty");
  els.detailResizer.classList.toggle("active", show);
}

function isSideLayout(){
  return !!(els.main && els.main.classList.contains("side"));
}

function setLayout(side, save){
  layoutSide = !!side;
  if (els.main) els.main.classList.toggle("side", layoutSide);
  if (els.btnLayout) els.btnLayout.textContent = layoutSide ? "⇅ Bottom" : "⇆ Side";
  if (els.detail){
    els.detail.style.height = "";
    els.detail.style.width = "";
    els.detail.style.flex = "";
  }
  if (save !== false){
    try { localStorage.setItem("hayabusa-layout", layoutSide ? "side" : "bottom"); } catch (_) {}
  }
  syncDetailResizer();
}

function initDetailResizer(){
  const r = els.detailResizer;
  if (!r || !els.detail) return;
  let dragging = false, startX = 0, startY = 0, startW = 0, startH = 0;
  const onMove = (e) => {
    if (!dragging) return;
    if (isSideLayout()){
      const vw = window.innerWidth || 1200;
      const maxW = Math.max(320, vw * 0.75);
      let nw = startW + (startX - e.clientX);
      nw = Math.max(240, Math.min(maxW, nw));
      els.detail.style.width = nw + "px";
      els.detail.style.flex = "0 0 auto";
    } else {
      const maxH = Math.max(220, window.innerHeight * 0.85);
      let nh = startH + (startY - e.clientY);
      nh = Math.max(110, Math.min(maxH, nh));
      els.detail.style.height = nh + "px";
      els.detail.style.flex = "0 0 auto";
    }
  };
  const onUp = () => {
    if (!dragging) return;
    dragging = false;
    r.classList.remove("dragging");
    document.body.classList.remove("detail-resizing", "detail-resizing-side");
  };
  r.addEventListener("pointerdown", (e) => {
    e.preventDefault();
    dragging = true;
    startX = e.clientX; startY = e.clientY;
    const rect = els.detail.getBoundingClientRect();
    startW = rect.width; startH = rect.height;
    r.classList.add("dragging");
    document.body.classList.add(isSideLayout() ? "detail-resizing-side" : "detail-resizing");
    try { r.setPointerCapture(e.pointerId); } catch (_) {}
  });
  r.addEventListener("pointermove", onMove);
  r.addEventListener("pointerup", onUp);
  r.addEventListener("pointercancel", onUp);
  r.addEventListener("dblclick", () => {
    els.detail.style.height = "";
    els.detail.style.width = "";
    els.detail.style.flex = "";
  });
  syncDetailResizer();
}

/* ---------- wiring ---------- */
let filterTimer = null, filterDirty = false;
function requestFilter(){
  // Leading-and-trailing throttle, matching the dex report: bursts of
  // typing coalesce into one trailing filter pass at 100k records.
  if (filterTimer){ filterDirty = true; return; }
  filterAndSort();
  filterTimer = setTimeout(() => {
    filterTimer = null;
    if (filterDirty){ filterDirty = false; filterAndSort(); }
  }, 40);
}
function wireEvents(){
  els.q.addEventListener("input", requestFilter);
  els.regex.addEventListener("change", requestFilter);
  els.caseSel.addEventListener("change", requestFilter);
  els.searchAll.addEventListener("change", requestFilter);
  ["fLevel","fChannel","fComputer","fEventId","tFrom","tTo"].forEach(id =>
    document.getElementById(id).addEventListener("input", requestFilter));

  document.getElementById("btnClear").addEventListener("click", () => {
    els.q.value = ""; els.regex.checked = false; els.caseSel.checked = false;
    els.searchAll.checked = true;
    ["fLevel","fChannel","fComputer","fEventId","tFrom","tTo"].forEach(id => document.getElementById(id).value = "");
    selectedIdx = null;
    detailHidden = true;
    hideDups = false;
    if (els.btnHideDups){ els.btnHideDups.classList.remove("active"); els.btnHideDups.textContent = "⧉ Hide duplicates"; }
    filterAndSort();
    toastMsg("Filters cleared");
  });

  document.getElementById("btnCopy").addEventListener("click", copyDetail);

  if (els.btnHideDups){
    els.btnHideDups.addEventListener("click", () => {
      hideDups = !hideDups;
      els.btnHideDups.classList.toggle("active", hideDups);
      els.btnHideDups.textContent = hideDups ? "⧉ Duplicates hidden" : "⧉ Hide duplicates";
      filterAndSort();
      toastMsg(hideDups ? "Duplicate rows hidden" : "Showing duplicates");
    });
  }

  // info tooltip toggle
  const btnInfo = document.getElementById("btnInfo");
  const tooltip = document.getElementById("sourceTooltip");
  let tooltipOpen = false;
  btnInfo.addEventListener("click", (e) => {
    e.stopPropagation();
    tooltipOpen = !tooltipOpen;
    tooltip.style.display = tooltipOpen ? "block" : "none";
    btnInfo.classList.toggle("active", tooltipOpen);
  });
  document.addEventListener("click", () => {
    if (tooltipOpen) { tooltipOpen = false; tooltip.style.display = "none"; btnInfo.classList.remove("active"); }
  });

  document.querySelectorAll("th.clickable").forEach(th => {
    th.addEventListener("click", () => {
      const key = th.dataset.key;
      if (sortKey === key){
        if (sortDir === -1) sortDir = 1;
        else { sortKey = null; sortDir = -1; }
      } else { sortKey = key; sortDir = -1; }
      filterAndSort();
    });
  });

  // ↑/↓ (and j/k) move the selection through the current results; detail follows.
  // PgUp/PgDn/Home/End jump by page; selection updates in place.
  document.addEventListener("keydown", (e) => {
    const t = e.target;
    if (t && (t.tagName === "INPUT" || t.tagName === "SELECT" || t.tagName === "TEXTAREA" || t.isContentEditable)) return;
    const down = e.key === "ArrowDown" || e.key === "j" || e.key === "J";
    const up = e.key === "ArrowUp" || e.key === "k" || e.key === "K";
    const pageD = e.key === "PageDown", pageU = e.key === "PageUp";
    const home = e.key === "Home", end = e.key === "End";
    if (!down && !up && !pageD && !pageU && !home && !end) return;
    if (!currentFiltered.length) return;
    e.preventDefault();
    const page = Math.max(1, Math.floor(els.wrap.clientHeight / rowH) - 1);
    let idx = selectedIdx;
    if (idx === null) idx = (up || pageU || end) ? currentFiltered.length - 1 : 0;
    else if (down) idx++;
    else if (up) idx--;
    else if (pageD) idx += page;
    else if (pageU) idx -= page;
    else if (home) idx = 0;
    else if (end) idx = currentFiltered.length - 1;
    selectRow(Math.min(Math.max(idx, 0), currentFiltered.length - 1));
  });

  els.wrap.addEventListener("scroll", scheduleRender, { passive: true });
  let resizeTimer = null;
  window.addEventListener("resize", () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => { measureRowHeight(); render(currentFiltered, false); }, 120);
  });

  initResizers();
  initDetailResizer();

  if (els.btnLayout){
    els.btnLayout.addEventListener("click", () => {
      setLayout(!layoutSide, true);
      toastMsg(layoutSide ? "Detail panel: side-by-side" : "Detail panel: bottom");
    });
  }
  setLayout(layoutSide, false);
}

function init(){
  try {
    buildFilters();
    measureRowHeight();
    filterAndSort();
    wireEvents();
    scheduleDupBuild();
    scheduleSearchPrewarm();
  } catch(e){
    if (els && els.detail) {
      els.detail.innerHTML = '<div class="empty"><div style="color:#f87171;margin-bottom:8px;">JavaScript error:</div><div style="color:var(--muted);font-family:var(--mono);font-size:11px;white-space:pre-wrap;">'+esc(e.message)+'</div></div>';
    }
    console.error(e);
  }
}

function setControlsEnabled(on){
  document.querySelectorAll("input,select,button").forEach(el => { el.disabled = !on; });
}
async function boot(){
  setControlsEnabled(false);
  if (els.statsLine) els.statsLine.textContent = "Loading…";
  await new Promise(r => setTimeout(r, 0));
  const node = document.getElementById("report-data");
  let text = (node && node.textContent) || "";
  if (node) node.textContent = "";
  try {
    if (text.startsWith("gzip:")){
      if (typeof DecompressionStream === "undefined"){
        throw new Error("compressed report needs a modern browser (Chrome 80+, Firefox 113+, Safari 16.4+)");
      }
      const bin = atob(text.slice(5));
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      text = await new Response(
        new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"))).text();
    }
    records = JSON.parse(text);
    text = null;
  } catch (e) {
    const msg = "Could not load report data: " + (e && e.message || e);
    if (els.statsLine) els.statsLine.innerHTML = '<b style="color:#f87171">' + esc(msg) + '</b>';
    return;
  }
  init();
  setControlsEnabled(true);
}

if (document.readyState === "loading"){
  document.addEventListener("DOMContentLoaded", boot);
} else {
  boot();
}
"""

HTML_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hayabusa Report — Interactive Search</title>
<style>{css}</style>
</head>
<body>
<div class="app">
  <header>
    <div class="title-row">
      <h1>🔍 Hayabusa Report Search</h1>
      <div class="sub" id="countLine">{records_count} records</div>
      <div class="sub stats-inline" id="statsLine"></div>
      <button class="info-btn" id="btnInfo" title="Show source breakdown">ℹ️</button>
      <div class="source-tooltip" id="sourceTooltip">{sources}</div>
    </div>
    <div class="toolbar">
      <div class="tb-group tb-search">
        <input type="search" id="q" placeholder="Search keyword / regex…" spellcheck="false">
        <label class="chk"><input type="checkbox" id="regex">Regex</label>
        <label class="chk"><input type="checkbox" id="case">Case</label>
        <label class="chk"><input type="checkbox" id="searchAll" checked>All fields</label>
      </div>
      <div class="tb-sep"></div>
      <div class="tb-group">
        <label class="fld">Level<select id="fLevel"><option value="">—</option></select></label>
        <label class="fld">Channel<select id="fChannel"><option value="">—</option></select></label>
        <label class="fld wide">Computer<select id="fComputer"><option value="">—</option></select></label>
        <label class="fld">Event ID<select id="fEventId"><option value="">—</option></select></label>
      </div>
      <div class="tb-sep"></div>
      <div class="tb-group">
        <label class="fld">From<input type="text" id="tFrom" placeholder="YYYY-MM-DD"></label>
        <label class="fld">To<input type="text" id="tTo" placeholder="YYYY-MM-DD"></label>
      </div>
      <div class="tb-actions">
        <button class="secondary" id="btnHideDups" title="Hide rows that are completely identical to an earlier row">⧉ Hide duplicates</button>
        <button class="secondary" id="btnLayout" title="Toggle detail panel: bottom / side-by-side">⇆ Side</button>
        <button class="danger" id="btnClear">Clear</button>
        <button class="secondary" id="btnCopy">Copy row</button>
      </div>
    </div>
  </header>
  <div class="main" id="main">
    <div class="table-wrap">
      <table>
        <colgroup>
          <col data-key="Timestamp" style="width:170px">
          <col data-key="Level" style="width:130px">
          <col data-key="RuleTitle" style="width:220px">
          <col data-key="Computer" style="width:150px">
          <col data-key="Channel" style="width:100px">
          <col data-key="EventID" style="width:80px">
          <col data-key="RecordID" style="width:80px">
          <col data-key="_source_file" style="width:150px">
        </colgroup>
        <thead>
          <tr>
            <th class="clickable resizable" data-key="Timestamp">Time<span class="sort-icon">↕</span><span class="resizer"></span></th>
            <th class="clickable resizable" data-key="Level">Level<span class="sort-icon">↕</span><span class="resizer"></span></th>
            <th class="clickable resizable" data-key="RuleTitle">Rule / Title<span class="sort-icon">↕</span><span class="resizer"></span></th>
            <th class="clickable resizable" data-key="Computer">Computer<span class="sort-icon">↕</span><span class="resizer"></span></th>
            <th class="clickable resizable" data-key="Channel">Channel<span class="sort-icon">↕</span><span class="resizer"></span></th>
            <th class="clickable resizable" data-key="EventID">Event ID<span class="sort-icon">↕</span><span class="resizer"></span></th>
            <th class="clickable resizable" data-key="RecordID">Record ID<span class="sort-icon">↕</span><span class="resizer"></span></th>
            <th class="clickable resizable" data-key="_source_file">Source<span class="sort-icon">↕</span><span class="resizer"></span></th>
          </tr>
        </thead>
        <tbody id="tbody"></tbody>
      </table>
    </div>
    <div class="detail-resizer" id="detailResizer" title="Drag to resize detail panel · Double-click to reset"></div>
    <div class="detail hidden" id="detail"><div class="empty-box"><div style="font-size:28px;">📭</div><div>Select a row or press ↑ / ↓ to navigate.</div></div></div>
  </div>
  <div class="toast" id="toast"></div>
</div>
<script type="application/json" id="report-data">{json_data}</script>
<script>{js}</script>
</body>
</html>
"""


def _embed_records(records: Any) -> str:
    """Embed records as JSON text; gzip+base64 for large payloads.

    Mirrors directory_extractor.core.report_html: plain JSON below the
    threshold, otherwise gzip/base64 inflated with DecompressionStream
    and parsed with JSON.parse. At 100k records this keeps the HTML
    roughly 10x smaller and opening it fast.
    """
    text = json.dumps(records, ensure_ascii=False, separators=(",", ":"))
    text = re.sub(r"[<>&]",
                  lambda m: {"<": "\\u003c", ">": "\\u003e",
                             "&": "\\u0026"}[m.group(0)], text)
    if len(text) < 500_000:
        return text
    return "gzip:" + base64.b64encode(
        gzip.compress(text.encode("utf-8"), 6)).decode("ascii")


def write_html(report_dir: Path, output: Path) -> int:
    records = collect_records(report_dir)

    sources: dict[str, int] = {}
    for rec in records:
        sf = rec.get("_source_file", "unknown")
        sources[sf] = sources.get(sf, 0) + 1
    sources_str = "; ".join(f"{k}: {v}" for k, v in sorted(sources.items()))

    html = HTML_TEMPLATE
    html = html.replace("{css}", CSS)
    html = html.replace("{records_count}", str(len(records)))
    html = html.replace("{sources}", sources_str)
    html = html.replace("{js}", JS)
    html = html.replace("{json_data}", _embed_records(records))

    output.write_text(html, encoding="utf-8")
    print(f"[+] Wrote {output} ({len(records)} records, {len(sources)} source files)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="hayabusa-search",
        description="Build an interactive HTML search page from a hayabusa-handler report.",
    )
    parser.add_argument("report_dir", help="Path to the report/ directory")
    parser.add_argument("output", nargs="?", default="report/interactive-search.html",
                        help="Output HTML path (default: report/interactive-search.html)")
    ns = parser.parse_args()

    report_dir = Path(ns.report_dir).expanduser().resolve(strict=True)
    output = Path(ns.output).expanduser()
    if not output.is_absolute():
        output = Path.cwd() / output
    output.parent.mkdir(parents=True, exist_ok=True)

    return write_html(report_dir, output)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n[!] Interrupted.", file=sys.stderr)
        raise SystemExit(130)

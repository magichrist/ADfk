#!/usr/bin/env python3
"""Create a broad, reproducible Hayabusa report from one or more EVTX files.

Usage:
    hayabusa-handler <EventFile>... [HayabusaDirectory]

Multiple EVTX files are processed together into one consolidated report
and timeline. The optional trailing directory is the extracted Hayabusa
distribution root, e.g. a folder containing `hayabusa`, `config/`, and
`rules/`. A direct path to the Hayabusa executable is also accepted.
Without it, `hayabusa` must be in PATH and its matching rules/config
distribution must be discoverable.

Only Python's standard library is required.

After the report is complete, if `hayabusa-search.py` sits next to this
file, it is loaded and used to generate `report/report.html`
(best-effort: a failure there never fails the main report run).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TOOL_NAME = "hayabusa-handler"
REPORT_NAME = "report"
HAYABUSA_RELEASES_URL = "https://github.com/Yamato-Security/hayabusa/releases/latest"
COMMANDS = (
    "dfir-timeline",
    "search",
    "log-metrics",
    "eid-metrics",
    "computer-metrics",
    "logon-summary",
    "extract-base64",
    "pivot-keywords-list",
    "expand-list",
    "list-profiles",
    "config-critical-systems",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def is_executable_file(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def clean_report_dir(path: Path) -> None:
    """Remove report/ itself safely; never follow a symlink."""
    if path.is_symlink():
        path.unlink()
    elif path.exists():
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()
    path.mkdir(parents=True, exist_ok=True)


def looks_like_distribution(root: Path) -> bool:
    return (root / "rules" / "config").is_dir() and (root / "config").is_dir()


def binary_candidates(root: Path) -> list[Path]:
    names = ("hayabusa", "hayabusa.exe", "Hayabusa")
    candidates: list[Path] = []
    for name in names:
        candidates.extend((root / name, root / "bin" / name, root / "target" / "release" / name))
    # Some archives contain a nested top-level folder. Search only a few levels
    # so a typo cannot trigger a scan of an enormous directory tree.
    try:
        root_depth = len(root.parts)
        for base, dirs, files in os.walk(root):
            current = Path(base)
            depth = len(current.parts) - root_depth
            dirs[:] = [d for d in dirs if d not in {"rules", ".git", "target", "node_modules"} and depth < 3]
            for name in names:
                if name in files:
                    candidates.append(current / name)
    except OSError:
        pass

    seen: set[str] = set()
    result: list[Path] = []
    for candidate in candidates:
        try:
            resolved = candidate.resolve(strict=True)
        except OSError:
            continue
        key = str(resolved)
        if key not in seen and is_executable_file(resolved):
            seen.add(key)
            result.append(resolved)
    return result


def find_distribution_root(binary: Path, hints: list[Path]) -> Path | None:
    # Prefer the closest ancestor containing both the packaged config and rules.
    ancestors: list[Path] = []
    for parent in binary.parents:
        ancestors.append(parent)
        if len(ancestors) >= 7:
            break
    for hint in hints:
        try:
            hint = hint.resolve(strict=True)
        except OSError:
            continue
        if hint.is_file():
            hint = hint.parent
        if hint not in ancestors:
            ancestors.append(hint)
        for parent in hint.parents:
            if parent not in ancestors:
                ancestors.append(parent)
            if len(ancestors) >= 30:
                break
    for candidate in ancestors:
        if looks_like_distribution(candidate):
            return candidate
    return None


def _hayabusa_setup_hint() -> str:
    """Download/unzip instructions shown when no Hayabusa engine is found.

    Hayabusa is a large, platform-specific vendored tool: it is not part of
    this repo (git-ignored, see .gitignore) and not a pip dependency, so a
    fresh clone does not have it until the user fetches a release zip.
    """
    return (
        "EVTX parsing is done by the external Hayabusa engine, which is "
        "not part of this repo and must be downloaded once.\n\n"
        "Set it up:\n"
        f"  1. Download the latest release zip for your OS/architecture:\n"
        f"       {HAYABUSA_RELEASES_URL}\n"
        "     e.g. hayabusa-<version>-mac-aarch64.zip (Apple Silicon Mac),\n"
        "          hayabusa-<version>-mac-x64.zip (Intel Mac),\n"
        "          hayabusa-<version>-lin-x64-gnu.zip (Linux 64-bit),\n"
        "          hayabusa-<version>-win-x64.zip (Windows 64-bit),\n"
        "     or hayabusa-<version>-all-platforms.zip.\n"
        "  2. Unzip it keeping everything intact - the `hayabusa` executable\n"
        "     together with its `config/` and `rules/` folders (unzip alone\n"
        "     is not enough if you move only the binary).\n"
        "  3. Use it one of these ways, then re-run the same command:\n"
        "       * place the folder next to dex.py as `hayabusa-4/`\n"
        "         (a versioned `hayabusa-4*/` folder works too), or\n"
        "       * pass its path as the last argument:\n"
        "           hayabusa-handler <file.evtx> <path-to-hayabusa-folder>\n"
        "       * or put the executable (with config/ and rules/ alongside)\n"
        "         on PATH."
    )


def resolve_hayabusa(explicit_dir: str | None, cwd: Path) -> tuple[Path, Path, Path, Path]:
    """Return (binary, distribution_root, rules_dir, rules_config_dir)."""
    hints: list[Path] = []

    if explicit_dir:
        supplied = Path(explicit_dir).expanduser()
        try:
            supplied = supplied.resolve(strict=True)
        except OSError as exc:
            raise ValueError(f"Hayabusa path does not exist: {explicit_dir} ({exc})") from exc

        if supplied.is_file():
            binary = supplied
            if not is_executable_file(binary):
                raise ValueError(f"Hayabusa executable is not executable: {binary}\nRun: chmod +x '{binary}'")
            hints.append(binary.parent)
        elif supplied.is_dir():
            hints.append(supplied)
            candidates = binary_candidates(supplied)
            if not candidates:
                raise ValueError(
                    f"Could not find an executable Hayabusa binary inside: {supplied}\n"
                    "Expected a distribution containing `hayabusa`, `config/`, and `rules/`.\n"
                    f"Download the latest release zip and unzip it intact: {HAYABUSA_RELEASES_URL}"
                )
            # Prefer the executable directly under the provided distribution root.
            def candidate_rank(path: Path) -> tuple[int, int]:
                try:
                    depth = len(path.relative_to(supplied).parts)
                except ValueError:  # e.g. a symlink that resolves outside the archive root
                    depth = 999
                return depth, len(str(path))
            binary = min(candidates, key=candidate_rank)
        else:
            raise ValueError(f"Hayabusa path is neither a file nor directory: {supplied}")
    else:
        located = shutil.which("hayabusa")
        if not located:
            raise FileNotFoundError(
                "`hayabusa` was not found in PATH and no Hayabusa folder "
                "was supplied.\n\n" + _hayabusa_setup_hint()
            )
        binary = Path(located).resolve(strict=True)
        hints.extend((cwd, binary.parent))

    root = find_distribution_root(binary, hints)
    if root is None:
        if explicit_dir:
            raise ValueError(
                "Found the Hayabusa executable, but could not find its distribution layout.\n"
                "The supplied directory must contain both `rules/config/` and `config/`, "
                "alongside the `hayabusa` executable - keep the whole extracted "
                "release zip together, do not move only the binary.\n\n"
                + _hayabusa_setup_hint()
            )
        raise ValueError(
            "Found `hayabusa` in PATH, but could not find its matching `rules/config/` and `config/` folders.\n"
            "Pass the extracted Hayabusa distribution as the second argument, for example:\n"
            "  hayabusa-handler evidence.evtx /path/to/hayabusa-4.5.2-mac-aarch64\n\n"
            + _hayabusa_setup_hint()
        )

    rules_dir = root / "rules"
    rules_config = rules_dir / "config"
    if not rules_dir.is_dir() or not rules_config.is_dir():
        raise ValueError(
            f"Incomplete Hayabusa rules directory: {rules_dir}\n"
            "Re-download the latest release zip and unzip it keeping "
            "`rules/` (with `rules/config/`) and `config/` intact alongside "
            f"the executable:\n  {HAYABUSA_RELEASES_URL}"
        )
    if not (root / "config" / "profiles.yaml").is_file():
        raise ValueError(
            f"Missing {root / 'config' / 'profiles.yaml'}. The extracted Hayabusa config directory appears incomplete.\n"
            "Re-download the latest release zip and unzip it keeping "
            "`config/` and `rules/` intact alongside the executable:\n"
            f"  {HAYABUSA_RELEASES_URL}"
        )
    return binary, root, rules_dir, rules_config


def save_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", errors="replace")


def run_command(
    name: str,
    argv: list[str],
    log_path: Path,
    manifest: list[dict[str, Any]],
    cwd: Path,
    *,
    timeout: int | None = None,
) -> int:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    started = time.time()
    item: dict[str, Any] = {
        "name": name,
        "argv": argv,
        "cwd": str(cwd),
        "started_utc": utc_now(),
        "log": str(log_path),
        "status": "running",
    }
    print(f"[+] {name}", flush=True)
    try:
        with log_path.open("w", encoding="utf-8", errors="replace") as output:
            completed = subprocess.run(
                argv,
                cwd=str(cwd),
                stdout=output,
                stderr=subprocess.STDOUT,
                check=False,
                timeout=timeout,
                env={**os.environ, "NO_COLOR": "1"},
            )
        item["returncode"] = completed.returncode
        item["status"] = "ok" if completed.returncode == 0 else "failed"
    except subprocess.TimeoutExpired as exc:
        item["status"] = "failed"
        item["error"] = f"Timed out after {timeout} seconds"
        item["returncode"] = 124
        with log_path.open("a", encoding="utf-8", errors="replace") as output:
            output.write(f"\n[wrapper] {item['error']}\n")
    except OSError as exc:
        item["status"] = "failed"
        item["error"] = str(exc)
        item["returncode"] = 126
        save_text(log_path, f"[wrapper] Could not execute command: {exc}\n")

    item["finished_utc"] = utc_now()
    item["duration_seconds"] = round(time.time() - started, 3)
    manifest.append(item)
    status = "OK" if item["status"] == "ok" else f"FAILED ({item.get('returncode')})"
    print(f"    {status} — {log_path}", flush=True)
    return int(item.get("returncode", 1))


def probe_help(binary: Path, command: str, report: Path, cwd: Path, manifest: list[dict[str, Any]]) -> tuple[bool, str]:
    path = report / "help" / f"{command}.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    argv = [str(binary), command, "--help"]
    started = time.time()
    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            check=False,
            env={**os.environ, "NO_COLOR": "1"},
        )
        output = completed.stdout or ""
        save_text(path, output)
        supported = completed.returncode == 0 and ("Usage:" in output or "USAGE:" in output or command in output)
        result = {
            "name": f"help:{command}", "argv": argv, "cwd": str(cwd),
            "started_utc": utc_now(), "finished_utc": utc_now(),
            "duration_seconds": round(time.time() - started, 3),
            "log": str(path), "returncode": completed.returncode,
            "status": "ok" if supported else "unsupported",
        }
    except OSError as exc:
        output = f"Could not query help: {exc}\n"
        save_text(path, output)
        supported = False
        result = {
            "name": f"help:{command}", "argv": argv, "cwd": str(cwd),
            "started_utc": utc_now(), "finished_utc": utc_now(),
            "duration_seconds": round(time.time() - started, 3),
            "log": str(path), "status": "unsupported", "error": str(exc),
        }
    manifest.append(result)
    print(f"[+] help:{command}: {'SUPPORTED' if supported else 'not available'}", flush=True)
    return supported, output


def has_option(help_text: str, option: str) -> bool:
    return option in help_text


def event_args(binary: Path, command: str, event_files: list[Path], staging_dir: Path,
               help_text: str, rules_config: Path, *, recovery: bool = False) -> list[str]:
    args = [str(binary), command]
    if len(event_files) > 1 and "-d, --directory" in help_text:
        # Consolidated run: scan the staging directory holding every EVTX.
        args.extend(["-d", str(staging_dir)])
    else:
        for event_file in event_files:
            args.extend(["-f", str(event_file)])
    args.extend(["-K", "-q"])
    if "-v, --verbose" in help_text:
        args.append("-v")
    if "-U, --utc" in help_text:
        args.append("-U")
    if "-c, --rules-config" in help_text:
        args.extend(["-c", str(rules_config)])
    if "--threads" in help_text:
        args.extend(["--threads", os.environ.get("HAYABUSA_THREADS", "2")])
    if recovery and "-x, --recover-records" in help_text:
        args.append("-x")
    return args


def copy_runtime_config(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, destination, symlinks=False)


def write_rule_inventory(rules_dir: Path, report: Path) -> int:
    output = report / "aux" / "rule-files.txt"
    output.parent.mkdir(parents=True, exist_ok=True)
    paths = sorted(
        p.relative_to(rules_dir).as_posix()
        for p in rules_dir.rglob("*")
        if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
    )
    output.write_text("\n".join(paths) + ("\n" if paths else ""), encoding="utf-8")
    return len(paths)


def ensure_not_deleted_by_report(path: Path, report: Path, label: str) -> None:
    try:
        resolved = path.resolve(strict=True)
        report_abs = report.resolve()
    except OSError:
        return
    if resolved == report_abs or report_abs in resolved.parents:
        raise ValueError(f"{label} is inside {REPORT_NAME}/, which this command recreates: {resolved}")


def _dedup_event_key(rec: Any) -> tuple:
    """Identity key for --dd deduplication.

    A row is a duplicate only if it is *completely identical* to an
    earlier row - every field, Timestamp included. Rows that merely
    describe the same event are NOT duplicates and must be kept: two
    different rules can match one event (rows differ in RuleTitle /
    Level / RuleFile / RuleID), and the same event content can recur at
    a different time / RecordID. Keying on (Timestamp, EventID,
    RecordID, Computer, Channel) alone wrongly collapsed those distinct
    detections (and a key without Timestamp would wrongly collapse
    distinct occurrences), so the key is the full row.
    """
    if not isinstance(rec, dict):
        return ("raw", json.dumps(rec, sort_keys=True, default=str))
    return ("f", json.dumps(rec, sort_keys=True, default=str))


def _deduplicate_jsonl(path: Path) -> int:
    text = path.read_text(encoding="utf-8", errors="replace")
    if not text.strip():
        return 0
    decoder = json.JSONDecoder()
    idx, n = 0, len(text)
    seen: set[tuple] = set()
    kept: list[str] = []
    removed = 0
    while idx < n:
        while idx < n and text[idx] in " \t\r\n":
            idx += 1
        if idx >= n:
            break
        start = idx
        try:
            obj, end = decoder.raw_decode(text, idx)
        except json.JSONDecodeError:
            nxt = text.find("{", idx + 1)
            if nxt == -1:
                break
            idx = nxt
            continue
        key = _dedup_event_key(obj)
        if key in seen:
            removed += 1
        else:
            seen.add(key)
            kept.append(text[start:end])
        idx = end
    if removed:
        path.write_text(("\n".join(kept) + "\n") if kept else "", encoding="utf-8")
    return removed


def _deduplicate_csv(path: Path) -> int:
    with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        rows = list(csv.reader(fh))
    if len(rows) < 2:
        return 0
    seen: set[tuple] = set()
    kept = [rows[0]]
    removed = 0
    for row in rows[1:]:
        t = tuple(row)
        if t in seen:
            removed += 1
        else:
            seen.add(t)
            kept.append(row)
    if removed:
        with path.open("w", encoding="utf-8", newline="") as fh:
            csv.writer(fh, lineterminator="\n").writerows(kept)
    return removed


def deduplicate_report(report: Path) -> dict[str, Any]:
    """Remove duplicate rows inside each generated .jsonl/.csv output file."""
    info: dict[str, Any] = {"enabled": True, "files": {}, "total_removed": 0}
    targets = sorted(report.rglob("*.jsonl")) + sorted(report.rglob("*.csv"))
    for path in targets:
        if "hayabusa-workspace" in path.parts:
            continue
        try:
            removed = _deduplicate_jsonl(path) if path.suffix.lower() == ".jsonl" else _deduplicate_csv(path)
        except OSError as exc:
            print(f"[!] --dd: could not deduplicate {path}: {exc}")
            continue
        if removed:
            rel = path.relative_to(report).as_posix()
            info["files"][rel] = removed
            info["total_removed"] += removed
            print(f"[+] --dd: removed {removed} duplicate row(s) from {rel}")
    return info


def generate_interactive_search(report: Path) -> dict[str, Any]:
    """Generate report/report.html via hayabusa-search.py located
    next to this handler. Best-effort: never fails the main report run."""
    import importlib.util

    out = report / "report.html"
    script = Path(__file__).resolve().parent / "hayabusa-search.py"
    info: dict[str, Any] = {"html": str(out), "generator": str(script)}
    if not script.is_file():
        info["status"] = "skipped"
        info["reason"] = "hayabusa-search.py not found next to hayabusa-handler.py"
        print(f"[!] Interactive search skipped: {info['reason']}")
        return info
    try:
        spec = importlib.util.spec_from_file_location("hayabusa_search_gen", script)
        if spec is None or spec.loader is None:
            raise ImportError(f"Cannot load generator module from {script}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        rc = mod.write_html(report, out)
        info["status"] = "ok" if rc == 0 and out.is_file() else "failed"
        if out.is_file():
            info["size_bytes"] = out.stat().st_size
    except Exception as exc:  # report itself is already complete; don't fail the run
        info["status"] = "failed"
        info["error"] = str(exc)
        print(f"[!] Interactive search generation failed: {exc}")
    if info["status"] == "ok":
        print(f"[+] Interactive search: {out}")
    return info


def main() -> int:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Create a broad Hayabusa report from one or more EVTX files (processed together as one consolidated timeline).",
        usage="hayabusa-handler <EventFile>... [HayabusaDirectory]",
    )
    parser.add_argument(
        "inputs", nargs="+", metavar="INPUT",
        help="One or more Windows Event Log (.evtx) files, optionally followed by the extracted "
             "Hayabusa distribution directory (contains hayabusa, config/, rules/); PATH is used if omitted",
    )
    parser.add_argument("--dd", action="store_true",
                        help="Deduplicate: skip EVTX inputs identical by SHA-256 and strip rows that are completely identical to an earlier row (every field incl. Timestamp) from generated outputs; rows differing in any way - different time, or a different rule matching the same event - are kept")
    ns = parser.parse_args()

    # Split trailing Hayabusa directory from the EVTX list: argparse's greedy
    # nargs="+" would otherwise swallow it into the files.
    args_in = list(ns.inputs)
    hayabusa_dir: str | None = None
    if len(args_in) > 1:
        last = Path(args_in[-1]).expanduser()
        if last.is_dir() or (not last.is_file() and last.suffix.lower() != ".evtx"):
            hayabusa_dir = args_in.pop()

    cwd = Path.cwd().resolve()
    event_files: list[Path] = []
    seen: set[str] = set()
    for name in args_in:
        try:
            resolved = Path(name).expanduser().resolve(strict=True)
        except OSError as exc:
            print(f"[!] Cannot access EVTX file {name!r}: {exc}", file=sys.stderr)
            return 2
        if not resolved.is_file():
            print(f"[!] Input is not a regular file: {resolved}", file=sys.stderr)
            return 2
        if str(resolved) not in seen:
            seen.add(str(resolved))
            event_files.append(resolved)

    duplicate_inputs: list[str] = []
    if ns.dd and len(event_files) > 1:
        seen_hash: dict[str, Path] = {}
        unique_files: list[Path] = []
        for ef in event_files:
            h = sha256_file(ef)
            if h in seen_hash:
                duplicate_inputs.append(ef.name)
                print(f"[!] --dd: skipping duplicate input {ef} (identical SHA-256 to {seen_hash[h]})")
            else:
                seen_hash[h] = ef
                unique_files.append(ef)
        event_files = unique_files

    report = cwd / REPORT_NAME
    try:
        for ef in event_files:
            ensure_not_deleted_by_report(ef, report, "Input EVTX")
        binary, install_root, rules_dir, rules_config = resolve_hayabusa(hayabusa_dir, cwd)
        ensure_not_deleted_by_report(binary, report, "Hayabusa binary")
        ensure_not_deleted_by_report(install_root, report, "Hayabusa distribution")
    except (ValueError, FileNotFoundError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    try:
        clean_report_dir(report)
        for folder in (
            "help", "logs", "timeline", "search", "metrics", "summaries",
            "extracted", "pivots", "aux",
        ):
            (report / folder).mkdir(parents=True, exist_ok=True)
        workspace = report / "aux" / "hayabusa-workspace"
        copy_runtime_config(install_root / "config", workspace / "config")
        # Multi-file runs scan a staging dir (symlinks) so every Hayabusa
        # subcommand sees one consolidated input set.
        staging_dir = workspace / "evtx-input" if len(event_files) > 1 else event_files[0]
        if len(event_files) > 1:
            staging_dir.mkdir(parents=True, exist_ok=True)
            for i, ef in enumerate(event_files):
                link = staging_dir / f"{i:03d}-{ef.name}"
                try:
                    link.symlink_to(ef)
                except OSError:
                    shutil.copy2(ef, link)
    except OSError as exc:
        print(f"[!] Cannot prepare report directory/workspace: {exc}", file=sys.stderr)
        return 1

    manifest: list[dict[str, Any]] = []
    started = time.time()
    input_files_meta: list[dict[str, Any]] = []
    for ef in event_files:
        st = ef.stat()
        input_files_meta.append({
            "path": str(ef),
            "filename": ef.name,
            "size_bytes": st.st_size,
            "modified_utc": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
            "sha256_before": sha256_file(ef),
        })
    input_meta = {
        **input_files_meta[0],
        "files": input_files_meta,
        "file_count": len(input_files_meta),
        "total_size_bytes": sum(m["size_bytes"] for m in input_files_meta),
        "unchanged_during_run": True,
    }
    tool_meta = {
        "binary": str(binary),
        "binary_sha256": sha256_file(binary),
        "distribution_root": str(install_root),
        "rules_dir": str(rules_dir),
        "rules_config_dir": str(rules_config),
        "runtime_config_copy": str(workspace / "config"),
    }

    # Preserve exact tool version and top-level help for reproducibility.
    # This build rejects --version/--help/-V/-h at the top level; the `help`
    # subcommand prints the banner (first line carries the version).
    run_command("version", [str(binary), "help"], report / "help" / "version.txt", manifest, workspace)
    run_command("top-level-help", [str(binary), "help"], report / "help" / "hayabusa-help.txt", manifest, workspace)

    help_texts: dict[str, str] = {}
    supported: dict[str, bool] = {}
    for command in COMMANDS:
        supported[command], help_texts[command] = probe_help(binary, command, report, workspace, manifest)

    rules_count = write_rule_inventory(rules_dir, report)
    save_text(
        report / "aux" / "installation-layout.txt",
        f"Binary: {binary}\nDistribution root: {install_root}\n"
        f"Application config copied to: {workspace / 'config'}\n"
        f"Rules: {rules_dir}\nRules config: {rules_config}\n"
        f"YAML/YML rule files: {rules_count}\n",
    )

    # Capture the profile catalogue. This does not mutate the user's install.
    if supported.get("list-profiles"):
        run_command(
            "list-profiles",
            [str(binary), "list-profiles", "-K", "-q"],
            report / "help" / "available-output-profiles.txt",
            manifest,
            workspace,
        )

    # Extract rule field-modifier placeholders for documentation/triage.
    if supported.get("expand-list"):
        expand_help = help_texts["expand-list"]
        expand_args = [str(binary), "expand-list", "-K", "-q"]
        if "-r, --rules" in expand_help:
            expand_args.extend(["-r", str(rules_dir)])
        run_command("expand-list", expand_args, report / "aux" / "expand-list.txt", manifest, workspace)

    # Main full-field timeline. -a scans all EVTX files regardless of the
    # loaded rules' channel filter; -A enables rules regardless of channels.
    selected_profile = "not-run"
    if supported.get("dfir-timeline"):
        help_text = help_texts["dfir-timeline"]
        base = event_args(binary, "dfir-timeline", event_files, staging_dir, help_text, rules_config)
        base.extend(["-w", "-m", "informational", "-b"])
        if "-r, --rules" in help_text:
            base.extend(["-r", str(rules_dir)])
        if "-A, --enable-all-rules" in help_text:
            base.append("-A")
        if "-a, --scan-all-evtx-files" in help_text:
            base.append("-a")
        for flag, label in (
            ("-D, --enable-deprecated-rules", "-D"),
            ("-n, --enable-noisy-rules", "-n"),
            ("-u, --enable-unsupported-rules", "-u"),
        ):
            if flag in help_text:
                base.append(label)
        if "--include-status" in help_text:
            base.extend(["--include-status", "stable,test,experimental,deprecated,unsupported"])

        profile_file = workspace / "config" / "profiles.yaml"
        profile_text = profile_file.read_text(encoding="utf-8", errors="replace") if profile_file.is_file() else ""
        profile = "all-field-info-verbose" if "all-field-info-verbose" in profile_text else "verbose"
        selected_profile = profile
        primary_timeline_name = f"{profile}.jsonl"
        timeline_args = base + [
            "-p", profile,
            "-t", "jsonl",
            "-o", str(report / "timeline" / primary_timeline_name),
            "-H", str(report / "timeline" / "analysis-summary.html"),
        ]
        run_command(
            f"dfir-timeline:{profile}", timeline_args,
            report / "logs" / "timeline-all-fields.log", manifest, workspace,
        )

        # A second timeline without field-data mapping is useful for comparing
        # the mapped output against original event field names/values.
        if "-F, --no-field-data-mapping" in help_text:
            unmapped_args = base + [
                "-F", "-p", profile, "-t", "jsonl",
                "-o", str(report / "timeline" / "unmapped-all-field-info.jsonl"),
            ]
            run_command(
                "dfir-timeline:unmapped-fields", unmapped_args,
                report / "logs" / "timeline-unmapped.log", manifest, workspace,
            )

        # Super-verbose is a second perspective containing richer rule metadata.
        if "super-verbose" in profile_text:
            super_args = base + [
                "-p", "super-verbose", "-t", "jsonl",
                "-o", str(report / "timeline" / "super-verbose.jsonl"),
            ]
            run_command(
                "dfir-timeline:super-verbose", super_args,
                report / "logs" / "timeline-super-verbose.log", manifest, workspace,
            )

        # Slack-space carving is separate from the primary timeline to keep
        # recovered records distinguishable from normal indexed records.
        if "-x, --recover-records" in help_text:
            recovered_args = base + [
                "-x", "-p", profile, "-t", "jsonl",
                "-o", str(report / "timeline" / "recovered-slack-records.jsonl"),
            ]
            run_command(
                "dfir-timeline:slack-recovery", recovered_args,
                report / "logs" / "timeline-recovery.log", manifest, workspace,
            )

    # Broad regex search is intentionally separate from detections: it searches
    # the event stream itself, not only rows matched by a Sigma/Hayabusa rule.
    if supported.get("search"):
        help_text = help_texts["search"]
        search_base = event_args(binary, "search", event_files, staging_dir, help_text, rules_config)
        search_base.extend(["-r", ".*", "-L", "-b"])
        search_base.extend(["-o", str(report / "search" / "all-events.jsonl")])
        run_command(
            "search:all-events", search_base,
            report / "logs" / "search-all-events.log", manifest, workspace,
        )
        if "-x, --recover-records" in help_text:
            recovered_search = event_args(binary, "search", event_files, staging_dir, help_text, rules_config, recovery=True)
            recovered_search.extend(["-r", ".*", "-L", "-b", "-o", str(report / "search" / "all-events-with-slack-recovery.jsonl")])
            run_command(
                "search:all-events-slack-recovery", recovered_search,
                report / "logs" / "search-recovery.log", manifest, workspace,
            )

    # Event metrics are not rule-filtered: they inventory the input telemetry.
    analytics = (
        ("log-metrics", "metrics/log-metrics.csv"),
        ("eid-metrics", "metrics/event-id-metrics.csv"),
        ("computer-metrics", "metrics/computer-metrics.csv"),
    )
    for command, relative_output in analytics:
        if not supported.get(command):
            continue
        help_text = help_texts[command]
        args = event_args(binary, command, event_files, staging_dir, help_text, rules_config)
        if "-o, --output" in help_text:
            args.extend(["-o", str(report / relative_output)])
        run_command(command, args, report / "logs" / f"{command}.log", manifest, workspace)
        if "-x, --recover-records" in help_text:
            recovered_args = event_args(binary, command, event_files, staging_dir, help_text, rules_config, recovery=True)
            recovered_output = str(report / relative_output).replace(".csv", "-with-slack-recovery.csv")
            if "-o, --output" in help_text:
                recovered_args.extend(["-o", recovered_output])
            run_command(
                f"{command}:slack-recovery", recovered_args,
                report / "logs" / f"{command}-recovery.log", manifest, workspace,
            )

    if supported.get("logon-summary"):
        help_text = help_texts["logon-summary"]
        args = event_args(binary, "logon-summary", event_files, staging_dir, help_text, rules_config)
        args.extend(["-o", str(report / "summaries" / "logon-summary")])
        if "-x, --recover-records" in help_text:
            # Keep a recovered version separate from the standard summaries.
            normal_args = list(args)
            run_command("logon-summary", normal_args, report / "logs" / "logon-summary.log", manifest, workspace)
            recovered_args = event_args(binary, "logon-summary", event_files, staging_dir, help_text, rules_config, recovery=True)
            recovered_args.extend(["-o", str(report / "summaries" / "logon-summary-recovered")])
            run_command("logon-summary:slack-recovery", recovered_args, report / "logs" / "logon-summary-recovery.log", manifest, workspace)
        else:
            run_command("logon-summary", args, report / "logs" / "logon-summary.log", manifest, workspace)

    if supported.get("extract-base64"):
        help_text = help_texts["extract-base64"]
        args = event_args(binary, "extract-base64", event_files, staging_dir, help_text, rules_config)
        args.extend(["-o", str(report / "extracted" / "base64-extracted.csv")])
        run_command("extract-base64", args, report / "logs" / "extract-base64.log", manifest, workspace)
        if "-x, --recover-records" in help_text:
            recovered_args = event_args(binary, "extract-base64", event_files, staging_dir, help_text, rules_config, recovery=True)
            recovered_args.extend(["-o", str(report / "extracted" / "base64-extracted-with-slack-recovery.csv")])
            run_command(
                "extract-base64:slack-recovery", recovered_args,
                report / "logs" / "extract-base64-recovery.log", manifest, workspace,
            )

    if supported.get("pivot-keywords-list"):
        help_text = help_texts["pivot-keywords-list"]
        args = event_args(binary, "pivot-keywords-list", event_files, staging_dir, help_text, rules_config)
        args.extend(["-w", "-m", "informational", "-o", str(report / "pivots" / "pivot")])
        # pivot-keywords-list has no -r option and defaults to ./rules
        # relative to cwd, so run it from the install root where they live.
        run_command("pivot-keywords-list", args, report / "logs" / "pivot-keywords-list.log", manifest, install_root)
        if "-x, --recover-records" in help_text:
            recovered_args = event_args(binary, "pivot-keywords-list", event_files, staging_dir, help_text, rules_config, recovery=True)
            recovered_args.extend(["-w", "-m", "informational", "-o", str(report / "pivots" / "pivot-recovered")])
            run_command(
                "pivot-keywords-list:slack-recovery", recovered_args,
                report / "logs" / "pivot-keywords-list-recovery.log", manifest, install_root,
            )

    # Run this config-writing command only against the copied config/ directory
    # under report/, never against the user's downloaded Hayabusa installation.
    # The binary prompts interactively (via /dev/tty) when it finds a critical
    # system and panics with "not a terminal" otherwise, so skip it cleanly
    # when there is no controlling terminal (dex delegation, CI, captures).
    if supported.get("config-critical-systems"):
        help_text = help_texts["config-critical-systems"]
        args = [str(binary), "config-critical-systems"]
        if len(event_files) > 1 and "-d, --directory" in help_text:
            args.extend(["-d", str(staging_dir)])
        else:
            for ef in event_files:
                args.extend(["-f", str(ef)])
        args.extend(["-K", "-q"])
        try:
            _tty_fd = os.open("/dev/tty", os.O_RDONLY)
            os.close(_tty_fd)
            _has_tty = True
        except OSError:
            _has_tty = False
        if _has_tty:
            run_command(
                "config-critical-systems", args,
                report / "logs" / "config-critical-systems.log", manifest, workspace,
            )
        else:
            log_path = report / "logs" / "config-critical-systems.log"
            save_text(log_path, "Skipped: config-critical-systems needs an "
                                "interactive terminal (it prompts before "
                                "writing critical_systems.txt) and none is "
                                "available in this run.\n")
            manifest.append({
                "name": "config-critical-systems", "argv": args,
                "cwd": str(workspace), "started_utc": utc_now(),
                "finished_utc": utc_now(), "duration_seconds": 0.0,
                "log": str(log_path), "status": "skipped",
                "error": "no controlling terminal available",
            })
            print("[+] config-critical-systems: SKIPPED (needs an interactive terminal)", flush=True)

    # Separate checksum validation is diagnostic only. Never use it as the
    # primary export because validation can affect what gets accepted.
    if supported.get("log-metrics") and "-V, --validate-checksums" in help_texts["log-metrics"]:
        help_text = help_texts["log-metrics"]
        args = event_args(binary, "log-metrics", event_files, staging_dir, help_text, rules_config)
        args.extend(["-V", "-o", str(report / "metrics" / "checksum-validation-diagnostic.csv")])
        run_command(
            "log-metrics:checksum-diagnostic", args,
            report / "logs" / "checksum-validation.log", manifest, workspace,
        )

    dd_info: dict[str, Any] = {"enabled": bool(ns.dd), "files": {}, "total_removed": 0,
                               "duplicate_inputs_skipped": duplicate_inputs}
    if ns.dd:
        dd_info = deduplicate_report(report)
        dd_info["duplicate_inputs_skipped"] = duplicate_inputs

    # Detect missing/empty outputs instead of implying successful extraction.
    output_checks: list[dict[str, Any]] = []
    for item in manifest:
        if item.get("status") != "ok":
            continue
        argv = item.get("argv", [])
        for index, arg in enumerate(argv[:-1]):
            if arg in {"-o", "--output", "-H", "--html-report"}:
                candidate = Path(argv[index + 1])
                if candidate.is_file():
                    output_checks.append({"command": item["name"], "path": str(candidate), "size_bytes": candidate.stat().st_size})
                break

    for m in input_meta["files"]:
        m["sha256_after"] = sha256_file(Path(m["path"]))
        m["unchanged_during_run"] = m["sha256_before"] == m["sha256_after"]
    input_meta["sha256_after"] = input_meta["files"][0]["sha256_after"]
    input_meta["unchanged_during_run"] = all(m["unchanged_during_run"] for m in input_meta["files"])

    failed = [item for item in manifest if item.get("status") == "failed"]
    unsupported = [item for item in manifest if item.get("status") == "unsupported"]
    skipped_commands = [cmd for cmd in COMMANDS if not supported.get(cmd, False)]
    total_seconds = round(time.time() - started, 3)

    # Best-effort: build the interactive HTML search page from the finished
    # report (no-op with a note if hayabusa-search.py is not alongside).
    search_info = generate_interactive_search(report)
    if search_info.get("status") == "ok" and search_info.get("size_bytes") is not None:
        output_checks.append({
            "command": "interactive-search",
            "path": search_info["html"],
            "size_bytes": search_info["size_bytes"],
        })

    _nl = chr(10)
    if len(event_files) == 1:
        input_evidence = _nl.join([
            f"- File: `{input_meta['path']}`",
            f"- Size: {input_meta['size_bytes']} bytes",
            f"- SHA-256: `{input_meta['sha256_before']}`",
            f"- Unchanged during run: `{input_meta['unchanged_during_run']}`",
        ])
    else:
        input_evidence = _nl.join([
            f"- Files: {len(event_files)} EVTX files, {input_meta['total_size_bytes']} bytes total (processed together as one consolidated timeline)",
        ] + [
            f"- `{m['filename']}` — {m['size_bytes']} bytes — SHA-256 `{m['sha256_before']}` — unchanged: `{m['unchanged_during_run']}`"
            for m in input_meta["files"]
        ])

    readme = f"""# Hayabusa report\n\nGenerated: {utc_now()}\n\n## Input evidence\n\n- File: `{input_meta['path']}`\n- Size: {input_meta['size_bytes']} bytes\n- SHA-256: `{input_meta['sha256_before']}`\n- Unchanged during run: `{input_meta['unchanged_during_run']}`\n\n## Hayabusa installation\n\n- Binary: `{binary}`\n- Distribution root: `{install_root}`\n- Rules: `{rules_dir}` ({rules_count} YAML/YML rule files)\n- Rules config: `{rules_config}`\n- Runtime config copy: `{workspace / 'config'}`\n\n## Key outputs\n\n- `timeline/{selected_profile}.jsonl`: primary Hayabusa timeline ({selected_profile} profile), with rule metadata and EventData/UserData fields where the all-field profile is available.\n- `timeline/unmapped-all-field-info.jsonl`: alternate timeline with field-data mapping disabled.\n- `timeline/super-verbose.jsonl`: supplementary rule/provider metadata view.\n- `timeline/recovered-slack-records.jsonl`: separate slack-space record recovery pass; may contain duplicates or incomplete records.\n- `timeline/analysis-summary.html`: Hayabusa HTML summary (when supported).\n- `search/all-events.jsonl`: broad `.*` regex search over events, not just detection hits.\n- `search/all-events-with-slack-recovery.jsonl`: broad search including carved records.\n- `metrics/`: log, Event ID, computer, slack-recovery variants where supported, and checksum diagnostic summaries.\n- `summaries/`: successful/failed logon summaries, including a separate recovery pass when supported.\n- `extracted/`: Base64 strings decoded from the event fields specifically supported by Hayabusa, plus a separate slack-recovery pass where supported.\n- `pivots/`: pivot keyword lists (users, IPs, processes, etc., depending on the configured pivot fields).\n- `aux/rule-files.txt`: inventory of rule-file paths used for this run.\n- `help/`: version, top-level help, command help and output profiles.\n- `logs/`: combined stdout/stderr for every executed command.\n- `manifest.json`: command arguments, exit codes, timings and output inventory.\n\n## Extraction scope and limits\n\nThis is the broadest practical report generated by the detected Hayabusa build. The main timeline runs with no Event ID, time, computer or channel narrowing; enables all rules across channel filters; includes deprecated, noisy and unsupported rules when the build supports those switches; and sets the minimum level to informational. The `-a` and `-A` options have different meanings: `-a` scans EVTX files regardless of the loaded rules' channel filter, while `-A` loads rules regardless of channels.\n\nHayabusa's `all-field-info-verbose` profile exports all fields from the EVTX `EventData` and `UserData` sections with original field names. It is not a byte-for-byte XML export of every EVTX node. In particular, `Event/RenderingInfo/Message` is not included in the built-in profiles by default. Hayabusa documents `%RenderedMessage%` as an optional alias for WEC-forwarded logs. For raw XML fidelity or recovery beyond Hayabusa's timeline representation, supplement this report with `evtx_dump` or `libevtx`.\n\n`extract-base64` is intentionally limited to the event types/fields supported by Hayabusa (Security 4688 command line, Sysmon 1 command lines, System 7045 image path, and PowerShell Operational 4103/4104). It does not decode every arbitrary Base64-looking value in every event.\n\nSlack-space carving (`-x`) is heuristic. Recovered entries may be partial, stale, duplicated, or malformed; they are kept separate from the primary timeline. Checksum validation is a diagnostic pass only and must not replace the normal extraction.\n\nNo tool can extract events that were never logged or are no longer recoverable. Detection results depend on rules and available telemetry; a missing alert is not proof that no suspicious activity occurred. Review command logs for parser errors and non-zero exit codes.\n\n## Run summary\n\n- Runtime: {total_seconds} seconds\n- Failed commands: {len(failed)}\n- Unsupported commands: {len(skipped_commands)}\n- Output checks: {len(output_checks)}\n\n"""
    if search_info.get("status") == "ok":
        readme = readme.replace(
            "- `manifest.json`",
            "- `report.html`: self-contained interactive search page over all records in this report (open in any browser; generated by hayabusa-search.py).\n- `manifest.json`",
            1,
        )
    if len(event_files) > 1:
        _old_block = _nl.join([
            f"- File: `{input_meta['path']}`",
            f"- Size: {input_meta['size_bytes']} bytes",
            f"- SHA-256: `{input_meta['sha256_before']}`",
            f"- Unchanged during run: `{input_meta['unchanged_during_run']}`",
        ])
        readme = readme.replace(_old_block, input_evidence, 1)
    if ns.dd:
        readme = readme.replace(
            "- Output checks:",
            f"- Deduplication (--dd): enabled, {dd_info['total_removed']} duplicate row(s) removed from generated outputs{_nl}- Output checks:",
            1,
        )
    save_text(report / "README.md", readme)

    manifest_data = {
        "tool": TOOL_NAME,
        "generated_utc": utc_now(),
        "input": input_meta,
        "hayabusa": tool_meta,
        "runtime_seconds": total_seconds,
        "rules_yaml_count": rules_count,
        "primary_timeline_profile": selected_profile,
        "supported_commands": [cmd for cmd in COMMANDS if supported.get(cmd)],
        "unsupported_commands": skipped_commands,
        "commands": manifest,
        "outputs": output_checks,
        "failures": failed,
        "interactive_search": search_info,
        "deduplicate": dd_info,
    }
    (report / "manifest.json").write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

    print("\n[+] Report created:", report)
    print(f"[+] Runtime: {total_seconds}s | rule files: {rules_count}")
    print(f"[+] Failed commands: {len(failed)} | unsupported commands: {len(skipped_commands)}")
    print("[+] Read report/README.md and report/manifest.json before interpreting the results.")
    if search_info.get("status") == "ok":
        print("[+] Open report/report.html in a browser to search/filter all records interactively.")
    if ns.dd:
        print(f"[+] --dd: removed {dd_info['total_removed']} duplicate row(s) from generated outputs")
    return 1 if failed else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.", file=sys.stderr)
        raise SystemExit(130)

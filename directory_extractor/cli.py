"""Command-line interface for the Directory & DNS extractor."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import shutil
import sys
from pathlib import Path

from directory_extractor.core.detection import detect_source
from directory_extractor.core.exporters import export
from directory_extractor.core.pipeline import ExtractionError, ExtractionPipeline
from directory_extractor.core.registry import ParserRegistry
from directory_extractor.core.report_html import (
    write_report_html,
    write_report_html_from_dir,
)
from directory_extractor.core.terminal_dump import dump_result
from directory_extractor.parsers.ad_explorer import AdExplorerExtractor
from directory_extractor.parsers.bloodhound_json import BloodHoundJsonExtractor
from directory_extractor.parsers.dns_zone import DnsZoneExtractor
from directory_extractor.parsers.ldap.ldif import LdifExtractor
from directory_extractor.parsers.ldap.live import LiveLdapExtractor
from directory_extractor.parsers.registry_hive import RegistryHiveExtractor
from directory_extractor.parsers.sqlite_ldap import SqliteLdapExtractor
from directory_extractor.parsers.sysvol import SysvolExtractor

# Short CLI aliases mapped to canonical parser names in `extract` handling.
PARSER_ALIASES = {
    "adexplorer": "adexplorer_snapshot",
    "dns-zone": "dns_zone",
    "bloodhound": "bloodhound_json",
    "gpo": "sysvol",
    "sqlite": "sqlite_ldap",
    "hive": "registry_hive",
    "regf": "registry_hive",
}

# File-based parsers usable in one-shot positional form:
#   dex.py <type> <file path>... [output path]
_ONESHOT_TYPES = {
    "ldif", "adexplorer_snapshot", "dns_zone", "bloodhound_json",
    "sqlite_ldap", "sysvol", "registry_hive",
} | set(PARSER_ALIASES)


def _strip_no_report(raw_args: list[str]) -> tuple[bool, list[str]]:
    """Pull ``--nr``/``--no-report`` tokens out of argv, wherever they are.

    One-shot forms (`dex.py sam system --nr`, `dex.py --nr sam`, ...) are
    rewritten before argparse sees them, so the flag is normalized here
    and re-applied to the parsed ``extract``/``collect`` args in main().
    """
    no_report = False
    cleaned: list[str] = []
    for arg in raw_args:
        if arg in ("--nr", "--no-report"):
            no_report = True
        elif arg.startswith(("--nr=", "--no-report=")):
            value = arg.split("=", 1)[1].strip().lower()
            no_report = value not in ("false", "0", "no", "")
        else:
            cleaned.append(arg)
    return no_report, cleaned


# Flags (of extract/collect) that take a following value token. Used to
# split positionals from flags so flags may appear anywhere in one-shot
# forms (`sam --format json security`), which argparse's nargs="+" source
# list cannot handle when intermixed.
_VALUE_FLAGS = frozenset({
    "--format", "--output", "--max-file-size", "--max-records",
    "--attribute", "--validation", "--uri", "--base", "--filter",
    "--page-size", "--bind-dn", "--sasl-mechanism",
})


def _split_positionals(tokens: list[str]) -> tuple[list[str], list[str]]:
    """Split argv tokens into bare positionals and flag tokens (in order)."""
    positionals: list[str] = []
    flags: list[str] = []
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token == "--":
            positionals.extend(tokens[i + 1:])
            break
        if token.startswith("-") and token != "-":
            flags.append(token)
            if "=" not in token and token in _VALUE_FLAGS and i + 1 < len(tokens):
                flags.append(tokens[i + 1])
                i += 1
        else:
            positionals.append(token)
        i += 1
    return positionals, flags


def _consume_sources(positionals: list[str],
                     no_report: bool) -> tuple[list[str], list[str]]:
    """Consume leading positional *source* tokens.

    Flexible rule: a token that is an existing file is another source
    (``dex.py sam system security``); a token that is not a file is left
    for the output-dir slot (``dex.py sam ./out``). With ``--nr`` there
    is no output slot, so every positional is a source, and a directory
    expands to the files directly inside it (``dex.py ./SAM-Files --nr``).

    With ``--nr`` only existing files and directories are treated as
    sources; a bare non-existent path (e.g. a mistyped output slot) is
    left in ``rest`` instead of being swallowed as a phantom source and
    later failing with a confusing FileNotFoundError.
    """
    sources: list[str] = []
    rest = list(positionals)
    while rest:
        token = rest[0]
        path = Path(token).expanduser()
        if path.is_file():
            sources.append(rest.pop(0))
        elif no_report and path.is_dir():
            rest.pop(0)
            sources.extend(
                str(p) for p in sorted(path.iterdir(), key=lambda p: p.name)
                if p.is_file())
        elif no_report:
            # Not a file and not an existing directory: stop consuming
            # so the caller can treat it as the (ignored) output slot
            # instead of a missing source.
            break
        else:
            break
    return sources, rest


def _rewrite_oneshot(raw_args: list[str], no_report: bool = False) -> list[str]:
    """Rewrite `dex.py <type> <path>... [out] ...` to the `extract` subcommand."""
    if len(raw_args) < 2 or raw_args[0] not in _ONESHOT_TYPES:
        return raw_args
    parser_type = raw_args[0]
    positionals, flags = _split_positionals(list(raw_args[1:]))
    if not positionals:
        if any(f in ("-h", "--help") for f in flags):
            return ["extract", PARSER_ALIASES.get(parser_type, parser_type), "--help"]
        return raw_args
    source = positionals[0]
    more, rest = _consume_sources(positionals[1:], no_report)
    # A leading source that is a directory (only meaningful with --nr,
    # where it expands to its files) is handled by _consume_sources too.
    sources = [source] + more
    if no_report and Path(source).expanduser().is_dir():
        expanded, _ = _consume_sources([source], True)
        sources = expanded + more
    rewritten = ["extract", PARSER_ALIASES.get(parser_type, parser_type)] + sources
    # With --nr there is no output slot: never add --output, and drop any
    # leftover non-source tokens instead of treating them as phantom inputs.
    if not no_report:
        if rest:
            rewritten += ["--output", rest.pop(0)]
        rewritten += flags
        rewritten += rest
    else:
        rewritten += flags
    return rewritten


# Detection format_id -> canonical parser name for the auto (typeless) form.
_AUTO_FORMATS = {
    "ldif": "ldif",
    "adexplorer_snapshot": "adexplorer_snapshot",
    "dns_zone": "dns_zone",
    "bloodhound_json": "bloodhound_json",
    "sqlite_ldap": "sqlite_ldap",
    "sysvol": "sysvol",
    "registry_hive": "registry_hive",
}
_SUBCOMMANDS = {"inspect", "identify", "extract", "collect", "report", "report-html"}


def _rewrite_auto(raw_args: list[str],
                  no_report: bool = False) -> tuple[list[str], str | None]:
    """Rewrite `dex.py <file>... [out] ...` by auto-detecting the format.

    Returns (rewritten_args, None) on success, (raw_args, None) when the
    invocation is not the auto form, or (raw_args, error) when auto-detection
    cannot pick a parser.
    """
    if not raw_args:
        return raw_args, None
    first = raw_args[0]
    if first in _SUBCOMMANDS or first in _ONESHOT_TYPES or first.startswith("-"):
        return raw_args, None
    if "://" in first:
        return raw_args, ("live collection needs an explicit URI form: "
                          "dex.py collect ldap --uri <uri> --output <dir>")
    positionals, flags = _split_positionals(list(raw_args[1:]))
    # `--nr` with a directory: expand it to the files directly inside
    # (e.g. `dex.py ./SAM-Files --nr` dumps sam+system+security).
    if no_report and Path(first).expanduser().is_dir():
        dir_sources, _ = _consume_sources([first], True)
        more, rest = _consume_sources(positionals, True)
        sources = dir_sources + more
        # Detect each file individually. A mixed directory (e.g. users.ldif +
        # zone.zone) may contain different formats; pick the first detectable
        # parser as the initial choice, and let the per-file parser correction
        # in main() switch each file to its own detected parser so every file
        # is extracted with the right one.
        detected_parser = None
        for candidate in sources:
            detected = _AUTO_FORMATS.get(detect_source(Path(candidate)).format_id)
            if detected is not None:
                detected_parser = detected
                break
        if detected_parser is None:
            return raw_args, (
                f"could not auto-detect a parser for any file in {first!r}; "
                f"specify the type: dex.py <type> <file>... with type one of: "
                f"{', '.join(sorted(_ONESHOT_TYPES))}")
        rewritten = ["extract", detected_parser] + sources + flags
        return (rewritten, None)
    detection = detect_source(Path(first))
    parser_name = _AUTO_FORMATS.get(detection.format_id)
    if parser_name is None:
        hint = ""
        if detection.format_id == "evtx":
            hint = " (EVTX is parsed by AD/hayabusa-handler.py, not dex)"
        elif detection.format_id == "html_page":
            sibling = _real_evtx_sibling(Path(first))
            if sibling is not None:
                hint = (f" (this looks like an HTML page saved with a data "
                        f"extension; a real EVTX exists at {sibling} — "
                        "use that path instead)")
            else:
                hint = " (this looks like an HTML page saved with a data extension — re-download the real file)"
        return raw_args, (
            f"could not auto-detect a parser for {first!r} "
            f"(detected: {detection.format_id}){hint}; specify the type: "
            f"dex.py <type> <file> [output] with type one of: "
            f"{', '.join(sorted(_ONESHOT_TYPES))}")
    more, rest = _consume_sources(positionals, no_report)
    rewritten = ["extract", parser_name, first] + more
    # With --nr there is no output slot: never add --output, and drop any
    # leftover non-source tokens instead of treating them as phantom inputs.
    if not no_report:
        if rest:
            rewritten += ["--output", rest.pop(0)]
        rewritten += flags
        rewritten += rest
    else:
        rewritten += flags
    return rewritten, None


def _normalize_extract_args(raw_args: list[str]) -> list[str]:
    """Reorder `extract <parser> <src>... [flags]` so flags trail sources.

    argparse cannot intermix optionals with a ``nargs="+"`` positional,
    so `extract hive sam --format json security` would otherwise fail.
    """
    if len(raw_args) < 3 or raw_args[0] != "extract" \
            or raw_args[1].startswith("-"):
        return raw_args
    positionals, flags = _split_positionals(list(raw_args[2:]))
    return ["extract", raw_args[1]] + positionals + flags


def build_registry() -> ParserRegistry:
    registry = ParserRegistry()
    registry.register(LdifExtractor())
    registry.register(LiveLdapExtractor())
    registry.register(AdExplorerExtractor())
    registry.register(DnsZoneExtractor())
    registry.register(BloodHoundJsonExtractor())
    registry.register(SqliteLdapExtractor())
    registry.register(SysvolExtractor())
    registry.register(RegistryHiveExtractor())
    return registry


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dex",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        usage=("dex.py [<type>] <file path>... [output path]   (one-shot, like hayabusa-handler;\n"
               "     type is optional — auto-detected from the file when omitted;\n"
               "     several files may be given, each auto-detected separately)\n"
               "     dex.py {inspect,identify,extract,collect,report,report-html} ..."),
        description="Offline and live LDAP/AD/DNS extraction toolkit",
        epilog=(
            "One-shot form (recommended, like hayabusa-handler):\n"
            "  dex.py [<type>] <file path>... [output path]\n"
            "  (omit <type> to auto-detect it from the file itself)\n"
            "\n"
            "    dex.py Domain.dat ./out          (auto-detect: adexplorer)\n"
            "    dex.py directory.ldif ./out      (auto-detect: ldif)\n"
            "    dex.py sam                       (auto-detect: registry hive)\n"
            "    dex.py sam security              (both hives, one collection)\n"
            "    dex.py sam system security --nr  (terminal dump, writes no files)\n"
            "\n"
            "    dex.py ldif        directory.ldif        ./out\n"
            "    dex.py adexplorer  Domain.dat            ./out\n"
            "    dex.py dns-zone    example.com.dns       ./out\n"
            "    dex.py bloodhound  users.json            ./out\n"
            "    dex.py sqlite      sevenkingdoms.sqlite  ./out\n"
            "    dex.py gpo         sysvols/domain        ./out\n"
            "    dex.py hive        sam system security   ./out\n"
            "\n"
            "  <type>        ldif | adexplorer | dns-zone | bloodhound | sqlite | sysvol (gpo) | hive (registry_hive)\n"
            "  <output path> optional; defaults to the current directory.\n"
            "                A following token that is an existing file is\n"
            "                another input, not the output path.\n"
            "  --nr          no report: write no files, dump to the terminal\n"
            "                (alias --no-report; with it every positional\n"
            "                is an input, and a directory expands to its files)\n"
            "\n"
            "Each one-shot writes collection data (collection.jsonl +\n"
            "collection.report.json, or collection.json with --format json)\n"
            "plus an interactive report.html (--no-html to skip), unless\n"
            "--nr is given, in which case records are dumped to stdout only.\n"
            "\n"
            "Subcommand form (full options):\n"
            "  dex.py extract <type> <file path>... [--format json|ndjson|csv] [--output DIR] [--nr]\n"
            "  dex.py collect ldap --uri ldaps://dc01.example.com --base 'DC=example,DC=com'\n"
            "  dex.py inspect <file>            identify format by signature (never by extension)\n"
            "  dex.py report-html <collection>  rebuild report.html from a collection dir/file\n"
            "  dex.py report <collection>       print metadata/stats/issues summary\n"
            "\n"
            "EVTX logs: dex delegates to AD/hayabusa-handler.py automatically\n"
            "when the file is detected as EVTX (dex.py <file.evtx> [output] or\n"
            "dex.py evtx <file.evtx> [output]); Hayabusa is found in a\n"
            "`hayabusa/` or `hayabusa-4/` folder next to dex.py, or on PATH.\n"
            "The report with report.html is written under <output>/report/\n"
            "(directly in <output>/ when it is named report)."))
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("inspect", "identify"):
        cmd = sub.add_parser(name, help="identify a source artifact by signature")
        cmd.add_argument("source")

    extract = sub.add_parser("extract", help="extract a file with a named parser")
    extract.add_argument(
        "parser",
        help=(f"one of: {', '.join(build_registry().names())} "
              f"(aliases: {', '.join(sorted(PARSER_ALIASES))})"),
    )
    extract.add_argument("source", nargs="+",
                         help="one or more source files (each auto-corrected by signature)")
    extract.add_argument("--format", choices=("json", "ndjson", "csv"), default="ndjson")
    extract.add_argument("--output", default=".")
    extract.add_argument("--max-file-size", type=int, default=2 * 1024 ** 3)
    extract.add_argument("--max-records", type=int, default=1_000_000)
    extract.add_argument("--attribute", action="append", default=[])
    extract.add_argument("--no-html", action="store_true",
                         help="do not write the interactive report.html")
    extract.add_argument("--nr", "--no-report", dest="no_report", action="store_true",
                         help="no report: write no files, dump records to the terminal")

    collect = sub.add_parser("collect", help="live collection from an authorized server")
    collect.add_argument("kind", choices=("ldap",))
    collect.add_argument("--uri", required=True)
    collect.add_argument("--base")
    collect.add_argument("--filter", default="(objectClass=*)")
    collect.add_argument("--attribute", action="append", default=[])
    collect.add_argument("--page-size", type=int, default=1000)
    collect.add_argument("--bind-dn")
    collect.add_argument("--password-stdin", action="store_true")
    collect.add_argument("--prompt-password", action="store_true")
    collect.add_argument("--anonymous", action="store_true")
    collect.add_argument("--starttls", action="store_true")
    collect.add_argument("--insecure", action="store_true")
    collect.add_argument("--sasl-mechanism")
    collect.add_argument("--format", choices=("json", "ndjson", "csv"), default="ndjson")
    collect.add_argument("--output", default=".")
    collect.add_argument("--no-html", action="store_true",
                         help="do not write the interactive report.html")
    collect.add_argument("--nr", "--no-report", dest="no_report", action="store_true",
                         help="no report: write no files, dump records to the terminal")

    report = sub.add_parser("report", help="summarize a collection directory")
    report.add_argument("directory")

    report_html = sub.add_parser(
        "report-html",
        help="build interactive report.html from a collection dir/file (like hayabusa-search)")
    report_html.add_argument("target", help="collection directory, collection.json or collection.jsonl")
    report_html.add_argument("output_html", nargs="?", default=None,
                             help="output HTML path (default: report.html next to the collection)")
    return parser


def _real_evtx_sibling(path: Path) -> Path | None:
    """Real EVTX with the same basename under a sibling ``evtx-real/`` dir.

    The example corpus ships GitHub HTML blob pages mis-saved as ``.evtx``
    in ``File/`` next to the genuine logs in ``File/evtx-real/``.
    """
    candidate = path.parent / "evtx-real" / path.name
    try:
        if candidate.is_file() and detect_source(candidate).format_id == "evtx":
            return candidate
    except OSError:
        pass
    return None


def _evtx_invocation(raw_args: list[str]) -> tuple[str, str, list[str]] | None:
    """Recognize `dex.py evtx <file> [out] ...` and auto-detected EVTX files.

    EVTX parsing is delegated to the bundled hayabusa-handler.py (which
    drives a bundled Hayabusa folder - `hayabusa/` or `hayabusa-4/` - and
    auto-generates report.html via hayabusa-search.py). Returns
    (file, output_dir, extra_handler_flags).
    """
    if not raw_args:
        return None
    first = raw_args[0]
    if first == "evtx":
        if len(raw_args) < 2:
            return None
        source, rest = raw_args[1], list(raw_args[2:])
    elif first in _SUBCOMMANDS or first in _ONESHOT_TYPES or first.startswith("-") or "://" in first:
        return None
    else:
        detected_id = detect_source(Path(first)).format_id
        if detected_id == "evtx":
            source, rest = first, list(raw_args[1:])
        elif detected_id in ("html_page", "unavailable") and \
                first.lower().endswith(".evtx") and (
                sibling := _real_evtx_sibling(Path(first))) is not None:
            reason = ("is an HTML page saved as .evtx" if detected_id == "html_page"
                      else "was not found")
            print(f"[dex] WARNING: '{first}' {reason}; "
                  f"using the real EVTX at '{sibling}' instead.",
                  file=sys.stderr)
            source, rest = str(sibling), list(raw_args[1:])
        else:
            return None
    output = rest.pop(0) if rest and not rest[0].startswith("-") else "."
    return source, output, rest


HAYABUSA_RELEASES_URL = "https://github.com/Yamato-Security/hayabusa/releases/latest"


def _find_bundled_hayabusa(ad_dir: Path) -> Path | None:
    """Hayabusa distribution folder bundled next to dex.py, if downloaded.

    Accepts a plain ``hayabusa/`` folder, the canonical ``hayabusa-4/``
    layout, and versioned folders straight out of a release zip
    (``hayabusa-4.5.2-mac-aarch64/``). The folder name is only a hint: any
    candidate containing the ``hayabusa`` executable is accepted.
    """
    candidates = [ad_dir / "hayabusa-4", ad_dir / "hayabusa"]
    candidates += sorted(p for p in ad_dir.glob("hayabusa-*") if p.is_dir())
    seen: set[Path] = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        if (candidate / "hayabusa").is_file():
            return candidate
    return None


def _hayabusa_missing_message(ad_dir: Path) -> str:
    """Friendly setup instructions shown when EVTX parsing has no Hayabusa.

    Hayabusa is a large, platform-specific vendored tool, so it is not
    tracked in git (see .gitignore) and not a pip dependency. On a fresh
    clone it is absent; rather than failing inside hayabusa-handler with a
    bare "not found in PATH", dex explains exactly how to fetch it.
    """
    lines = [
        "=" * 74,
        "  EVTX parsing needs Hayabusa - one-time download required",
        "=" * 74,
        "",
        "[dex] This is an EVTX file. dex has no built-in EVTX parser: EVTX",
        "logs are parsed by the external Hayabusa engine (via",
        "hayabusa-handler.py), which is not part of this repo, not in",
        "requirements.txt, and not tracked in git.",
        "",
        "Hayabusa was not found where dex looks for it:",
        "  * bundled folder:  hayabusa/ or hayabusa-4/ (next to dex.py;",
        "                     versioned hayabusa-* folders work too)",
        "  * a `hayabusa` executable on PATH",
        "",
        "Set it up once (about a minute):",
        "",
        "  1. Download the latest Hayabusa release zip for your computer:",
        f"       {HAYABUSA_RELEASES_URL}",
        "     Choose the asset matching your OS/architecture, e.g.",
        "       hayabusa-<version>-mac-aarch64.zip  (Apple Silicon Mac)",
        "       hayabusa-<version>-mac-x64.zip      (Intel Mac)",
        "       hayabusa-<version>-lin-x64-gnu.zip  (Linux 64-bit)",
        "       hayabusa-<version>-win-x64.zip      (Windows 64-bit)",
        "     (hayabusa-<version>-all-platforms.zip works too.)",
        "",
        "  2. Unzip it into this repo folder (the folder containing dex.py).",
        "     Keep everything intact - executable, config/ and rules/",
        "     together. Name the folder `hayabusa/` (or `hayabusa-4/`):",
        "",
        "       hayabusa/",
        "         hayabusa      <- the Hayabusa executable",
        "         config/       <- profiles etc.",
        "         rules/        <- detection rules",
        "",
        "     A versioned folder straight from the zip (hayabusa-4*/ or",
        "     hayabusa-*/) is also picked up automatically.",
        "",
        "  3. Re-run the same command - EVTX parsing will just work.",
        "",
        "Alternatives: put a full Hayabusa distribution (executable with",
        "config/ and rules/ alongside it) on PATH, or pass its folder to",
        "hayabusa-handler.py directly:",
        "  hayabusa-handler.py <file.evtx> [path-to-hayabusa-folder]",
        "",
        "Nothing was parsed.",
        "=" * 74,
    ]
    return "\n".join(lines)


def _run_hayabusa_handler(source: str, output: str, extra_flags: list[str]) -> int:
    import subprocess

    ad_dir = Path(__file__).resolve().parents[1]
    handler = ad_dir / "hayabusa-handler.py"
    if source in ("-h", "--help"):
        proc = subprocess.run([sys.executable, str(handler), "--help"])
        return proc.returncode
    evtx_path = Path(source).expanduser()
    if not evtx_path.is_file():
        sibling = _real_evtx_sibling(evtx_path) \
            if evtx_path.name.lower().endswith(".evtx") else None
        if sibling is None:
            print(f"ERROR: EVTX file not found: {source}", file=sys.stderr)
            return 2
        print(f"[dex] WARNING: '{source}' was not found; "
              f"using the real EVTX at '{sibling}' instead.", file=sys.stderr)
        evtx_path = sibling
    if detect_source(evtx_path).format_id == "html_page":
        sibling = _real_evtx_sibling(evtx_path)
        if sibling is None:
            print(f"ERROR: '{source}' looks like an HTML page saved with a "
                  ".evtx extension — re-download the real EVTX file. "
                  "Nothing was parsed.", file=sys.stderr)
            return 2
        print(f"[dex] WARNING: '{source}' is an HTML page saved as .evtx; "
              f"using the real EVTX at '{sibling}' instead.", file=sys.stderr)
        evtx_path = sibling
    bundled_hayabusa = _find_bundled_hayabusa(ad_dir)
    if bundled_hayabusa is None and shutil.which("hayabusa") is None:
        print(_hayabusa_missing_message(ad_dir), file=sys.stderr)
        return 2
    out_dir = Path(output).expanduser()
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"ERROR: cannot create output directory {output}: {exc}", file=sys.stderr)
        return 2
    argv = [sys.executable, str(handler), str(evtx_path.resolve()), *extra_flags]
    if bundled_hayabusa is not None:
        argv.append(str(bundled_hayabusa))
    # The handler always writes <cwd>/report. When the requested output is
    # itself named "report", run it from the parent so files land directly
    # in <output>/ instead of a nested <output>/report/.
    resolved_out = out_dir.resolve()
    report_dir = resolved_out if resolved_out.name == "report" \
        else resolved_out / "report"
    print(f"[dex] EVTX detected — delegating to hayabusa-handler "
          f"(report will be written to {report_dir})", flush=True)
    proc = subprocess.run(argv, cwd=str(report_dir.parent))
    rc = proc.returncode
    html = report_dir / "report.html"
    if rc != 0 and html.is_file():
        # Auxiliary hayabusa subcommands (pivots/config exports) can fail on
        # some builds while the primary timeline + interactive report are
        # fine. Surface that instead of failing the whole delegation.
        failed = None
        try:
            manifest = json.loads(
                (report_dir / "manifest.json").read_text(encoding="utf-8"))
            failed = len(manifest.get("failures") or [])
        except (OSError, ValueError):
            pass
        note = f"{failed}" if failed is not None else "some"
        print(f"[dex] WARNING: hayabusa-handler reported {note} auxiliary "
              "subcommand failure(s); the main report was created "
              "successfully (see report/manifest.json).", file=sys.stderr)
        rc = 0
    if rc == 0:
        summary = {"output": {"hayabusa_report": str(report_dir)}}
        if html.is_file():
            summary["output"]["html"] = str(html)
        print(json.dumps(summary))
    return rc


def _merge_results(results):
    """Merge per-file results (first file's metadata, summed stats)."""
    if len(results) == 1:
        return results[0]
    from directory_extractor.core.models import ExtractionResult, ExtractionStats

    stats = ExtractionStats()
    for result in results:
        for name in stats.to_dict():
            setattr(stats, name, getattr(stats, name)
                    + getattr(result.stats, name))
    issues = [issue for result in results for issue in result.issues]
    return ExtractionResult(
        results[0].metadata,
        [obj for result in results for obj in result.objects],
        [rec for result in results for rec in result.dns_records],
        [rel for result in results for rel in result.relationships],
        stats,
        issues,
        events=[ev for result in results for ev in result.events],
    )


def _dedupe_sources(sources: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for source in sources:
        path = Path(source).expanduser()
        key = str(path.resolve()) if path.exists() else str(path)
        if key not in seen:
            seen.add(key)
            out.append(source)
    return out


def main(argv: list[str] | None = None) -> int:
    argv_list = list(argv) if argv is not None else sys.argv[1:]
    no_report_flag, argv_list = _strip_no_report(argv_list)
    evtx_call = _evtx_invocation(argv_list)
    if evtx_call is not None:
        if no_report_flag:
            print("ERROR: --nr (terminal dump) is not supported for EVTX "
                  "files; the Hayabusa handler always writes a report. "
                  "Re-run without --nr.", file=sys.stderr)
            return 2
        return _run_hayabusa_handler(*evtx_call)
    raw_args = _rewrite_oneshot(argv_list, no_report_flag)
    raw_args, auto_error = _rewrite_auto(raw_args, no_report_flag)
    if auto_error is not None:
        print(f"ERROR: {auto_error}", file=sys.stderr)
        return 2
    if any(arg == "--password" or arg.startswith("--password=") for arg in raw_args):
        print("ERROR: passwords must not be passed as arguments; use LDAP_BIND_PASSWORD, "
              "--password-stdin or --prompt-password", file=sys.stderr)
        return 2
    raw_args = _normalize_extract_args(raw_args)
    args = _parser().parse_args(raw_args)
    no_report = no_report_flag or getattr(args, "no_report", False)
    if no_report and args.command in ("extract", "collect") and any(
            arg == "--output" or arg.startswith("--output=") for arg in raw_args):
        print("ERROR: --output cannot be used with --nr/--no-report "
              "(no files are written in terminal-dump mode).",
              file=sys.stderr)
        return 2

    registry = build_registry()
    if args.command in ("inspect", "identify"):
        source = Path(args.source)
        result = detect_source(source).to_dict()
        result["size"] = source.stat().st_size if source.is_file() else None
        print(json.dumps(result, indent=2))
        return 0

    if args.command == "report":
        target = Path(args.directory)
        candidates = [target / "collection.json", target / "collection.report.json"]
        found = next((p for p in candidates if p.is_file()), None)
        if found is None:
            print(f"ERROR: no collection report in {target}", file=sys.stderr)
            return 1
        data = json.loads(found.read_text())
        print(json.dumps({"metadata": data["metadata"], "stats": data["stats"],
                          "issues": data["issues"]}, indent=2))
        return 0

    if args.command == "report-html":
        target = Path(args.target)
        try:
            if args.output_html:
                out = Path(args.output_html)
            elif target.is_dir():
                out = target / "report.html"
            else:
                out = target.with_name(target.stem + ".html")
            written_path = write_report_html_from_dir(target, out)
        except (ValueError, OSError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        print(json.dumps({"output": {"html": str(written_path)}}))
        return 0

    try:
        if args.command == "extract":
            pipeline = ExtractionPipeline(
                registry, max_file_size=args.max_file_size,
                max_records=args.max_records, attribute_filter=args.attribute or None,
            )
            parser_name = PARSER_ALIASES.get(args.parser, args.parser)
            sources = _dedupe_sources(list(args.source))
            # Multi-file runs validate every source up front so a bad
            # apple (EVTX/html page) fails before anything is dumped.
            if len(sources) > 1:
                for entry in sources:
                    entry_path = Path(entry)
                    entry_id = detect_source(entry_path).format_id
                    if entry_id == "evtx":
                        print(f"ERROR: '{entry_path.name}' is an EVTX file; "
                              "EVTX inputs must be processed one at a time "
                              "via hayabusa-handler (run it on its own).",
                              file=sys.stderr)
                        return 2
                    if entry_id == "html_page":
                        print(f"ERROR: '{entry_path.name}' looks like an HTML page "
                              "saved with a data extension — re-download the real "
                              "file (for EVTX samples see AD/File/evtx-real/). "
                              "Nothing was extracted.", file=sys.stderr)
                        return 2
            results = []
            for entry in sources:
                # Explicit parsers used to bypass detection entirely: asking
                # for `adexplorer` on a .zone/.ldif file silently produced an
                # empty collection with parsing_failures=1 instead of
                # extracting data. Correct obvious signature/parser
                # mismatches (per file) and say so loudly.
                effective_parser = parser_name
                source_path = Path(entry)
                detected_id = detect_source(source_path).format_id
                if detected_id == "evtx":
                    print(f"[dex] WARNING: parser '{effective_parser}' does not match "
                          f"'{source_path.name}' (detected 'evtx'); delegating "
                          "to hayabusa-handler instead.", file=sys.stderr)
                    return _run_hayabusa_handler(entry, args.output, [])
                if detected_id in ("html_page", "unavailable") and \
                        source_path.name.lower().endswith(".evtx"):
                    sibling = _real_evtx_sibling(source_path)
                    if sibling is not None:
                        reason = ("is an HTML page saved as .evtx"
                                  if detected_id == "html_page" else "was not found")
                        print(f"[dex] WARNING: parser '{effective_parser}' does not "
                              f"match '{source_path.name}' ({reason}); using the "
                              f"real EVTX at '{sibling}' via hayabusa-handler "
                              "instead.", file=sys.stderr)
                        return _run_hayabusa_handler(str(sibling), args.output, [])
                if detected_id == "html_page":
                    print(f"ERROR: '{source_path.name}' looks like an HTML page "
                          "saved with a data extension — re-download the real "
                          "file (for EVTX samples see AD/File/evtx-real/). "
                          "Nothing was extracted.", file=sys.stderr)
                    return 2
                if source_path.exists():
                    detected = _AUTO_FORMATS.get(detected_id)
                    if detected and detected != effective_parser and effective_parser in registry.names():
                        print(f"[dex] WARNING: parser '{effective_parser}' does not match "
                              f"'{source_path.name}' (detected '{detected}'); using "
                              f"'{detected}' instead. Omit the type to auto-detect.",
                              file=sys.stderr)
                        effective_parser = detected
                # Hive runs get every other input as a candidate sibling
                # (e.g. SYSTEM next to SAM decrypts SAM hashes).
                hive_options = ({"sibling_sources": sources}
                                if effective_parser == "registry_hive" else None)
                results.append(pipeline.run(
                    source_path, parser_name=effective_parser,
                    options=hive_options))
            result = _merge_results(results)
        elif args.command == "collect":
            password = None
            if args.password_stdin:
                password = sys.stdin.readline().rstrip("\n")
            elif args.prompt_password:
                password = getpass.getpass("LDAP password: ")
            else:
                password = os.environ.get("LDAP_BIND_PASSWORD")
            options = {
                "anonymous": args.anonymous, "bind_dn": args.bind_dn,
                "password": password, "base": args.base, "filter": args.filter,
                "attributes": args.attribute or ["*", "+"],
                "page_size": args.page_size, "starttls": args.starttls,
                "insecure": args.insecure, "sasl_mechanism": args.sasl_mechanism,
            }
            pipeline = ExtractionPipeline(registry, attribute_filter=None)
            result = pipeline.run(args.uri, parser_name="live_ldap", options=options)
        else:  # pragma: no cover - argparse guarantees a known command
            print(f"ERROR: unknown command '{args.command}'", file=sys.stderr)
            return 2
        if no_report:
            dump_targets = results if args.command == "extract" else [result]
            rc = 0
            try:
                for target in dump_targets:
                    dump_result(target)
                    target_stats = target.stats.to_dict()
                    shown = 0
                    for issue in target.issues:
                        if issue.severity in ("warning", "error") and shown < 20:
                            print(f"[dex] {issue.severity}: {issue.code}: "
                                  f"{issue.message}", file=sys.stderr)
                            shown += 1
                    if target_stats.get("parsing_failures") and not (
                            target.objects or target.dns_records or target.events):
                        print(f"ERROR: extraction produced no records from "
                              f"{target.metadata.source_name} "
                              f"({target_stats['parsing_failures']} parsing "
                              "failure(s)); check with `dex.py inspect`.",
                              file=sys.stderr)
                        rc = 1
            except BrokenPipeError:
                try:
                    sys.stdout = open(os.devnull, "w")
                except OSError:
                    pass
                return 0
            return rc
        if args.format == "csv" and (result.dns_records or result.events):
            print(f"ERROR: --format csv cannot represent DNS records or events "
                  f"({len(result.dns_records)} dns_records, {len(result.events)} events); "
                  f"use --format json or ndjson", file=sys.stderr)
            return 2
        written = export(result, Path(args.output), (args.format,))
        if not args.no_html:
            html_path = Path(args.output) / "report.html"
            written["html"] = write_report_html(result, html_path)
        print(json.dumps({"output": {k: str(v) for k, v in written.items()},
                          "stats": result.stats.to_dict()}, indent=2))
        stats = result.stats.to_dict()
        if stats.get("parsing_failures") and not (
                result.objects or result.dns_records or result.events):
            print(f"ERROR: extraction produced no records "
                  f"({stats['parsing_failures']} parsing failure(s)); check the "
                  "parser/file with `dex.py inspect <file>`.",
                  file=sys.stderr)
            return 1
        return 0
    except (ExtractionError, ValueError, RuntimeError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

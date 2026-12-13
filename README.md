# dex — Directory & DNS Extractor

Offline, read-only tool that extracts Active Directory / LDAP data and DNS
records from files (or from a live server) into one normalized collection:
machine-readable JSON/JSONL plus an interactive HTML report you can open in
a browser. Source files are never modified, and every run records the
source file's SHA-256 in the output metadata.

## Quick start

Requires Python 3.11+. From the repository root:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Then there is really only one command you normally need:

```bash
.venv/bin/python dex.py <file> <outdir>
```

You do **not** name the file type. dex detects it automatically from the
file's contents (signature/structure, never the extension), parses it, and
writes the result to `<outdir>` (omit `<outdir>` to write into the current
directory):

| File in `<outdir>` | What it is |
| --- | --- |
| `collection.jsonl` | The extracted data — one normalized record per line (default format) |
| `collection.report.json` | Metadata and run statistics (counts, issues, source hash) |
| `report.html` | Interactive, self-contained report: search, filters, sorting, directory tree — just open it in a browser |

Examples — every one of these is the same command, no type mentioned
(with the venv activated, so plain `python` is the venv interpreter;
replace the filename with the path to your file):

```bash
python dex.py Domain.dat ./dat-report
python dex.py sample-users.ldif ./ldif-report
python dex.py example.zone ./dns-report
python dex.py 20260629103250_users.json ./bloodhound-report
python dex.py sevenkingdoms.local.sqlite ./sqlite-report
python dex.py sevenkingdoms.local ./sysvol-report
python dex.py dicovery_4661_net_group_domain_admins_target.evtx ./evtx-report
```

(The sample files named above live in the local, git-ignored `File/`
folder — e.g. `File/Domain.dat`, `File/gpos/bloodhound/…_users.json`,
`File/evtx-real/…evtx` — which may not exist on a fresh clone; committed
sample copies of the LDIF and zone examples live in
`directory_extractor/tests/fixtures/`.)

## Supported file types

dex auto-detects all of these from the file contents:

| You give dex | What it is | What you get |
| --- | --- | --- |
| An `.ldif` file | A text export of an LDAP directory (e.g. from `ldapsearch`): entries such as users, groups and computers with their attributes | One directory object per entry |
| An AD Explorer snapshot (`.dat`) | An offline snapshot saved by Sysinternals AD Explorer: a full copy of a domain controller's directory | All directory objects, plus any AD-integrated DNS records stored in them |
| A DNS zone file | A text zone file (RFC 1035 / BIND master-file format, `$ORIGIN`/`$TTL`/SOA style) describing a DNS domain | Structured DNS records (A, AAAA, MX, SRV, TXT, …); unknown record types are preserved as-is |
| A BloodHound JSON export | A collection file exported from BloodHound (`users.json`, `groups.json`, `computers.json`, …) | Directory objects per collection type (users, groups, computers, OUs, domains, GPOs, containers), including membership relationships |
| A SQLite database (`.sqlite`) | A database dump of LDAP/GPO data (domain, GPOs, OUs, trustees, WMI filters, printers, …) | One directory object per table row |
| A SYSVOL folder | A Group Policy folder from a domain controller's SYSVOL share (`Policies/{GUID}/…`) | One object per Group Policy: version, file inventory with hashes, decoded `Registry.pol` settings, script names (`cpassword` values are never exported, only flagged as present) |
| An `.evtx` file | Windows Event Logs — handled by the external **Hayabusa** engine, not by dex itself (see below) | The full Hayabusa report, including an interactive `report.html`, under `<outdir>/report/` |
| A live LDAP/LDAPS server | A real, authorized domain controller you can query (the one exception: this needs an explicit command, see below) | Directory objects collected live over the network |

Unknown attributes, object classes and DNS record types are preserved
(binary values as Base64 plus a SHA-256 digest) rather than dropped, and
AD objects whose hostname matches a DNS record gain inferred
`ResolvesTo`/`advertisedBy` relationships — only when the match is
actually observed in the data.

## Commands you may occasionally need

**Identify a file without extracting it** (prints the detected type, size
and SHA-256):

```bash
.venv/bin/python dex.py inspect <file>
```

**Name the type explicitly** (optional — auto-detection is the norm):

```bash
.venv/bin/python dex.py ldif <file> <outdir>
.venv/bin/python dex.py dns-zone <file> <outdir>
.venv/bin/python dex.py gpo <file> <outdir>
```

Aliases: `adexplorer`, `dns-zone`, `bloodhound`, `sqlite`, `gpo` (canonical
names `adexplorer_snapshot`, `dns_zone`, `bloodhound_json`, `sqlite_ldap`,
`sysvol` work too). If an explicit type disagrees with the file's actual
contents, dex warns and uses the detected type instead of producing an
empty result.

**Choose the output format** (default is NDJSON):

```bash
.venv/bin/python dex.py <file> <outdir> --format json   # single collection.json
.venv/bin/python dex.py <file> <outdir> --format csv    # directory objects only, as CSV
.venv/bin/python dex.py <file> <outdir> --no-html       # skip report.html
```

The full `extract` subcommand accepts the same options plus `--attribute
NAME` (repeatable, keep only these attributes), `--max-records` and
`--max-file-size`. (`--validation`/`--stream` exist only as compatibility
no-ops.)

**Collect from a live server** (read-only; credentials are read from the
`LDAP_BIND_PASSWORD` environment variable, `--password-stdin` or
`--prompt-password` — never from the command line):

```bash
LDAP_BIND_PASSWORD='...' .venv/bin/python dex.py collect ldap \
    --uri ldaps://dc01.example.com --bind-dn 'CN=reader,DC=example,DC=com' \
    --output ./out/live
```

**Work with an existing collection:**

```bash
.venv/bin/python dex.py report <collection-dir>        # print metadata/stats/issues
.venv/bin/python dex.py report-html <collection-dir>   # (re)build report.html
```

## EVTX logs need a one-time Hayabusa download

EVTX files are auto-detected like everything else, but parsing them is
delegated to the external Hayabusa engine (`hayabusa-handler.py`). Hayabusa
is **not** tracked in git and is not a pip dependency, so on a fresh clone
it is missing — running dex on an `.evtx` file then prints these same
instructions and exits without parsing. To set it up:

1. Download the latest release zip for your OS/architecture from
   <https://github.com/Yamato-Security/hayabusa/releases/latest>
   (e.g. `hayabusa-<version>-mac-aarch64.zip` on Apple Silicon,
   `hayabusa-<version>-win-x64.zip` on Windows 64-bit, or
   `hayabusa-<version>-all-platforms.zip`).
2. Unzip it into this repo folder keeping everything intact — the
   `hayabusa` executable together with its `config/` and `rules/` folders —
   as `hayabusa-4/` (a versioned `hayabusa-4*/` folder straight from the zip
   is also picked up automatically).
3. Re-run the same command.

Alternatively, put a full Hayabusa distribution on `PATH`, or pass its
folder to `hayabusa-handler.py` as the last argument.

## Standalone helpers (optional)

These exist for special cases; normal use goes through `dex.py`:

| Script | What it does |
| --- | --- |
| `extract-ad-snapshot.py` | Standalone reader for AD Explorer `.dat` snapshots (the `dex` parser reuses it internally) |
| `hayabusa-handler.py` | Builds a full Hayabusa report from one or more `.evtx` files (`dex` calls it automatically for EVTX) |
| `hayabusa-search.py` | Builds the interactive search-page `report.html` from a Hayabusa report |

## Tests

```bash
.venv/bin/python -m unittest discover -s directory_extractor/tests -t .
```

Tests that need the local `File/` sample corpus skip gracefully when it is
absent.

## Good to know

- Detection is by file signature/structure, never by extension — a GitHub
  HTML page accidentally saved as `.evtx` is reported as `html_page`, not
  mistaken for a real event log.
- Sources are opened read-only and never modified.
- Everything works offline; `report.html` makes no external calls.

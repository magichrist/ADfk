# Directory & DNS Extractor (`dex`)

Offline, read-only toolkit for extracting Active Directory / LDAP directory
objects and DNS records into one normalized model (`schema_version: "1"`).
Sources are never modified; every run records the source SHA-256 and other
provenance in the output metadata. Formats are detected by signature and
structure, never by file extension. Unknown attributes, classes, and DNS
record types are preserved (binary values as Base64 plus SHA-256 digests)
rather than dropped.

All commands run from the repository root with the project virtualenv.

## Tools

| Path | What it is |
| --- | --- |
| `AD/dex.py` | CLI entrypoint; delegates to `directory_extractor.cli:main`. |
| `AD/directory_extractor/` | The extractor package: core detection/registry/pipeline/exporters/correlation/models, the `ldif`, `live_ldap`, `adexplorer_snapshot`, `dns_zone`, `bloodhound_json`, `sqlite_ldap`, and `sysvol` parsers, and the binary + MS-DNSP `dnsRecord` and `Registry.pol` decoders. EVTX is detect-only in `dex inspect` (parsed by the Hayabusa tools below); the `EventRecord` model is retained but currently unused. |
| `AD/extract-ad-snapshot.py` | Standalone stdlib reader for AD Explorer snapshot (`.dat`) files. The in-package `adexplorer_snapshot` adapter loads and reuses it rather than reimplementing the proprietary format. |
| `AD/hayabusa-handler.py`, `AD/hayabusa-search.py` | Standalone Hayabusa EVTX reporting/search-page helpers. They are separate tools and are not invoked by `dex`. |

## Formats and parsers

| Canonical parser (`extract` name) | Alias | Input | Detection | Yields |
| --- | --- | --- | --- | --- |
| `ldif` | — | RFC 2849 LDIF | `dn:` / `objectClass:` structure | Directory objects |
| `live_ldap` | — | Live LDAP server (via `collect ldap`) | n/a — explicit collection | Directory objects |
| `adexplorer_snapshot` | `adexplorer` | AD Explorer snapshot `.dat` | `win-ad-ob\0` magic | Directory objects + AD-integrated DNS records decoded from `dnsRecord` attributes |
| `dns_zone` | `dns-zone` | RFC 1035 DNS zone master file | `$ORIGIN`/`$TTL` directive + SOA in type position | DNS records with structured RDATA |
| `bloodhound_json` | `bloodhound` | BloodHound JSON collections (`{data, meta}`) | JSON object with `data` list and known `meta.type` | Directory objects per `meta.type` (users/groups/computers/OUs/domains/GPOs/containers), SID/GUID-typed, `HasMember`/`PrimaryGroupOf` relationships |
| `sqlite_ldap` | — | SQLite LDAP/GPO dump | `SQLite format 3\0` magic | One directory object per table row; unknown tables preserved as `sqlite_row`; opened read-only |
| `sysvol` | `gpo` | SYSVOL policy tree (`Policies/{GUID}/`) | `Policies/{GUID}` structure | One `gpo` object per policy: `GPT.INI` version, file inventory (SHA-256), decoded `Registry.pol` entries, script names; `cpassword` values never exported (presence flagged via `has_cpassword`) |

No `evtx` parser is registered: `dex inspect` only detects EVTX by signature
(`ElfFile\0` → `evtx`; a leading `<!DOCTYPE html` → `html_page`, so GitHub HTML
blob pages mis-saved as `.evtx` are never mistaken for logs). Parse EVTX with
`AD/hayabusa-handler.py` (driving a downloaded `AD/hayabusa-4/hayabusa`) or
`AD/hayabusa-search.py`. Real samples download from
`https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/master/<Category>/<name>.evtx`.

Hayabusa itself is **not tracked in git** (a ~39 MB, platform-specific
vendored distribution) and is not a pip dependency. On a fresh clone it is
absent: running `dex` on an `.evtx` file then prints step-by-step setup
instructions and exits without parsing. To set it up, download the latest
release zip for your OS/architecture from
<https://github.com/Yamato-Security/hayabusa/releases/latest> (e.g.
`hayabusa-<version>-mac-aarch64.zip`, `hayabusa-<version>-lin-x64-gnu.zip`,
`hayabusa-<version>-win-x64.zip`, or `hayabusa-<version>-all-platforms.zip`),
unzip it into the repo root keeping everything intact — the `hayabusa`
executable together with its `config/` and `rules/` folders — as
`hayabusa-4/` (a versioned `hayabusa-4*/` folder straight from the zip is
also picked up automatically), then re-run the same command. Alternatively
put a full Hayabusa distribution on `PATH`, or pass its folder to
`hayabusa-handler.py` as the last argument.

An unknown parser name fails and the error lists the available canonical
names. Extracted AD objects whose `dNSHostName` matches a DNS record owner
(A/AAAA) or an SRV target gain inferred `ResolvesTo` / `advertisedBy`
relationships; nothing is emitted without an observed field match.

## Commands

One-shot form (like `hayabusa-handler`): `dex.py <type> <file path> [output path]`.
Each run writes the collection (`collection.jsonl` + `collection.report.json`
sidecar) **plus an interactive `report.html`** (modeled on
`hayabusa-search.py`: search/regex/case filters, type/class dropdowns,
sortable + resizable columns, click-row details, JSON/CSV export — one
self-contained offline file). Use `--format json` for a single
`collection.json` instead of NDJSON, `--no-html` to skip the report.

The report is built for large collections: only rows inside the viewport stay
in the DOM (virtual scrolling), so arrow-key navigation and scrolling remain
fast with thousands of objects/events instead of rebuilding every row. Search
reuses compiled regexes and cached per-record scope text, and input is
leading/throttled so typing bursts coalesce into one filter pass. Large
payloads are gzip-compressed and base64-embedded (`gzip:` prefix), then
inflated with the browser's `DecompressionStream` before `JSON.parse` — the
3,624-object sample report is ~700 KB instead of ~5.9 MB. Small reports stay
plain JSON. A compressed report needs `DecompressionStream` (Chrome 80+,
Firefox 113+, Safari 16.4+); otherwise the report shows a load error.
Verified against 30,000-object and 30,000-record synthetic reports: only
~21 rows live in the DOM, the tree is built once per tab and *marked* (not
rebuilt) on each search, children stay sorted from build time, sorting
precomputes keys once, and plain search is substring matching over cached
case-normalized strings — keystrokes and arrow navigation stay in the tens
of milliseconds. The payload carries only the three record arrays (slimmed
`source`, no duplicate metadata); search text is compact field data instead
of a second JSON copy of every record; other tabs' counts are computed in
idle frames; the first search is prewarmed in idle frames; heap stays around
64 MB for 30k AD objects (was ~130 MB).

The header's **🌳 Visual** button switches to a virtualized directory tree
(root → level 1 → level 2 expanded by default) with a one-level "objects
inside" count beside each node. Click a relationship in the detail panel
(e.g. `MemberOf → CN=Domain Admins,…`) to jump straight to that node; arrow
keys navigate and ←/→ collapse/expand. The tree follows the active tab (DNS
records group by zone → owner → type; events by channel → provider → ID) and
respects the search/filter state, so counts update with the filtered data.
Double-click a row to expand/collapse it.

Keyboard: `/` (or Ctrl/Cmd+K) focuses search, Esc clears filters or the
selection, ↑/↓ move by row, PgUp/PgDn/Home/End jump, Enter syncs the current
row/node between table and tree, and the detail pane has Prev/Next, "Show in
table/tree" and "Copy DN" buttons. The URL hash restores query, tab, sort and
visual mode. Invalid regex keeps the last good results and flags the input;
unknown `field:` typos are named in the stats line; empty states offer a
"Clear search" recovery. Explicit `-`/aliased parser types that disagree with
the file signature are auto-corrected with a warning instead of silently
producing an empty report.

Reports open on the first non-empty tab (a DNS-only collection opens on DNS,
zero-record tabs are disabled), are titled after their parser, and surface
parse issues in the ⓘ info panel. Names/timestamps resolve attributes
case-insensitively (BloodHound's lowercase keys and epoch times included),
long attribute values collapse behind "show more", and nodes holding several
records list them for direct selection. Relationship jumps also resolve
BloodHound SID targets; when a target is absent from the collection a toast
says so instead of silently landing elsewhere. `report-html` also accepts a
`collection.jsonl` file directly and reports unrecognized records as a parse
issue. When EVTX delegation reports failed auxiliary subcommands but the main
Hayabusa report was created, `dex` warns and still succeeds; see
`report/manifest.json` for the failures.

```bash
.venv/bin/python AD/dex.py ldif AD/File/sample-10-users.ldif ./out/ldif
.venv/bin/python AD/dex.py adexplorer AD/File/Domain.dat ./out/ad
.venv/bin/python AD/dex.py dns-zone AD/File/dns.zone ./out/dns
.venv/bin/python AD/dex.py bloodhound AD/File/gpos/bloodhound/20260629103250_users.json ./out/bh
.venv/bin/python AD/dex.py sqlite AD/File/gpos/ldap/sevenkingdoms.local.sqlite ./out/sqlite
.venv/bin/python AD/dex.py gpo AD/File/gpos/sysvols/sevenkingdoms.local ./out/sysvol
# EVTX files auto-delegate to hayabusa-handler.py (no dex parser):
.venv/bin/python AD/dex.py AD/File/evtx-real/dicovery_4661_net_group_domain_admins_target.evtx ./out/evtx
.venv/bin/python AD/dex.py evtx AD/File/evtx-real/dicovery_4661_net_group_domain_admins_target.evtx ./out/evtx
# output path optional (defaults to current directory):
.venv/bin/python AD/dex.py ldif AD/File/sample-10-users.ldif
```

Rebuild `report.html` from an existing collection (hayabusa-search style):

```bash
.venv/bin/python AD/dex.py report-html ./out/ad
.venv/bin/python AD/dex.py report-html ./out/ad/collection.json ./out/ad/report.html
```

Identify a source without extracting it (size and SHA-256 included):

```bash
.venv/bin/python AD/dex.py inspect AD/directory_extractor/tests/fixtures/sample-users.ldif
.venv/bin/python AD/dex.py inspect AD/directory_extractor/tests/fixtures/example.zone
.venv/bin/python AD/dex.py inspect AD/File/Domain.dat
.venv/bin/python AD/dex.py inspect AD/File/dicovery_4661_net_group_domain_admins_target.evtx
```

The mis-downloaded `.evtx` above inspects as `html_page`; a real EVTX sample
under `AD/File/evtx-real/` inspects as `evtx`:

Extract a DNS zone file (alias `dns-zone`; canonical name `dns_zone` works
identically), then summarize the collection directory:

```bash
.venv/bin/python AD/dex.py extract dns-zone AD/directory_extractor/tests/fixtures/example.zone --format json --output out/dns-zone
.venv/bin/python AD/dex.py report out/dns-zone
```

Extract the sample LDIF file:

```bash
.venv/bin/python AD/dex.py extract ldif AD/directory_extractor/tests/fixtures/sample-users.ldif --format json --output out/sample-users
```

Extract an AD Explorer snapshot from the local corpus (alias `adexplorer`;
canonical name `adexplorer_snapshot` works identically). In the sample
corpus this yields 3624 objects and 26 AD-integrated DNS records:

```bash
.venv/bin/python AD/dex.py extract adexplorer AD/File/Domain.dat --format json --output out/adexplorer
```

This example requires the git-ignored local corpus file `AD/File/Domain.dat`;
on a fresh clone without `AD/File/` it will fail. Exit code 0 alone is not
meaningful success for this extraction (the pipeline records parser faults in
stats rather than failing the run) — check `out/adexplorer/collection.json`
for 3624 objects (`objects_discovered`/`objects_extracted`) with
`parsing_failures: 0` (and 26 AD-integrated DNS records in the sample corpus).

Extract the Phase 4 Windows artifacts from the local corpus (aliases
`bloodhound`/`gpo`; canonical names `bloodhound_json`/`sqlite_ldap`/`sysvol`
work identically). These examples require the git-ignored `AD/File/` corpus:

```bash
.venv/bin/python AD/dex.py extract bloodhound_json AD/File/gpos/bloodhound/20260629103250_users.json --format json --output out/bloodhound-users
.venv/bin/python AD/dex.py extract sqlite_ldap AD/File/gpos/ldap/sevenkingdoms.local.sqlite --format json --output out/sqlite-ldap
.venv/bin/python AD/dex.py extract gpo AD/File/gpos/sysvols/sevenkingdoms.local --format json --output out/sysvol
```

In the sample corpus these yield 19 user objects, one object per SQLite table
row (domain/GPOs/OUs/trustees/filters/printers), and 19 `gpo` policy objects
respectively — all `parsing_failures: 0`. EVTX logs are handled by
delegation: `dex.py <file.evtx> [output]` (or explicit `dex.py evtx ...`)
runs `AD/hayabusa-handler.py` with the bundled `AD/hayabusa-4`, writing the
full Hayabusa report (including `report.html` from `hayabusa-search.py`)
under `<output>/report/` — or directly in `<output>/` when the output dir is
itself named `report`, so `open report/report.html` always works. The
Hayabusa search page uses the same virtualized rendering and
gzip-embedded payload as the dex report: a synthetic 100k-record timeline
opens in ~0.5 s with ~35 DOM rows (previously ~25 s and a frozen tab), with
arrow-key selection, filtering and scrolling all sub-frame. EVTX files
mis-downloaded as HTML pages saved with a `.evtx` extension (and deleted
copies of them) are detected and the genuine file from the sibling
`evtx-real/` directory is substituted with a warning. Event IDs render with
their canonical names from the Ultimate Windows Security encyclopedia
(463 IDs embedded offline in `directory_extractor/core/event_ids.py`, e.g.
`4625 — An account failed to log on`) in the detail pane, table tooltips and
the Event ID filter — fully offline, no external calls.

`collect ldap` collects from a live, authorized LDAP server. Credentials are
read from `LDAP_BIND_PASSWORD`, `--password-stdin`, or `--prompt-password`
only — never from argv.

`extract` options: `--format json|ndjson|csv`, `--output DIR`,
`--attribute NAME` (repeatable filter), `--validation lenient|standard|strict`,
`--max-file-size`, `--max-records`, and `--stream`.

## Output formats

The default format is `ndjson` unless `--format` is overridden.

| `--format` | Files in the output directory |
| --- | --- |
| `json` | `collection.json` — metadata, objects, `dns_records`, relationships, stats, and issues |
| `ndjson` (default) | `collection.jsonl` (one normalized record per line) plus a `collection.report.json` sidecar |
| `csv` | `collection.csv` — directory objects only |

## Example corpus map

`AD/File/` is a local, git-ignored example corpus (not tracked). Small
committed copies used by the tests live in
`AD/directory_extractor/tests/fixtures/`.

| Corpus file | Committed fixture copy | Parser / notes |
| --- | --- | --- |
| `AD/File/Domain.dat` | — (git-ignored corpus only) | `adexplorer_snapshot`; AD Explorer snapshot of `DC.securityworld.local` — 3624 objects, schema objects classified, 26 AD-integrated DNS records |
| `AD/File/dns.zone` | `tests/fixtures/example.zone` | `dns_zone`; yields 178 structured DNS records across 63 types, unknown RDATA preserved |
| `AD/File/sample-10-users.ldif` | `tests/fixtures/sample-users.ldif` | `ldif`; sample entries including 10 user entries |
| `AD/File/*.evtx` (discovery/4661, persistence, meterpreter-migrate, Sysmon UAC bypass, LM remote service samples) | — | EVTX → use `AD/hayabusa-handler.py` (+ `AD/hayabusa-search.py` for interactive HTML); `dex inspect` identifies real EVTX vs `html_page` mis-downloads; real samples live in git-ignored `AD/File/evtx-real/` |
| `AD/File/gpos/bloodhound/*_users.json` | — | `bloodhound_json` (alias `bloodhound`); 19 user objects in the sample corpus |
| `AD/File/gpos/ldap/sevenkingdoms.local.sqlite` | — | `sqlite_ldap`; one object per row across domain/GPOs/OUs/trustees/WMI filters/printers tables |
| `AD/File/gpos/sysvols/sevenkingdoms.local/` | — | `sysvol` (alias `gpo`); 19 policy objects in the sample corpus, `Registry.pol` decoded, `cpassword` flagged by presence only |

Other committed LDIF fixtures: `basic.ldif`, `folded.ldif`, `binary.ldif`,
`changes.ldif`, `invalid.ldif`.

## Tests

```bash
.venv/bin/python -m unittest discover -s AD/directory_extractor/tests -t AD
```

Corpus-guarded tests (for example the `Domain.dat` extractions) skip
gracefully when `AD/File/` is absent.

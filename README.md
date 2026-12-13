# ⚡ dex — Directory & DNS Extractor

> **Drop in any AD / LDAP / DNS file → get normalized JSON + an interactive HTML report.**
> No type to name. Fully offline. Sources never modified.

🔍 Auto-detects the format from file contents · 🔒 Read-only · 🌐 100% offline · 📄 Every run records the source SHA-256

## 🚀 Quick start

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt   # Python 3.11+
```

Then the only command you normally need:

```bash
python dex.py <file> <outdir>
```

That's it — **no file type needed**, dex figures it out (by signature, never by extension). Output:

| In `<outdir>` |            |
| --- | --- |
| `collection.jsonl` | The data — one record per line |
| `collection.report.json` | Counts, issues, metadata |
| `report.html` | 🎉 Interactive report — open in any browser |

```bash
python dex.py Domain.dat ./dat-report
python dex.py sample-users.ldif ./ldif-report
python dex.py example.zone ./dns-report
python dex.py 20260629103250_users.json ./bloodhound-report
python dex.py sevenkingdoms.local.sqlite ./sqlite-report
python dex.py sevenkingdoms.local ./sysvol-report
python dex.py dicovery_4661_net_group_domain_admins_target.evtx ./evtx-report
```

*Samples live in the local, git-ignored `File/` folder (`File/Domain.dat`, `File/gpos/…`, `File/evtx-real/…`); use the path to your file. LDIF/zone samples are also committed in `directory_extractor/tests/fixtures/`.*

## 📂 Supported types — all auto-detected

| You give dex | What it is | You get |
| --- | --- | --- |
| `.ldif` | LDAP directory text export | Directory objects |
| AD Explorer `.dat` | Offline snapshot of a domain controller | All objects + embedded DNS records |
| DNS zone file | BIND/RFC 1035 zone master file | Structured DNS records (A, AAAA, MX, SRV, TXT…) |
| BloodHound JSON | BloodHound collection export | Users/groups/computers/OUs/GPOs… + memberships |
| SQLite dump | LDAP/GPO database | One object per table row |
| SYSVOL folder | Group Policy tree (`Policies/{GUID}/…`) | One object per GPO — `Registry.pol` decoded, `cpassword` never exported |
| `.evtx` | Windows Event Log (via Hayabusa ↓) | Full Hayabusa report + `report.html` |
| Live LDAP/LDAPS | A real domain controller | Objects collected live (explicit command ↓) |

Unknown attributes/classes/record types are **preserved**, never dropped.

## ⚠️ EVTX needs Hayabusa — one-time download

Hayabusa is external (not in git, not pip). If it's missing, `dex` prints these steps and exits cleanly:

1. Download the zip for your OS/arch from **<https://github.com/Yamato-Security/hayabusa/releases/latest>**
2. Unzip it here **intact** — binary + `config/` + `rules/` — as `hayabusa-4/`
3. Re-run the same command ✅

*Or put a full Hayabusa distribution on `PATH`.*

## 🧰 More commands (rarely needed)

```bash
python dex.py inspect <file>                                   # identify a file, extract nothing
python dex.py ldif <file> <outdir>                             # name the type explicitly
python dex.py <file> <outdir> --format json                    # single collection.json (or: csv)
python dex.py <file> <outdir> --no-html                        # skip report.html
LDAP_BIND_PASSWORD='…' python dex.py collect ldap --uri ldaps://dc01.example.com --bind-dn 'CN=reader,DC=example,DC=com' --output ./live-report
python dex.py report <dir>                                     # summarize a collection
python dex.py report-html <dir>                                # rebuild report.html
```

Aliases: `adexplorer`, `dns-zone`, `bloodhound`, `sqlite`, `gpo` · Passwords come from env/stdin/prompt — never the command line · Standalone helpers: `extract-ad-snapshot.py`, `hayabusa-handler.py`, `hayabusa-search.py`

## ✅ Tests

```bash
.venv/bin/python -m unittest discover -s directory_extractor/tests -t .
```

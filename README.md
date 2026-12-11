# Threat Intelligence Platform v1

**Your own indicators, your own logs — know when something bad shows up.**

A defensive Python platform for a small company: keep a library of
indicators of compromise (IPs, domains, URLs, file hashes, emails),
import built-in demo threat feeds, group related indicators into
campaigns, and correlate them against your own assets and log lines to
see what matches. Dashboard with counts and charts, Markdown and CSV
reports.

> ⚠️ **Legal warning — read this first.**
> Only use this platform with assets and logs **you own** or have
> **written permission** to monitor. Never use it to check indicators
> against someone else's systems or data. This tool contains no exploit
> code, no attack features and no live lookups — it organises
> indicators and matches them against your own data, locally.

## What it does NOT do

- **No live threat feeds** — the feeds are built-in demo feeds with
  invented data, clearly labelled DEMO. Nothing is fetched from the
  internet.
- **No real IOC lookups** — no IP/domain reputation checks, no external
  API calls, no real threat data of any kind.
- **Demo data only** — every indicator, campaign, asset and log line in
  the demo set is invented for a fictional company.
- **Defensive use only** — watching for indicators in your own logs is
  defence. Do not use this to target anyone else.

## What it does

- **IOC library** — IP, domain, URL, file hash and email indicators with
  type, severity, source, first/last seen, status
  (`active` / `expired` / `false-positive`) and tags. Full validation
  (real IP format, real domain shape, MD5/SHA-1/SHA-256 hashes).
  CRUD in the web UI and the CLI.
- **Threat feeds (demo)** — 3 built-in demo feeds (phishing domains,
  malicious IPs, malware hashes) that can be imported into the library
  with de-duplication: an indicator already stored is never imported
  twice.
- **Correlation** — paste your own log lines, or check your own asset
  list (IPs, domains, hostnames), and get every matching active IOC
  with its severity. Matches are stored and shown on the dashboard.
- **Campaign tracking** — group related IOCs into named campaigns with
  description, targeted sector and status (`active` / `monitoring` /
  `closed`), with per-campaign severity and tag summaries.
- **Dashboard** — counts by type / severity / status, recent IOCs, top
  tags, match results, simple CSS bar charts (no JavaScript libraries).
- **Reports** — Markdown report and CSV exports of IOCs and matches,
  from the Reports page or the CLI.

## Demo data

The demo company is **Atlas IT Services, Agadir** (fictional):
25 demo IOCs, 3 demo feeds, 3 demo campaigns, 5 demo assets and a
sample log with real matches in it. Load it from the Dashboard button or:

```bash
python cli.py init --demo
```

## Run it

```bash
cd threat-intelligence-platform
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python app.py
# Open http://127.0.0.1:3131
```

Pages: **Dashboard** (counts, charts, recent IOCs, matches) ·
**IOCs** (filter by type / severity / status / tag, add, detail, change
status, delete, link to campaigns) · **Feeds** (import demo feeds) ·
**Campaigns** (detail, add/remove IOCs, change status) ·
**Correlate** (paste your own log lines, check your own assets) ·
**Reports** (download Markdown / CSV).

## CLI

```bash
python cli.py init --demo
python cli.py list-iocs --severity high --status active
python cli.py add-ioc 203.0.113.45 --type ip --severity high --tags brute-force,ssh
python cli.py list-feeds
python cli.py import-feed "Demo Phishing Domains"
python cli.py correlate --file logs.txt
python cli.py correlate --text "Failed password for root from 203.0.113.45"
python cli.py correlate-assets
python cli.py add-campaign "Fake Invoice Wave" --sector retail
python cli.py list-campaigns
python cli.py report --output report.md --csv iocs.csv --matches-csv matches.csv
python cli.py dashboard
```

Importing a feed twice is safe: the second import skips every entry
that is already in the library.

## Files

| File | What it does |
|---|---|
| `app.py` | Flask web UI (dashboard, IOCs, feeds, campaigns, correlate, reports) — port 3131 |
| `cli.py` | Command-line interface |
| `db.py` | SQLite store: iocs, feeds, campaigns, campaign_iocs, matches, assets (`tip.db`) |
| `iocs.py` | IOC validation + CRUD helpers |
| `feeds.py` | Built-in demo feeds + import with de-duplication |
| `correlation.py` | Match IOCs against pasted logs and own assets |
| `campaigns.py` | Campaign helpers and summaries |
| `report.py` | Dashboard stats, Markdown + CSV export |
| `demo_data.py` | Demo data — Atlas IT Services, Agadir (25 IOCs, 3 feeds, 3 campaigns, 5 assets) |
| `templates/`, `static/` | Web UI |
| `tests/test_tip.py` | Unit + Flask tests (pytest) |

## Test it

```bash
pip install -r requirements-dev.txt
pytest -q
```

## License

MIT — Mohamed Kadim, 2026. Defensive use only.

---

![Signature — KADIM Mohamed](static/signature.svg)

**BY: KADIM Mohamed**

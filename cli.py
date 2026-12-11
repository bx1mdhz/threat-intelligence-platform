#!/usr/bin/env python3
"""Threat Intelligence Platform — command-line interface.

Defensive / legal only. Only correlate IOCs against assets and logs
you own or have written permission to monitor. No live threat feeds,
no real IOC lookups — demo data only.

Usage:
    python cli.py init --demo
    python cli.py list-iocs [--type ip] [--severity high] [--status active]
    python cli.py add-ioc 203.0.113.45 --type ip --severity high --tags brute-force
    python cli.py import-feed "Demo Phishing Domains"
    python cli.py list-feeds
    python cli.py correlate --file logs.txt
    python cli.py correlate-assets
    python cli.py add-campaign "Fake Invoice Wave" --sector retail
    python cli.py list-campaigns
    python cli.py report [--output report.md] [--csv iocs.csv]
    python cli.py dashboard
"""
import argparse
import sys
from datetime import date
from pathlib import Path

import campaigns as camp
import correlation
import db as dbmod
import demo_data
import feeds
import iocs
import report as report_mod

DB = None  # set in main() so tests can pass their own path


def _conn():
    return dbmod.get_db(DB)


def cmd_init(args):
    conn = _conn()
    if args.demo:
        try:
            n_iocs, n_campaigns = demo_data.load_demo(conn)
            print(f"Demo data loaded: {n_iocs} IOCs, {n_campaigns} campaigns.")
        except ValueError as exc:
            print(f"Demo not loaded: {exc}")
            conn.close()
            return 1
    conn.close()
    print("Database ready.")
    return 0


def cmd_list_iocs(args):
    conn = _conn()
    rows = dbmod.list_iocs(conn, type_=args.type, severity=args.severity,
                           status=args.status, tag=args.tag)
    conn.close()
    if not rows:
        print("No IOCs match.")
        return 0
    print(f"{'ID':<4} {'Value':<52} {'Type':<7} {'Sev':<9} {'Status':<14} {'Source':<28}")
    for r in rows:
        print(f"{r['id']:<4} {r['value'][:50]:<52} {r['type']:<7} "
              f"{r['severity']:<9} {r['status']:<14} {(r['source'] or '-')[:26]:<28}")
    return 0


def cmd_add_ioc(args):
    conn = _conn()
    ioc_id, problems = iocs.create_ioc(
        conn, args.value, args.type, severity=args.severity,
        source=args.source, first_seen=args.first_seen or date.today().isoformat(),
        last_seen=args.last_seen or date.today().isoformat(),
        status=args.status, tags=args.tags, description=args.description)
    conn.close()
    if ioc_id is None:
        print("Could not add IOC:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print(f"IOC #{ioc_id} added: {args.value} ({args.type}, {args.severity}).")
    return 0


def cmd_list_feeds(args):
    conn = _conn()
    imported = {f["name"] for f in dbmod.list_feeds(conn)}
    conn.close()
    print("Built-in demo feeds (invented data, DEMO only):")
    for f in feeds.list_demo_feeds():
        mark = "imported" if f["name"] in imported else "not imported"
        print(f"  - {f['name']} ({f['entries']} entries) [{mark}]")
        print(f"    {f['description']}")
    return 0


def cmd_import_feed(args):
    conn = _conn()
    try:
        imported, skipped, errors = feeds.import_feed(conn, args.name)
    except ValueError as exc:
        print(f"Import failed: {exc}")
        conn.close()
        return 1
    conn.close()
    print(f"Feed '{args.name}': imported {imported}, skipped {skipped} (duplicates).")
    for err in errors:
        print(f"  skipped: {err}")
    return 0


def cmd_correlate(args):
    text = Path(args.file).read_text(encoding="utf-8") if args.file else args.text
    if not text:
        print("Nothing to correlate. Pass --file logs.txt or --text '...'.")
        return 1
    conn = _conn()
    matches = correlation.correlate_text(conn, text, matched_on=args.file or "pasted log")
    conn.close()
    summary = correlation.match_summary(matches)
    print(f"{summary['total']} match(es): "
          f"{summary['critical']} critical, {summary['high']} high, "
          f"{summary['medium']} medium, {summary['low']} low.")
    for m in matches:
        print(f"  [{m['severity']}] {m['value']} ({m['type']}) — matched '{m['matched_text']}'")
    return 0


def cmd_correlate_assets(args):
    conn = _conn()
    matches = correlation.correlate_assets(conn)
    conn.close()
    summary = correlation.match_summary(matches)
    print(f"{summary['total']} asset match(es): "
          f"{summary['critical']} critical, {summary['high']} high, "
          f"{summary['medium']} medium, {summary['low']} low.")
    for m in matches:
        print(f"  [{m['severity']}] {m['value']} ({m['type']}) — {m['matched_text']}")
    return 0


def cmd_add_campaign(args):
    conn = _conn()
    campaign_id, problems = camp.create_campaign(
        conn, args.name, description=args.description, sector=args.sector,
        status=args.status)
    conn.close()
    if campaign_id is None:
        print("Could not add campaign:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print(f"Campaign #{campaign_id} added: {args.name}.")
    return 0


def cmd_list_campaigns(args):
    conn = _conn()
    rows = camp.list_campaigns_with_counts(conn)
    conn.close()
    if not rows:
        print("No campaigns yet. Run: python cli.py init --demo")
        return 0
    for c in rows:
        print(f"  #{c['id']} {c['name']} ({c['status']}, sector: {c['sector'] or '-'}) — "
              f"{c['ioc_count']} IOC(s)")
    return 0


def cmd_report(args):
    conn = _conn()
    text = report_mod.render_report_markdown(conn)
    csv_iocs = report_mod.render_iocs_csv(conn)
    csv_matches = report_mod.render_matches_csv(conn)
    conn.close()
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(text)
    if args.csv:
        Path(args.csv).write_text(csv_iocs, encoding="utf-8")
        print(f"IOC CSV written to {args.csv}")
    if args.matches_csv:
        Path(args.matches_csv).write_text(csv_matches, encoding="utf-8")
        print(f"Matches CSV written to {args.matches_csv}")
    return 0


def cmd_dashboard(args):
    conn = _conn()
    stats = report_mod.dashboard_stats(conn)
    conn.close()
    print(f"IOCs: {stats['total_iocs']}  |  Campaigns: {stats['campaigns']}  |  "
          f"Feeds: {stats['feeds']}  |  Assets: {stats['assets']}  |  "
          f"Matches: {stats['total_matches']}")
    print("By severity: " + ", ".join(
        f"{s}: {stats['by_severity'].get(s, 0)}"
        for s in ("critical", "high", "medium", "low")))
    print("By type: " + ", ".join(
        f"{t}: {n}" for t, n in sorted(stats["by_type"].items())))
    print("By status: " + ", ".join(
        f"{s}: {n}" for s, n in sorted(stats["by_status"].items())))
    if stats["top_tags"]:
        print("Top tags: " + ", ".join(
            f"{t} ({n})" for t, n in stats["top_tags"][:5]))
    return 0


def build_parser():
    p = argparse.ArgumentParser(description="Threat Intelligence Platform (CLI)")
    p.add_argument("--db", help="path to the SQLite database")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("init", help="create the database")
    s.add_argument("--demo", action="store_true", help="load demo data")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("list-iocs", help="list IOCs")
    s.add_argument("--type", default=None, choices=list(iocs.IOC_TYPES))
    s.add_argument("--severity", default=None, choices=list(iocs.SEVERITIES))
    s.add_argument("--status", default=None, choices=list(iocs.STATUSES))
    s.add_argument("--tag", default=None)
    s.set_defaults(func=cmd_list_iocs)

    s = sub.add_parser("add-ioc", help="add an IOC")
    s.add_argument("value")
    s.add_argument("--type", required=True, choices=list(iocs.IOC_TYPES))
    s.add_argument("--severity", default="medium", choices=list(iocs.SEVERITIES))
    s.add_argument("--source", default="manual")
    s.add_argument("--first-seen", default="")
    s.add_argument("--last-seen", default="")
    s.add_argument("--status", default="active", choices=list(iocs.STATUSES))
    s.add_argument("--tags", default="")
    s.add_argument("--description", default="")
    s.set_defaults(func=cmd_add_ioc)

    s = sub.add_parser("list-feeds", help="list built-in demo feeds")
    s.set_defaults(func=cmd_list_feeds)

    s = sub.add_parser("import-feed", help="import a demo feed into the IOC library")
    s.add_argument("name", help="exact feed name, e.g. 'Demo Phishing Domains'")
    s.set_defaults(func=cmd_import_feed)

    s = sub.add_parser("correlate", help="match IOCs against log text")
    s.add_argument("--file", default="")
    s.add_argument("--text", default="")
    s.set_defaults(func=cmd_correlate)

    s = sub.add_parser("correlate-assets", help="match IOCs against own assets")
    s.set_defaults(func=cmd_correlate_assets)

    s = sub.add_parser("add-campaign", help="add a campaign")
    s.add_argument("name")
    s.add_argument("--description", default="")
    s.add_argument("--sector", default="")
    s.add_argument("--status", default="active", choices=list(camp.CAMPAIGN_STATUSES))
    s.set_defaults(func=cmd_add_campaign)

    s = sub.add_parser("list-campaigns", help="list campaigns")
    s.set_defaults(func=cmd_list_campaigns)

    s = sub.add_parser("report", help="render a Markdown report")
    s.add_argument("--output", default="")
    s.add_argument("--csv", default="")
    s.add_argument("--matches-csv", default="")
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("dashboard", help="print a dashboard summary")
    s.set_defaults(func=cmd_dashboard)

    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    global DB
    DB = args.db
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

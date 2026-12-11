#!/usr/bin/env python3
"""Reports — Markdown and CSV export of IOCs and matches."""
import csv
import io
from datetime import date

import db as dbmod
import iocs


def dashboard_stats(conn):
    """Counts used by the dashboard and the report header."""
    all_iocs = dbmod.list_iocs(conn)
    by_type, by_severity, by_status = {}, {}, {}
    for ioc in all_iocs:
        by_type[ioc["type"]] = by_type.get(ioc["type"], 0) + 1
        by_severity[ioc["severity"]] = by_severity.get(ioc["severity"], 0) + 1
        by_status[ioc["status"]] = by_status.get(ioc["status"], 0) + 1
    matches = dbmod.list_matches(conn, limit=1000)
    match_by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for m in matches:
        match_by_severity[m["severity"]] = match_by_severity.get(m["severity"], 0) + 1
    return {
        "total_iocs": len(all_iocs),
        "by_type": by_type,
        "by_severity": by_severity,
        "by_status": by_status,
        "top_tags": list(iocs.tag_counts(all_iocs).items())[:10],
        "recent_iocs": sorted(all_iocs, key=lambda x: x["id"], reverse=True)[:10],
        "campaigns": len(dbmod.list_campaigns(conn)),
        "feeds": len(dbmod.list_feeds(conn)),
        "assets": len(dbmod.list_assets(conn)),
        "total_matches": len(matches),
        "match_by_severity": match_by_severity,
        "recent_matches": matches[:10],
    }


def render_report_markdown(conn):
    """Full Markdown report: counts, IOC table, campaign table, matches."""
    stats = dashboard_stats(conn)
    lines = [
        "# Threat Intelligence Report",
        "",
        f"Generated: {date.today().isoformat()}",
        "",
        "> DEMO data only. All indicators in this report are invented demo "
        "data for a fictional small business. Defensive use only.",
        "",
        "## Summary",
        "",
        f"- Total IOCs: **{stats['total_iocs']}**",
        f"- Campaigns: **{stats['campaigns']}**",
        f"- Feeds imported: **{stats['feeds']}**",
        f"- Own assets tracked: **{stats['assets']}**",
        f"- Total matches found: **{stats['total_matches']}**",
        "",
        "## IOCs by severity",
        "",
    ]
    for sev in ("critical", "high", "medium", "low"):
        lines.append(f"- {sev.capitalize()}: {stats['by_severity'].get(sev, 0)}")
    lines += ["", "## IOCs by type", ""]
    for type_, count in sorted(stats["by_type"].items()):
        lines.append(f"- {type_}: {count}")
    lines += ["", "## IOCs by status", ""]
    for status, count in sorted(stats["by_status"].items()):
        lines.append(f"- {status}: {count}")
    if stats["top_tags"]:
        lines += ["", "## Top tags", ""]
        for tag, count in stats["top_tags"]:
            lines.append(f"- {tag}: {count}")
    lines += ["", "## All IOCs", "",
              "| ID | Value | Type | Severity | Status | Source | First seen | Last seen | Tags |",
              "|---:|---|---|---|---|---|---|---|---|"]
    for ioc in dbmod.list_iocs(conn):
        lines.append(
            f"| {ioc['id']} | {ioc['value']} | {ioc['type']} | "
            f"{ioc['severity']} | {ioc['status']} | {ioc['source'] or '-'} | "
            f"{ioc['first_seen']} | {ioc['last_seen']} | {ioc['tags'] or '-'} |")
    lines += ["", "## Campaigns", ""]
    for c in dbmod.list_campaigns(conn):
        n = len(dbmod.list_campaign_iocs(conn, c["id"]))
        lines.append(f"- **{c['name']}** ({c['status']}, sector: "
                     f"{c['sector'] or '-'}) — {n} IOC(s). "
                     f"{c['description'] or ''}")
    lines += ["", "## Matches", ""]
    matches = dbmod.list_matches(conn, limit=1000)
    if not matches:
        lines.append("No matches recorded yet.")
    else:
        lines += ["| IOC | Type | Severity | Matched text | Matched on |",
                  "|---|---|---|---|---|"]
        for m in matches:
            lines.append(f"| {m['ioc_value']} | {m['ioc_type']} | "
                         f"{m['severity']} | {m['matched_text']} | {m['matched_on']} |")
    lines.append("")
    return "\n".join(lines)


def render_iocs_csv(conn):
    """CSV export of the whole IOC library."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "value", "type", "severity", "source",
                     "first_seen", "last_seen", "status", "tags",
                     "description"])
    for ioc in dbmod.list_iocs(conn):
        writer.writerow([ioc["id"], ioc["value"], ioc["type"],
                         ioc["severity"], ioc["source"], ioc["first_seen"],
                         ioc["last_seen"], ioc["status"], ioc["tags"],
                         ioc["description"]])
    return buf.getvalue()


def render_matches_csv(conn):
    """CSV export of recorded matches."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "ioc_value", "ioc_type", "severity",
                     "matched_text", "matched_on", "created_at"])
    for m in dbmod.list_matches(conn, limit=1000):
        writer.writerow([m["id"], m["ioc_value"], m["ioc_type"],
                         m["severity"], m["matched_text"], m["matched_on"],
                         m["created_at"]])
    return buf.getvalue()

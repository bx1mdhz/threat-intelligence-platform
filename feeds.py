#!/usr/bin/env python3
"""Demo threat feeds — invented data only, clearly labelled DEMO.

These feeds are built in, not fetched from the internet. Importing a feed
copies its entries into the IOC library. Entries that already exist
(same value + type) are skipped — de-duplication, never imported twice.
"""
import db as dbmod
import iocs

# Invented demo feed entries. Every value below is made up for this demo;
# none of it is a real indicator from a real threat feed.
DEMO_FEEDS = [
    {
        "name": "Demo Phishing Domains",
        "description": "DEMO feed — invented phishing domains used by a fake "
                       "campaign in the demo data. Not real indicators.",
        "entries": [
            {"value": "login-secure-demo.example", "type": "domain",
             "severity": "high", "first_seen": "2026-12-01",
             "last_seen": "2026-12-09", "tags": "phishing, credential-theft",
             "description": "Fake login page imitating a bank (demo)."},
            {"value": "verify-account-demo.example", "type": "domain",
             "severity": "high", "first_seen": "2026-12-03",
             "last_seen": "2026-12-10", "tags": "phishing",
             "description": "Fake account-verification page (demo)."},
            {"value": "support-helpdesk-demo.example", "type": "domain",
             "severity": "medium", "first_seen": "2026-12-05",
             "last_seen": "2026-12-08", "tags": "phishing, support-scam",
             "description": "Fake support portal (demo)."},
            {"value": "invoice-pay-demo.example", "type": "domain",
             "severity": "medium", "first_seen": "2026-12-06",
             "last_seen": "2026-12-10", "tags": "phishing, invoice-fraud",
             "description": "Fake invoice-payment page (demo)."},
        ],
    },
    {
        "name": "Demo Malicious IPs",
        "description": "DEMO feed — invented scanner / brute-force source IPs "
                       "from the demo data. Not real indicators.",
        "entries": [
            {"value": "203.0.113.45", "type": "ip",
             "severity": "critical", "first_seen": "2026-11-28",
             "last_seen": "2026-12-10", "tags": "brute-force, ssh",
             "description": "Repeated SSH brute-force attempts (demo)."},
            {"value": "198.51.100.77", "type": "ip",
             "severity": "high", "first_seen": "2026-12-02",
             "last_seen": "2026-12-09", "tags": "scanner, port-scan",
             "description": "Aggressive port scanning (demo)."},
            {"value": "192.0.2.201", "type": "ip",
             "severity": "medium", "first_seen": "2026-12-04",
             "last_seen": "2026-12-07", "tags": "scanner",
             "description": "Web vulnerability scanning (demo)."},
            {"value": "203.0.113.99", "type": "ip",
             "severity": "high", "first_seen": "2026-12-06",
             "last_seen": "2026-12-10", "tags": "brute-force, rdp",
             "description": "Repeated RDP login attempts (demo)."},
        ],
    },
    {
        "name": "Demo Malware Hashes",
        "description": "DEMO feed — invented file hashes of fake malware "
                       "samples. Not real indicators.",
        "entries": [
            {"value": "a" * 64, "type": "hash",
             "severity": "critical", "first_seen": "2026-12-01",
             "last_seen": "2026-12-10", "tags": "malware, ransomware",
             "description": "Fake ransomware dropper hash (demo)."},
            {"value": "b" * 64, "type": "hash",
             "severity": "high", "first_seen": "2026-12-03",
             "last_seen": "2026-12-08", "tags": "malware, trojan",
             "description": "Fake trojan installer hash (demo)."},
            {"value": "c" * 40, "type": "hash",
             "severity": "medium", "first_seen": "2026-12-05",
             "last_seen": "2026-12-06", "tags": "malware",
             "description": "Fake downloader hash (demo)."},
        ],
    },
]


def list_demo_feeds():
    """Return the built-in demo feeds (name + description + entry count)."""
    return [{"name": f["name"], "description": f["description"],
             "entries": len(f["entries"])} for f in DEMO_FEEDS]


def get_demo_feed(name):
    for feed in DEMO_FEEDS:
        if feed["name"] == name:
            return feed
    return None


def import_feed(conn, feed_name):
    """Import a demo feed into the IOC library.

    Returns (imported, skipped, errors). Duplicates (same value + type)
    are skipped. The feed itself is recorded in the feeds table.
    """
    feed = get_demo_feed(feed_name)
    if feed is None:
        raise ValueError(f"unknown demo feed: {feed_name}")
    existing = dbmod.get_feed_by_name(conn, feed_name)
    if not existing:
        dbmod.add_feed(conn, feed_name, description=feed["description"],
                       is_demo=1)
    imported, skipped, errors = 0, 0, []
    for entry in feed["entries"]:
        value = iocs.normalize_value(entry["value"], entry["type"])
        if dbmod.find_ioc(conn, value, entry["type"]):
            skipped += 1
            continue
        ioc_id, problems = iocs.create_ioc(
            conn, value, entry["type"], severity=entry["severity"],
            source=f"feed: {feed_name}", first_seen=entry["first_seen"],
            last_seen=entry["last_seen"], tags=entry["tags"],
            description=entry["description"])
        if ioc_id is None:
            errors.append(f"{value}: {'; '.join(problems)}")
            skipped += 1
        else:
            imported += 1
    return imported, skipped, errors

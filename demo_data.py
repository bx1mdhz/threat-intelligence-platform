#!/usr/bin/env python3
"""Demo data for the Threat Intelligence Platform.

The demo company is Atlas IT Services, Agadir (fictional). Every IOC,
feed entry, campaign and log line below is INVENTED demo data — none of
it is a real indicator from a real threat feed.
"""
import campaigns as camp
import db as dbmod
import feeds
import iocs

DEMO_IOCS = [
    # Phishing domains (also in the demo feeds, so feed import dedups them)
    ("login-secure-demo.example", "domain", "high", "feed: Demo Phishing Domains",
     "2026-12-01", "2026-12-09", "active", "phishing, credential-theft",
     "Fake login page imitating a bank (demo)."),
    ("verify-account-demo.example", "domain", "high", "feed: Demo Phishing Domains",
     "2026-12-03", "2026-12-10", "active", "phishing",
     "Fake account-verification page (demo)."),
    ("support-helpdesk-demo.example", "domain", "medium", "feed: Demo Phishing Domains",
     "2026-12-05", "2026-12-08", "active", "phishing, support-scam",
     "Fake support portal (demo)."),
    ("invoice-pay-demo.example", "domain", "medium", "feed: Demo Phishing Domains",
     "2026-12-06", "2026-12-10", "active", "phishing, invoice-fraud",
     "Fake invoice-payment page (demo)."),
    # Extra domains not in any feed
    ("parcel-track-demo.example", "domain", "medium", "manual",
     "2026-12-02", "2026-12-07", "active", "phishing, delivery-scam",
     "Fake parcel-tracking page (demo)."),
    ("old-promo-demo.example", "domain", "low", "manual",
     "2026-10-01", "2026-11-15", "expired", "phishing",
     "Old fake promo page, no longer seen (demo)."),
    # Malicious IPs
    ("203.0.113.45", "ip", "critical", "feed: Demo Malicious IPs",
     "2026-11-28", "2026-12-10", "active", "brute-force, ssh",
     "Repeated SSH brute-force attempts (demo)."),
    ("198.51.100.77", "ip", "high", "feed: Demo Malicious IPs",
     "2026-12-02", "2026-12-09", "active", "scanner, port-scan",
     "Aggressive port scanning (demo)."),
    ("192.0.2.201", "ip", "medium", "feed: Demo Malicious IPs",
     "2026-12-04", "2026-12-07", "active", "scanner",
     "Web vulnerability scanning (demo)."),
    ("203.0.113.99", "ip", "high", "feed: Demo Malicious IPs",
     "2026-12-06", "2026-12-10", "active", "brute-force, rdp",
     "Repeated RDP login attempts (demo)."),
    ("192.0.2.55", "ip", "low", "manual",
     "2026-11-20", "2026-11-25", "false-positive", "scanner",
     "Company's own monitoring probe, wrongly flagged (demo)."),
    # URLs
    ("http://login-secure-demo.example/reset-password", "url", "high", "manual",
     "2026-12-01", "2026-12-09", "active", "phishing, credential-theft",
     "Fake password-reset link (demo)."),
    ("http://parcel-track-demo.example/track?id=demo123", "url", "medium", "manual",
     "2026-12-02", "2026-12-07", "active", "phishing, delivery-scam",
     "Fake parcel-tracking link (demo)."),
    ("https://support-helpdesk-demo.example/download/agent.exe", "url", "critical",
     "manual", "2026-12-05", "2026-12-08", "active", "malware, phishing, support-scam",
     "Fake support-agent download (demo)."),
    ("http://invoice-pay-demo.example/pay/INV-DEMO-4471", "url", "medium", "manual",
     "2026-12-06", "2026-12-10", "active", "phishing, invoice-fraud",
     "Fake invoice-payment link (demo)."),
    # File hashes
    ("a" * 64, "hash", "critical", "feed: Demo Malware Hashes",
     "2026-12-01", "2026-12-10", "active", "malware, ransomware",
     "Fake ransomware dropper hash (demo)."),
    ("b" * 64, "hash", "high", "feed: Demo Malware Hashes",
     "2026-12-03", "2026-12-08", "active", "malware, trojan",
     "Fake trojan installer hash (demo)."),
    ("c" * 40, "hash", "medium", "feed: Demo Malware Hashes",
     "2026-12-05", "2026-12-06", "active", "malware",
     "Fake downloader hash (demo)."),
    ("d" * 32, "hash", "low", "manual",
     "2026-12-04", "2026-12-04", "false-positive", "malware",
     "Hash of a legitimate internal tool, wrongly flagged (demo)."),
    # Emails
    ("billing-fake@invoice-pay-demo.example", "email", "high", "manual",
     "2026-12-06", "2026-12-10", "active", "phishing, invoice-fraud",
     "Sender of fake invoice emails (demo)."),
    ("support@support-helpdesk-demo.example", "email", "medium", "manual",
     "2026-12-05", "2026-12-08", "active", "phishing, support-scam",
     "Sender of fake support emails (demo)."),
    ("noreply@parcel-track-demo.example", "email", "medium", "manual",
     "2026-12-02", "2026-12-07", "active", "phishing, delivery-scam",
     "Sender of fake delivery emails (demo)."),
    # Extra IPs / domains for coverage
    ("198.51.100.200", "ip", "high", "manual",
     "2026-12-07", "2026-12-10", "active", "brute-force, ftp",
     "Repeated FTP login attempts (demo)."),
    ("cdn-update-demo.example", "domain", "high", "manual",
     "2026-12-08", "2026-12-10", "active", "malware, drive-by",
     "Fake software-update domain serving malware (demo)."),
    ("e" * 64, "hash", "critical", "manual",
     "2026-12-09", "2026-12-10", "active", "malware, ransomware",
     "Second fake ransomware hash (demo)."),
]

DEMO_CAMPAIGNS = [
    {
        "name": "Fake Invoice Wave",
        "description": "Demo campaign: fake invoice emails and payment pages "
                       "targeting small shops in Agadir (invented).",
        "sector": "retail",
        "status": "active",
        "match_tags": ["invoice-fraud"],
    },
    {
        "name": "Fake Support Portal",
        "description": "Demo campaign: fake support portals and agent "
                       "downloads targeting IT service clients (invented).",
        "sector": "IT services",
        "status": "active",
        "match_tags": ["support-scam"],
    },
    {
        "name": "Brute-Force Scanners",
        "description": "Demo campaign: brute-force and scanning IPs seen "
                       "against the demo company's servers (invented).",
        "sector": "IT services",
        "status": "monitoring",
        "match_tags": ["brute-force", "scanner"],
    },
]

DEMO_ASSETS = [
    ("203.0.113.45", "ip", "web server (demo)"),
    ("198.51.100.77", "ip", "office router (demo)"),
    ("atlas-demo.example", "domain", "company website (demo)"),
    ("mail.atlas-demo.example", "domain", "mail server (demo)"),
    ("192.0.2.10", "ip", "file server (demo)"),
]

DEMO_LOG = """Dec 10 09:14:02 web-01 sshd[4412]: Failed password for root from 203.0.113.45 port 51234 ssh2
Dec 10 09:14:05 web-01 sshd[4412]: Failed password for root from 203.0.113.45 port 51234 ssh2
Dec 10 09:20:11 web-01 kernel: connection from 198.51.100.77 port 443 dropped
Dec 10 10:02:47 mail-01 postfix: sender billing-fake@invoice-pay-demo.example rejected
Dec 10 10:05:19 proxy-01 squid: GET http://login-secure-demo.example/reset-password from 192.0.2.10
Dec 10 11:31:00 web-01 sshd[5520]: Accepted password for admin from 192.0.2.10 port 40210 ssh2
"""


def load_demo(conn):
    """Seed the database with demo data. Raises ValueError if already loaded."""
    if dbmod.list_iocs(conn):
        raise ValueError("database already has IOCs — demo already loaded")
    ioc_ids = []
    for value, type_, severity, source, first, last, status, tags, desc in DEMO_IOCS:
        ioc_id, problems = iocs.create_ioc(
            conn, value, type_, severity=severity, source=source,
            first_seen=first, last_seen=last, status=status, tags=tags,
            description=desc)
        if ioc_id is None:
            raise ValueError(f"demo IOC failed: {value}: {problems}")
        ioc_ids.append(ioc_id)
    # Register the demo feeds (entries already in the library via DEMO_IOCS)
    for feed in feeds.DEMO_FEEDS:
        dbmod.add_feed(conn, feed["name"], description=feed["description"],
                       is_demo=1)
    # Campaigns, linked by tag
    all_iocs = dbmod.list_iocs(conn)
    for campaign in DEMO_CAMPAIGNS:
        campaign_id, problems = camp.create_campaign(
            conn, campaign["name"], description=campaign["description"],
            sector=campaign["sector"], status=campaign["status"])
        if campaign_id is None:
            raise ValueError(f"demo campaign failed: {problems}")
        wanted = [i["id"] for i in all_iocs
                  if any(t in iocs.parse_tags(i.get("tags") or "")
                         for t in campaign["match_tags"])]
        camp.add_iocs_to_campaign(conn, campaign_id, wanted)
    for value, kind, label in DEMO_ASSETS:
        dbmod.add_asset(conn, value, kind, label=label)
    return len(DEMO_IOCS), len(DEMO_CAMPAIGNS)

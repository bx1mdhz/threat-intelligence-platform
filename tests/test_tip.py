#!/usr/bin/env python3
"""Tests for the Threat Intelligence Platform (pytest)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

import campaigns as camp
import correlation
import db as dbmod
import demo_data
import feeds
import iocs
import report as report_mod


@pytest.fixture()
def conn(tmp_path):
    c = dbmod.get_db(tmp_path / "test.db")
    yield c
    c.close()


@pytest.fixture()
def demo_conn(tmp_path):
    c = dbmod.get_db(tmp_path / "demo.db")
    demo_data.load_demo(c)
    yield c
    c.close()


def _add_ioc(conn, value="203.0.113.45", type_="ip", severity="high",
             tags="brute-force, ssh"):
    ioc_id, problems = iocs.create_ioc(
        conn, value, type_, severity=severity, source="manual",
        first_seen="2026-12-01", last_seen="2026-12-10", tags=tags)
    assert not problems, problems
    return ioc_id


# ---------------------------------------------------------------------------
# IOC validation
# ---------------------------------------------------------------------------

def test_validate_ip_ok():
    assert iocs.validate_ioc("203.0.113.45", "ip") == []
    assert iocs.validate_ioc("2001:db8::1", "ip") == []


def test_validate_ip_bad():
    assert iocs.validate_ioc("999.1.1.1", "ip")
    assert iocs.validate_ioc("not-an-ip", "ip")


def test_validate_domain():
    assert iocs.validate_ioc("login-secure-demo.example", "domain") == []
    assert iocs.validate_ioc("bad domain", "domain")
    assert iocs.validate_ioc("no-tld", "domain")


def test_validate_url():
    assert iocs.validate_ioc("http://login-secure-demo.example/reset", "url") == []
    assert iocs.validate_ioc("login-secure-demo.example/reset", "url") == []
    assert iocs.validate_ioc("http://", "url")


def test_validate_hash():
    assert iocs.validate_ioc("a" * 32, "hash") == []
    assert iocs.validate_ioc("b" * 40, "hash") == []
    assert iocs.validate_ioc("c" * 64, "hash") == []
    assert iocs.validate_ioc("xyz", "hash")
    assert iocs.validate_ioc("a" * 63, "hash")


def test_validate_email():
    assert iocs.validate_ioc("billing-fake@invoice-pay-demo.example", "email") == []
    assert iocs.validate_ioc("not-an-email", "email")
    assert iocs.validate_ioc("a@b", "email")


def test_validate_unknown_type():
    assert iocs.validate_ioc("something", "phone")


def test_normalize_value():
    assert iocs.normalize_value("  LOGIN-SECURE-DEMO.EXAMPLE ", "domain") == "login-secure-demo.example"
    assert iocs.normalize_value("203.0.113.45", "ip") == "203.0.113.45"


def test_parse_tags():
    assert iocs.parse_tags("Phishing,  invoice-fraud ,") == ["phishing", "invoice-fraud"]
    assert iocs.parse_tags("") == []
    assert iocs.tags_to_string("B, a") == "b, a"


def test_severity_rank():
    assert iocs.severity_rank("critical") > iocs.severity_rank("high")
    assert iocs.severity_rank("high") > iocs.severity_rank("medium")
    assert iocs.severity_rank("medium") > iocs.severity_rank("low")


# ---------------------------------------------------------------------------
# DB CRUD
# ---------------------------------------------------------------------------

def test_create_and_get_ioc(conn):
    ioc_id = _add_ioc(conn)
    got = dbmod.get_ioc(conn, ioc_id)
    assert got["value"] == "203.0.113.45"
    assert got["type"] == "ip"
    assert got["severity"] == "high"
    assert got["status"] == "active"


def test_create_duplicate_rejected(conn):
    _add_ioc(conn)
    ioc_id, problems = iocs.create_ioc(conn, "203.0.113.45", "ip")
    assert ioc_id is None
    assert any("duplicate" in p for p in problems)


def test_create_invalid_rejected(conn):
    ioc_id, problems = iocs.create_ioc(conn, "not-an-ip", "ip")
    assert ioc_id is None
    assert problems


def test_list_iocs_filters(conn):
    _add_ioc(conn)
    _add_ioc(conn, "login-secure-demo.example", "domain", severity="critical",
             tags="phishing")
    assert len(dbmod.list_iocs(conn, type_="ip")) == 1
    assert len(dbmod.list_iocs(conn, severity="critical")) == 1
    assert len(dbmod.list_iocs(conn, tag="phishing")) == 1
    assert len(dbmod.list_iocs(conn, status="expired")) == 0


def test_update_and_delete_ioc(conn):
    ioc_id = _add_ioc(conn)
    dbmod.update_ioc(conn, ioc_id, status="false-positive")
    assert dbmod.get_ioc(conn, ioc_id)["status"] == "false-positive"
    dbmod.delete_ioc(conn, ioc_id)
    assert dbmod.get_ioc(conn, ioc_id) is None


def test_validate_status_raises():
    with pytest.raises(ValueError):
        iocs.validate_status("unknown")
    assert iocs.validate_status("expired") == "expired"


def test_tag_counts():
    counts = iocs.tag_counts([
        {"tags": "phishing, invoice-fraud"},
        {"tags": "phishing"},
        {"tags": ""},
    ])
    assert counts == {"phishing": 2, "invoice-fraud": 1}


# ---------------------------------------------------------------------------
# Demo data
# ---------------------------------------------------------------------------

def test_demo_seed_counts(demo_conn):
    assert len(dbmod.list_iocs(demo_conn)) == 25
    assert len(dbmod.list_campaigns(demo_conn)) == 3
    assert len(dbmod.list_feeds(demo_conn)) == 3
    assert len(dbmod.list_assets(demo_conn)) == 5


def test_demo_seed_twice_rejected(demo_conn):
    with pytest.raises(ValueError):
        demo_data.load_demo(demo_conn)


def test_demo_campaign_links(demo_conn):
    campaigns = dbmod.list_campaigns(demo_conn)
    invoice = next(c for c in campaigns if c["name"] == "Fake Invoice Wave")
    members = dbmod.list_campaign_iocs(demo_conn, invoice["id"])
    assert len(members) == 3
    assert all("invoice-fraud" in (m["tags"] or "") for m in members)


def test_demo_log_has_matches(demo_conn):
    matches = correlation.correlate_text(demo_conn, demo_data.DEMO_LOG,
                                         matched_on="demo log")
    values = {m["value"] for m in matches}
    assert "203.0.113.45" in values
    assert "198.51.100.77" in values
    assert "billing-fake@invoice-pay-demo.example" in values
    assert "http://login-secure-demo.example/reset-password" in values


# ---------------------------------------------------------------------------
# Feeds / de-duplication
# ---------------------------------------------------------------------------

def test_feed_import_fresh(conn):
    imported, skipped, errors = feeds.import_feed(conn, "Demo Phishing Domains")
    assert imported == 4
    assert skipped == 0
    assert errors == []
    assert len(dbmod.list_iocs(conn)) == 4


def test_feed_import_dedup(conn):
    feeds.import_feed(conn, "Demo Phishing Domains")
    imported, skipped, errors = feeds.import_feed(conn, "Demo Phishing Domains")
    assert imported == 0
    assert skipped == 4
    assert len(dbmod.list_iocs(conn)) == 4


def test_feed_import_unknown(conn):
    with pytest.raises(ValueError):
        feeds.import_feed(conn, "No Such Feed")


def test_feed_import_after_demo_is_all_dup(demo_conn):
    imported, skipped, errors = feeds.import_feed(demo_conn, "Demo Phishing Domains")
    assert imported == 0
    assert skipped == 4


def test_list_demo_feeds():
    names = [f["name"] for f in feeds.list_demo_feeds()]
    assert names == ["Demo Phishing Domains", "Demo Malicious IPs",
                     "Demo Malware Hashes"]


# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------

def test_correlate_text_match(conn):
    _add_ioc(conn)
    matches = correlation.correlate_text(
        conn, "Failed password for root from 203.0.113.45 port 22")
    assert len(matches) == 1
    assert matches[0]["severity"] == "high"
    assert matches[0]["matched_on"] == "pasted log"


def test_correlate_text_no_match(conn):
    _add_ioc(conn)
    matches = correlation.correlate_text(conn, "normal log line, nothing here")
    assert matches == []


def test_correlate_skips_inactive(conn):
    ioc_id = _add_ioc(conn)
    dbmod.update_ioc(conn, ioc_id, status="expired")
    matches = correlation.correlate_text(conn, "from 203.0.113.45 port 22")
    assert matches == []


def test_correlate_url_matches_domain_in_log(conn):
    _add_ioc(conn, "http://login-secure-demo.example/reset-password", "url",
             severity="critical", tags="phishing")
    matches = correlation.correlate_text(
        conn, "GET http://login-secure-demo.example/reset-password")
    assert len(matches) == 1
    assert matches[0]["value"].startswith("http://")


def test_correlate_assets_match(demo_conn):
    matches = correlation.correlate_assets(demo_conn)
    values = {m["value"] for m in matches}
    assert "203.0.113.45" in values
    assert "198.51.100.77" in values
    # Own clean asset must not match
    assert "atlas-demo.example" not in values


def test_match_summary():
    summary = correlation.match_summary([
        {"severity": "critical"}, {"severity": "high"}, {"severity": "high"},
    ])
    assert summary == {"critical": 1, "high": 2, "medium": 0, "low": 0,
                       "total": 3}


def test_extract_tokens():
    tokens = correlation.extract_tokens(
        "from 203.0.113.45 and user@bad.example visited http://x.example/a")
    assert "203.0.113.45" in tokens
    assert "user@bad.example" in tokens


def test_matches_stored(conn):
    _add_ioc(conn)
    correlation.correlate_text(conn, "from 203.0.113.45")
    stored = dbmod.list_matches(conn)
    assert len(stored) == 1
    assert stored[0]["ioc_value"] == "203.0.113.45"


# ---------------------------------------------------------------------------
# Campaigns
# ---------------------------------------------------------------------------

def test_create_campaign(conn):
    campaign_id, problems = camp.create_campaign(
        conn, "Test Campaign", description="demo", sector="retail")
    assert not problems
    assert dbmod.get_campaign(conn, campaign_id)["name"] == "Test Campaign"


def test_create_campaign_duplicate(conn):
    camp.create_campaign(conn, "Dup")
    campaign_id, problems = camp.create_campaign(conn, "Dup")
    assert campaign_id is None
    assert problems


def test_add_iocs_to_campaign(conn):
    ioc_id = _add_ioc(conn)
    campaign_id, _ = camp.create_campaign(conn, "C1")
    added, skipped = camp.add_iocs_to_campaign(conn, campaign_id, [ioc_id])
    assert added == 1 and skipped == 0
    added, skipped = camp.add_iocs_to_campaign(conn, campaign_id, [ioc_id])
    assert added == 0 and skipped == 1  # already linked
    added, skipped = camp.add_iocs_to_campaign(conn, campaign_id, [9999])
    assert added == 0 and skipped == 1  # missing IOC


def test_campaign_summary(demo_conn):
    campaigns = dbmod.list_campaigns(demo_conn)
    invoice = next(c for c in campaigns if c["name"] == "Fake Invoice Wave")
    summary = camp.campaign_summary(demo_conn, invoice["id"])
    assert summary["total"] == 3
    assert summary["by_severity"]["high"] == 1
    assert summary["by_severity"]["medium"] == 2


def test_campaigns_with_counts(demo_conn):
    rows = camp.list_campaigns_with_counts(demo_conn)
    by_name = {r["name"]: r["ioc_count"] for r in rows}
    assert by_name["Fake Invoice Wave"] == 3
    assert by_name["Fake Support Portal"] == 3
    assert by_name["Brute-Force Scanners"] == 6


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

def test_dashboard_stats(demo_conn):
    stats = report_mod.dashboard_stats(demo_conn)
    assert stats["total_iocs"] == 25
    assert stats["campaigns"] == 3
    assert stats["by_severity"]["critical"] == 4
    assert stats["by_type"]["domain"] == 7
    assert stats["top_tags"][0][0] == "phishing"


def test_report_markdown(demo_conn):
    text = report_mod.render_report_markdown(demo_conn)
    assert "# Threat Intelligence Report" in text
    assert "Total IOCs: **25**" in text
    assert "203.0.113.45" in text
    assert "Fake Invoice Wave" in text
    assert "DEMO data only" in text


def test_report_csv(demo_conn):
    csv_text = report_mod.render_iocs_csv(demo_conn)
    lines = csv_text.strip().splitlines()
    assert lines[0].startswith("id,value,type,severity")
    assert len(lines) == 26  # header + 25 IOCs
    assert "203.0.113.45" in csv_text


def test_matches_csv_empty(conn):
    csv_text = report_mod.render_matches_csv(conn)
    lines = csv_text.strip().splitlines()
    assert len(lines) == 1  # header only


# ---------------------------------------------------------------------------
# Flask smoke tests
# ---------------------------------------------------------------------------

def test_flask_pages(tmp_path, monkeypatch):
    import app as appmod

    monkeypatch.setattr(dbmod, "DB_PATH", tmp_path / "web.db")
    client = appmod.app.test_client()
    for path in ("/", "/iocs", "/feeds", "/campaigns", "/correlate", "/reports"):
        resp = client.get(path)
        assert resp.status_code == 200, path
        assert b"KADIM Mohamed" in resp.data
    resp = client.post("/demo")
    assert resp.status_code == 302
    resp = client.get("/")
    assert b"25" in resp.data or b"Total IOCs" in resp.data


def test_flask_add_ioc_and_correlate(tmp_path, monkeypatch):
    import app as appmod

    monkeypatch.setattr(dbmod, "DB_PATH", tmp_path / "web2.db")
    client = appmod.app.test_client()
    resp = client.post("/iocs/add", data={
        "value": "203.0.113.45", "type": "ip", "severity": "high",
        "source": "manual", "tags": "brute-force"})
    assert resp.status_code == 302
    resp = client.post("/correlate", data={
        "mode": "log", "log_text": "Failed password from 203.0.113.45"})
    assert resp.status_code == 200
    assert b"203.0.113.45" in resp.data
    assert b"1 match" in resp.data

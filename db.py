#!/usr/bin/env python3
"""SQLite store for the Threat Intelligence Platform.

Tables:
    iocs          — indicators of compromise (IP, domain, URL, hash, email)
    feeds         — demo threat feeds (invented data, labelled DEMO)
    campaigns     — named groups of related IOCs
    campaign_iocs — many-to-many link between campaigns and IOCs
    matches       — correlation results (IOC matched against own assets/logs)
    assets        — the user's own assets (IPs, domains, hostnames) to check
"""
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "tip.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    value TEXT NOT NULL,
    type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'medium',
    source TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    tags TEXT,
    description TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(value, type)
);
CREATE TABLE IF NOT EXISTS feeds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    is_demo INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS campaigns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    description TEXT,
    sector TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS campaign_iocs (
    campaign_id INTEGER NOT NULL REFERENCES campaigns(id),
    ioc_id INTEGER NOT NULL REFERENCES iocs(id),
    PRIMARY KEY (campaign_id, ioc_id)
);
CREATE TABLE IF NOT EXISTS matches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_id INTEGER NOT NULL REFERENCES iocs(id),
    matched_text TEXT NOT NULL,
    matched_on TEXT NOT NULL,
    severity TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    value TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    label TEXT,
    created_at TEXT NOT NULL
);
"""


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def _row_to_dict(row):
    return dict(row) if row is not None else None


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ---------------------------------------------------------------------------
# IOCs
# ---------------------------------------------------------------------------

def add_ioc(conn, value, type_, severity="medium", source="", first_seen="",
            last_seen="", status="active", tags="", description="",
            created_at=None):
    created_at = created_at or _now()
    cur = conn.execute(
        """INSERT INTO iocs
           (value, type, severity, source, first_seen, last_seen, status,
            tags, description, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (value, type_, severity, source, first_seen, last_seen, status,
         tags, description, created_at),
    )
    conn.commit()
    return cur.lastrowid


def get_ioc(conn, ioc_id):
    row = conn.execute("SELECT * FROM iocs WHERE id = ?", (ioc_id,)).fetchone()
    return _row_to_dict(row)


def find_ioc(conn, value, type_):
    row = conn.execute(
        "SELECT * FROM iocs WHERE value = ? AND type = ?", (value, type_)).fetchone()
    return _row_to_dict(row)


def list_iocs(conn, type_=None, severity=None, status=None, tag=None):
    query = "SELECT * FROM iocs"
    clauses, params = [], []
    if type_:
        clauses.append("type = ?")
        params.append(type_)
    if severity:
        clauses.append("severity = ?")
        params.append(severity)
    if status:
        clauses.append("status = ?")
        params.append(status)
    if tag:
        clauses.append("tags LIKE ?")
        params.append(f"%{tag}%")
    if clauses:
        query += " WHERE " + " AND ".join(clauses)
    query += " ORDER BY last_seen DESC, id DESC"
    rows = conn.execute(query, params).fetchall()
    return [_row_to_dict(r) for r in rows]


def update_ioc(conn, ioc_id, **fields):
    allowed = {"value", "type", "severity", "source", "first_seen",
               "last_seen", "status", "tags", "description"}
    updates = {k: v for k, v in fields.items() if k in allowed}
    if not updates:
        return
    sets = ", ".join(f"{k} = ?" for k in updates)
    conn.execute(f"UPDATE iocs SET {sets} WHERE id = ?",
                 (*updates.values(), ioc_id))
    conn.commit()


def delete_ioc(conn, ioc_id):
    conn.execute("DELETE FROM campaign_iocs WHERE ioc_id = ?", (ioc_id,))
    conn.execute("DELETE FROM matches WHERE ioc_id = ?", (ioc_id,))
    conn.execute("DELETE FROM iocs WHERE id = ?", (ioc_id,))
    conn.commit()


# ---------------------------------------------------------------------------
# Feeds
# ---------------------------------------------------------------------------

def add_feed(conn, name, description="", is_demo=1, created_at=None):
    created_at = created_at or _now()
    cur = conn.execute(
        "INSERT INTO feeds (name, description, is_demo, created_at)"
        " VALUES (?, ?, ?, ?)",
        (name, description, is_demo, created_at),
    )
    conn.commit()
    return cur.lastrowid


def list_feeds(conn):
    rows = conn.execute("SELECT * FROM feeds ORDER BY name").fetchall()
    return [_row_to_dict(r) for r in rows]


def get_feed(conn, feed_id):
    row = conn.execute("SELECT * FROM feeds WHERE id = ?", (feed_id,)).fetchone()
    return _row_to_dict(row)


def get_feed_by_name(conn, name):
    row = conn.execute("SELECT * FROM feeds WHERE name = ?", (name,)).fetchone()
    return _row_to_dict(row)


# ---------------------------------------------------------------------------
# Campaigns
# ---------------------------------------------------------------------------

def add_campaign(conn, name, description="", sector="", status="active",
                 created_at=None):
    created_at = created_at or _now()
    cur = conn.execute(
        "INSERT INTO campaigns (name, description, sector, status, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (name, description, sector, status, created_at),
    )
    conn.commit()
    return cur.lastrowid


def list_campaigns(conn, status=None):
    query = "SELECT * FROM campaigns"
    params = []
    if status:
        query += " WHERE status = ?"
        params.append(status)
    query += " ORDER BY name"
    rows = conn.execute(query, params).fetchall()
    return [_row_to_dict(r) for r in rows]


def get_campaign(conn, campaign_id):
    row = conn.execute(
        "SELECT * FROM campaigns WHERE id = ?", (campaign_id,)).fetchone()
    return _row_to_dict(row)


def update_campaign(conn, campaign_id, **fields):
    allowed = {"name", "description", "sector", "status"}
    updates = {k: v for k, v in fields.items() if k in allowed}
    if not updates:
        return
    sets = ", ".join(f"{k} = ?" for k in updates)
    conn.execute(f"UPDATE campaigns SET {sets} WHERE id = ?",
                 (*updates.values(), campaign_id))
    conn.commit()


def add_ioc_to_campaign(conn, campaign_id, ioc_id):
    conn.execute(
        "INSERT OR IGNORE INTO campaign_iocs (campaign_id, ioc_id)"
        " VALUES (?, ?)", (campaign_id, ioc_id))
    conn.commit()


def remove_ioc_from_campaign(conn, campaign_id, ioc_id):
    conn.execute(
        "DELETE FROM campaign_iocs WHERE campaign_id = ? AND ioc_id = ?",
        (campaign_id, ioc_id))
    conn.commit()


def list_campaign_iocs(conn, campaign_id):
    rows = conn.execute(
        """SELECT i.* FROM iocs i
           JOIN campaign_iocs ci ON ci.ioc_id = i.id
           WHERE ci.campaign_id = ? ORDER BY i.last_seen DESC""",
        (campaign_id,)).fetchall()
    return [_row_to_dict(r) for r in rows]


def list_ioc_campaigns(conn, ioc_id):
    rows = conn.execute(
        """SELECT c.* FROM campaigns c
           JOIN campaign_iocs ci ON ci.campaign_id = c.id
           WHERE ci.ioc_id = ? ORDER BY c.name""",
        (ioc_id,)).fetchall()
    return [_row_to_dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Matches
# ---------------------------------------------------------------------------

def add_match(conn, ioc_id, matched_text, matched_on, severity,
              created_at=None):
    created_at = created_at or _now()
    cur = conn.execute(
        "INSERT INTO matches (ioc_id, matched_text, matched_on, severity, created_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (ioc_id, matched_text, matched_on, severity, created_at),
    )
    conn.commit()
    return cur.lastrowid


def list_matches(conn, limit=100):
    rows = conn.execute(
        """SELECT m.*, i.value AS ioc_value, i.type AS ioc_type
           FROM matches m JOIN iocs i ON i.id = m.ioc_id
           ORDER BY m.id DESC LIMIT ?""", (limit,)).fetchall()
    return [_row_to_dict(r) for r in rows]


def clear_matches(conn):
    conn.execute("DELETE FROM matches")
    conn.commit()


# ---------------------------------------------------------------------------
# Assets (the user's own)
# ---------------------------------------------------------------------------

def add_asset(conn, value, kind, label="", created_at=None):
    created_at = created_at or _now()
    cur = conn.execute(
        "INSERT INTO assets (value, kind, label, created_at)"
        " VALUES (?, ?, ?, ?)", (value, kind, label, created_at))
    conn.commit()
    return cur.lastrowid


def list_assets(conn):
    rows = conn.execute("SELECT * FROM assets ORDER BY kind, value").fetchall()
    return [_row_to_dict(r) for r in rows]


def delete_asset(conn, asset_id):
    conn.execute("DELETE FROM assets WHERE id = ?", (asset_id,))
    conn.commit()

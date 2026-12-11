#!/usr/bin/env python3
"""IOC validation and CRUD helpers for the Threat Intelligence Platform.

All IOCs handled here are defensive records: indicators a small business
wants to watch for in its OWN logs and assets. No live lookups, no real
threat feeds — demo data only.
"""
import ipaddress
import re
from urllib.parse import urlparse

IOC_TYPES = ("ip", "domain", "url", "hash", "email")
SEVERITIES = ("low", "medium", "high", "critical")
STATUSES = ("active", "expired", "false-positive")

_DOMAIN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,}$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")


def normalize_value(value, type_):
    """Normalise an IOC value for storage and comparison."""
    value = (value or "").strip()
    if type_ in ("domain", "email", "url"):
        value = value.lower()
    if type_ == "url" and value and "://" not in value:
        value = "http://" + value
    return value


def validate_ioc(value, type_):
    """Return a list of validation problems (empty = valid)."""
    problems = []
    value = (value or "").strip()
    if type_ not in IOC_TYPES:
        problems.append(f"unknown IOC type: {type_}")
        return problems
    if not value:
        problems.append("value is empty")
        return problems
    if type_ == "ip":
        try:
            ipaddress.ip_address(value)
        except ValueError:
            problems.append(f"not a valid IP address: {value}")
    elif type_ == "domain":
        if not _DOMAIN_RE.match(value):
            problems.append(f"not a valid domain: {value}")
    elif type_ == "url":
        parsed = urlparse(value if "://" in value else "http://" + value)
        if not parsed.netloc or "." not in parsed.netloc:
            problems.append(f"not a valid URL: {value}")
    elif type_ == "hash":
        if not _HASH_RE.match(value):
            problems.append("hash must be MD5 (32), SHA-1 (40) or SHA-256 (64) hex")
    elif type_ == "email":
        if not _EMAIL_RE.match(value):
            problems.append(f"not a valid email address: {value}")
    return problems


def validate_severity(severity):
    if severity not in SEVERITIES:
        raise ValueError(f"unknown severity: {severity} (use {', '.join(SEVERITIES)})")
    return severity


def validate_status(status):
    if status not in STATUSES:
        raise ValueError(f"unknown status: {status} (use {', '.join(STATUSES)})")
    return status


def parse_tags(tags):
    """Split a comma-separated tag string into a clean list."""
    if not tags:
        return []
    return [t.strip().lower() for t in tags.split(",") if t.strip()]


def tags_to_string(tags):
    if isinstance(tags, str):
        return ", ".join(parse_tags(tags))
    return ", ".join(t.strip().lower() for t in tags if t.strip())


def create_ioc(conn, value, type_, severity="medium", source="manual",
               first_seen="", last_seen="", status="active", tags="",
               description=""):
    """Validate and insert an IOC. Returns (ioc_id, problems)."""
    import db as dbmod

    value = normalize_value(value, type_)
    problems = validate_ioc(value, type_)
    if severity not in SEVERITIES:
        problems.append(f"unknown severity: {severity}")
    if status not in STATUSES:
        problems.append(f"unknown status: {status}")
    if problems:
        return None, problems
    if dbmod.find_ioc(conn, value, type_):
        return None, [f"duplicate IOC already stored: {value} ({type_})"]
    ioc_id = dbmod.add_ioc(conn, value, type_, severity=severity,
                           source=source, first_seen=first_seen,
                           last_seen=last_seen, status=status,
                           tags=tags_to_string(tags),
                           description=description)
    return ioc_id, []


def tag_counts(iocs):
    """Count how often each tag appears across a list of IOC dicts."""
    counts = {}
    for ioc in iocs:
        for tag in parse_tags(ioc.get("tags") or ""):
            counts[tag] = counts.get(tag, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def severity_rank(severity):
    return {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(severity, 0)

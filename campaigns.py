#!/usr/bin/env python3
"""Campaign helpers — group related IOCs into named campaigns."""
import db as dbmod

CAMPAIGN_STATUSES = ("active", "monitoring", "closed")


def create_campaign(conn, name, description="", sector="", status="active"):
    """Create a campaign. Returns (campaign_id, problems)."""
    name = (name or "").strip()
    problems = []
    if not name:
        problems.append("campaign name is empty")
    if status not in CAMPAIGN_STATUSES:
        problems.append(f"unknown status: {status}")
    if problems:
        return None, problems
    if dbmod.get_campaign(conn, _campaign_id_by_name(conn, name) or -1):
        return None, [f"campaign already exists: {name}"]
    campaign_id = dbmod.add_campaign(conn, name, description=description,
                                     sector=sector, status=status)
    return campaign_id, []


def _campaign_id_by_name(conn, name):
    rows = dbmod.list_campaigns(conn)
    for c in rows:
        if c["name"] == name:
            return c["id"]
    return None


def add_iocs_to_campaign(conn, campaign_id, ioc_ids):
    """Link IOCs to a campaign. Returns (added, skipped)."""
    campaign = dbmod.get_campaign(conn, campaign_id)
    if not campaign:
        raise ValueError(f"campaign #{campaign_id} not found")
    added, skipped = 0, 0
    existing = {i["id"] for i in dbmod.list_campaign_iocs(conn, campaign_id)}
    for ioc_id in ioc_ids:
        if dbmod.get_ioc(conn, ioc_id) is None:
            skipped += 1
            continue
        if ioc_id in existing:
            skipped += 1
            continue
        dbmod.add_ioc_to_campaign(conn, campaign_id, ioc_id)
        existing.add(ioc_id)
        added += 1
    return added, skipped


def campaign_summary(conn, campaign_id):
    """Stats for one campaign: IOC count, severity split, top tags."""
    iocs = dbmod.list_campaign_iocs(conn, campaign_id)
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_type = {}
    tags = {}
    for ioc in iocs:
        by_severity[ioc["severity"]] = by_severity.get(ioc["severity"], 0) + 1
        by_type[ioc["type"]] = by_type.get(ioc["type"], 0) + 1
        for tag in (ioc.get("tags") or "").split(","):
            tag = tag.strip()
            if tag:
                tags[tag] = tags.get(tag, 0) + 1
    top_tags = sorted(tags.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
    return {"total": len(iocs), "by_severity": by_severity,
            "by_type": by_type, "top_tags": top_tags}


def list_campaigns_with_counts(conn):
    """All campaigns with their IOC counts attached."""
    result = []
    for c in dbmod.list_campaigns(conn):
        c = dict(c)
        c["ioc_count"] = len(dbmod.list_campaign_iocs(conn, c["id"]))
        result.append(c)
    return result

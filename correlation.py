#!/usr/bin/env python3
"""Correlation — match IOCs against the user's OWN assets and logs.

Defensive only: the user pastes log lines or lists their own asset
IPs/domains, and this module reports which stored IOCs appear in them.
It never looks anything up on the internet and never touches anyone
else's systems.
"""
import re

import db as dbmod
import iocs

# Tokens that look like IPs, domains, URLs, hashes or emails inside log text.
_TOKEN_RE = re.compile(
    r"(?:https?://[^\s\"'<>]+)"
    r"|(?:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"
    r"|(?:\b(?:\d{1,3}\.){3}\d{1,3}\b)"
    r"|(?:\b[0-9a-fA-F]{32,64}\b)"
    r"|(?:\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b)"
)


def extract_tokens(text):
    """Pull candidate IOC-looking tokens out of free text (log lines)."""
    tokens = []
    for match in _TOKEN_RE.finditer(text or ""):
        token = match.group(0).strip(".,;:\"'()[]<>")
        if token:
            tokens.append(token)
    return tokens


def _candidates_for(ioc):
    """All string forms an IOC could appear as inside log text."""
    value = ioc["value"]
    forms = {value, value.lower()}
    if ioc["type"] == "url":
        forms.add(value.replace("http://", "").replace("https://", ""))
        forms.add(value.split("://", 1)[-1].split("/", 1)[0])
    if ioc["type"] == "domain":
        forms.add("http://" + value)
        forms.add("https://" + value)
    if ioc["type"] == "email":
        forms.add(value.split("@", 1)[-1])  # the domain part
    return forms


def correlate_text(conn, text, matched_on="pasted log"):
    """Match stored ACTIVE IOCs against free text.

    Returns a list of match dicts (also stored in the matches table):
    each has ioc_id, value, type, severity, matched_text, matched_on.
    """
    active = [i for i in dbmod.list_iocs(conn) if i["status"] == "active"]
    lowered = (text or "").lower()
    results = []
    for ioc in active:
        hit = None
        for form in _candidates_for(ioc):
            if form and form.lower() in lowered:
                hit = form
                break
        if hit:
            match_id = dbmod.add_match(conn, ioc["id"], hit, matched_on,
                                       ioc["severity"])
            results.append({
                "id": match_id, "ioc_id": ioc["id"], "value": ioc["value"],
                "type": ioc["type"], "severity": ioc["severity"],
                "matched_text": hit, "matched_on": matched_on,
            })
    results.sort(key=lambda m: (-iocs.severity_rank(m["severity"]), m["value"]))
    return results


def correlate_assets(conn, matched_on="asset inventory"):
    """Match stored ACTIVE IOCs against the user's own asset list.

    An asset matches when its value equals an IOC value, or when an
    asset domain/IP appears inside a URL IOC, or vice versa.
    """
    assets = dbmod.list_assets(conn)
    active = [i for i in dbmod.list_iocs(conn) if i["status"] == "active"]
    results = []
    for asset in assets:
        asset_value = (asset["value"] or "").lower()
        for ioc in active:
            hit = None
            for form in _candidates_for(ioc):
                form_l = form.lower()
                if form_l == asset_value:
                    hit = form
                    break
                if ioc["type"] == "url" and asset_value and asset_value in form_l:
                    hit = form
                    break
                if asset["kind"] in ("domain", "ip") and form_l and form_l in asset_value:
                    hit = form
                    break
            if hit:
                match_id = dbmod.add_match(conn, ioc["id"],
                                           f"{asset['value']} ({asset.get('label') or asset['kind']})",
                                           matched_on, ioc["severity"])
                results.append({
                    "id": match_id, "ioc_id": ioc["id"],
                    "value": ioc["value"], "type": ioc["type"],
                    "severity": ioc["severity"],
                    "matched_text": f"{asset['value']} ({asset.get('label') or asset['kind']})",
                    "matched_on": matched_on,
                })
    results.sort(key=lambda m: (-iocs.severity_rank(m["severity"]), m["value"]))
    return results


def match_summary(matches):
    """Count matches by severity."""
    summary = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for m in matches:
        summary[m["severity"]] = summary.get(m["severity"], 0) + 1
    summary["total"] = len(matches)
    return summary

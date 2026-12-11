#!/usr/bin/env python3
"""Threat Intelligence Platform — Flask web UI.

Defensive / legal only. Only correlate IOCs against assets and logs
you own or have written permission to monitor. No live threat feeds,
no real IOC lookups — all data here is invented demo data.
"""
from datetime import date

from flask import Flask, redirect, render_template, request, url_for

import campaigns as camp
import correlation
import db as dbmod
import demo_data
import feeds
import iocs
import report as report_mod

app = Flask(__name__)
app.secret_key = "tip-local-only-change-me"


def _conn():
    return dbmod.get_db()


@app.route("/", methods=["GET"])
def dashboard():
    conn = _conn()
    stats = report_mod.dashboard_stats(conn)
    conn.close()
    return render_template("dashboard.html", stats=stats,
                           today=date.today().isoformat())


@app.route("/demo", methods=["POST"])
def load_demo():
    conn = _conn()
    try:
        demo_data.load_demo(conn)
    except ValueError as exc:
        conn.close()
        return str(exc), 400
    conn.close()
    return redirect(url_for("dashboard"))


@app.route("/iocs", methods=["GET"])
def ioc_list():
    conn = _conn()
    rows = dbmod.list_iocs(conn, type_=request.args.get("type") or None,
                           severity=request.args.get("severity") or None,
                           status=request.args.get("status") or None,
                           tag=request.args.get("tag") or None)
    conn.close()
    return render_template("iocs.html", iocs=rows,
                           type_=request.args.get("type", ""),
                           severity=request.args.get("severity", ""),
                           status=request.args.get("status", ""),
                           tag=request.args.get("tag", ""))


@app.route("/iocs/add", methods=["POST"])
def add_ioc_route():
    conn = _conn()
    ioc_id, problems = iocs.create_ioc(
        conn, request.form.get("value", ""), request.form.get("type", ""),
        severity=request.form.get("severity", "medium"),
        source=request.form.get("source", "manual") or "manual",
        first_seen=request.form.get("first_seen") or date.today().isoformat(),
        last_seen=request.form.get("last_seen") or date.today().isoformat(),
        status=request.form.get("status", "active"),
        tags=request.form.get("tags", ""),
        description=request.form.get("description", ""))
    conn.close()
    if ioc_id is None:
        return "Could not add IOC: " + "; ".join(problems), 400
    return redirect(url_for("ioc_list"))


@app.route("/iocs/<int:ioc_id>", methods=["GET"])
def ioc_detail(ioc_id):
    conn = _conn()
    ioc = dbmod.get_ioc(conn, ioc_id)
    if not ioc:
        conn.close()
        return "IOC not found.", 404
    ioc_campaigns = dbmod.list_ioc_campaigns(conn, ioc_id)
    all_campaigns = dbmod.list_campaigns(conn)
    matches = [m for m in dbmod.list_matches(conn, limit=1000)
               if m["ioc_id"] == ioc_id]
    conn.close()
    return render_template("ioc_detail.html", ioc=ioc,
                           ioc_campaigns=ioc_campaigns,
                           all_campaigns=all_campaigns, matches=matches)


@app.route("/iocs/<int:ioc_id>/status", methods=["POST"])
def set_ioc_status(ioc_id):
    status = request.form.get("status", "")
    try:
        iocs.validate_status(status)
    except ValueError as exc:
        return str(exc), 400
    conn = _conn()
    dbmod.update_ioc(conn, ioc_id, status=status)
    conn.close()
    return redirect(url_for("ioc_detail", ioc_id=ioc_id))


@app.route("/iocs/<int:ioc_id>/delete", methods=["POST"])
def delete_ioc_route(ioc_id):
    conn = _conn()
    dbmod.delete_ioc(conn, ioc_id)
    conn.close()
    return redirect(url_for("ioc_list"))


@app.route("/iocs/<int:ioc_id>/campaign", methods=["POST"])
def link_campaign(ioc_id):
    campaign_id = int(request.form.get("campaign_id", "0"))
    conn = _conn()
    try:
        camp.add_iocs_to_campaign(conn, campaign_id, [ioc_id])
    except ValueError as exc:
        conn.close()
        return str(exc), 400
    conn.close()
    return redirect(url_for("ioc_detail", ioc_id=ioc_id))


@app.route("/feeds", methods=["GET"])
def feed_list():
    conn = _conn()
    imported = {f["name"] for f in dbmod.list_feeds(conn)}
    conn.close()
    return render_template("feeds.html", feeds=feeds.list_demo_feeds(),
                           imported=imported)


@app.route("/feeds/import", methods=["POST"])
def import_feed_route():
    name = request.form.get("name", "")
    conn = _conn()
    try:
        imported, skipped, errors = feeds.import_feed(conn, name)
    except ValueError as exc:
        conn.close()
        return str(exc), 400
    conn.close()
    return redirect(url_for("feed_list"))


@app.route("/campaigns", methods=["GET"])
def campaign_list():
    conn = _conn()
    rows = camp.list_campaigns_with_counts(conn)
    conn.close()
    return render_template("campaigns.html", campaigns=rows)


@app.route("/campaigns/add", methods=["POST"])
def add_campaign_route():
    conn = _conn()
    campaign_id, problems = camp.create_campaign(
        conn, request.form.get("name", ""),
        description=request.form.get("description", ""),
        sector=request.form.get("sector", ""),
        status=request.form.get("status", "active"))
    conn.close()
    if campaign_id is None:
        return "Could not add campaign: " + "; ".join(problems), 400
    return redirect(url_for("campaign_list"))


@app.route("/campaigns/<int:campaign_id>", methods=["GET"])
def campaign_detail(campaign_id):
    conn = _conn()
    campaign = dbmod.get_campaign(conn, campaign_id)
    if not campaign:
        conn.close()
        return "Campaign not found.", 404
    summary = camp.campaign_summary(conn, campaign_id)
    members = dbmod.list_campaign_iocs(conn, campaign_id)
    all_iocs = dbmod.list_iocs(conn)
    conn.close()
    return render_template("campaign_detail.html", campaign=campaign,
                           summary=summary, members=members,
                           all_iocs=all_iocs)


@app.route("/campaigns/<int:campaign_id>/add-ioc", methods=["POST"])
def campaign_add_ioc(campaign_id):
    ioc_id = int(request.form.get("ioc_id", "0"))
    conn = _conn()
    try:
        camp.add_iocs_to_campaign(conn, campaign_id, [ioc_id])
    except ValueError as exc:
        conn.close()
        return str(exc), 400
    conn.close()
    return redirect(url_for("campaign_detail", campaign_id=campaign_id))


@app.route("/campaigns/<int:campaign_id>/remove-ioc", methods=["POST"])
def campaign_remove_ioc(campaign_id):
    ioc_id = int(request.form.get("ioc_id", "0"))
    conn = _conn()
    dbmod.remove_ioc_from_campaign(conn, campaign_id, ioc_id)
    conn.close()
    return redirect(url_for("campaign_detail", campaign_id=campaign_id))


@app.route("/campaigns/<int:campaign_id>/status", methods=["POST"])
def campaign_status(campaign_id):
    status = request.form.get("status", "")
    if status not in camp.CAMPAIGN_STATUSES:
        return f"unknown status: {status}", 400
    conn = _conn()
    dbmod.update_campaign(conn, campaign_id, status=status)
    conn.close()
    return redirect(url_for("campaign_detail", campaign_id=campaign_id))


@app.route("/correlate", methods=["GET", "POST"])
def correlate_page():
    results = None
    summary = None
    source_label = ""
    if request.method == "POST":
        mode = request.form.get("mode", "log")
        conn = _conn()
        if mode == "assets":
            results = correlation.correlate_assets(conn)
            source_label = "own asset inventory"
        else:
            text = request.form.get("log_text", "")
            results = correlation.correlate_text(conn, text, matched_on="pasted log")
            source_label = "pasted log"
        summary = correlation.match_summary(results)
        conn.close()
    conn = _conn()
    assets = dbmod.list_assets(conn)
    recent = dbmod.list_matches(conn, limit=20)
    conn.close()
    return render_template("correlate.html", results=results, summary=summary,
                           source_label=source_label, assets=assets,
                           recent=recent)


@app.route("/assets/add", methods=["POST"])
def add_asset_route():
    value = request.form.get("value", "").strip()
    kind = request.form.get("kind", "ip")
    if value:
        conn = _conn()
        try:
            dbmod.add_asset(conn, value, kind,
                            label=request.form.get("label", "").strip())
        except Exception:
            pass
        conn.close()
    return redirect(url_for("correlate_page"))


@app.route("/assets/<int:asset_id>/delete", methods=["POST"])
def delete_asset_route(asset_id):
    conn = _conn()
    dbmod.delete_asset(conn, asset_id)
    conn.close()
    return redirect(url_for("correlate_page"))


@app.route("/reports", methods=["GET"])
def reports_page():
    conn = _conn()
    stats = report_mod.dashboard_stats(conn)
    conn.close()
    fmt = request.args.get("format", "html")
    if fmt == "md":
        conn = _conn()
        text = report_mod.render_report_markdown(conn)
        conn.close()
        return text, 200, {
            "Content-Type": "text/markdown; charset=utf-8",
            "Content-Disposition": "attachment; filename=tip-report.md",
        }
    if fmt == "csv":
        conn = _conn()
        text = report_mod.render_iocs_csv(conn)
        conn.close()
        return text, 200, {
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": "attachment; filename=tip-iocs.csv",
        }
    if fmt == "matches-csv":
        conn = _conn()
        text = report_mod.render_matches_csv(conn)
        conn.close()
        return text, 200, {
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": "attachment; filename=tip-matches.csv",
        }
    return render_template("reports.html", stats=stats)


if __name__ == "__main__":
    print("Threat Intelligence Platform — http://127.0.0.1:3131")
    print("Defensive use only: only use with assets and logs you own or have permission to monitor.")
    app.run(host="127.0.0.1", port=3131, debug=False)

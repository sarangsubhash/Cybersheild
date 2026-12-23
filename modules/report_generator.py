"""Module 7: Security Report Generation & CSV Export."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from typing import Any

from database import get_connection, rows_to_dicts


REPORT_TYPES = {
    "executive": {
        "title": "Executive Security Summary",
        "description": "Combined overview of threats, failed logins, log severity, network scans, and website grades.",
    },
    "logins": {
        "title": "Login Activity Report",
        "description": "All recorded successful and failed authentication attempts with IP and source metadata.",
    },
    "logs": {
        "title": "Security Log Analysis Report",
        "description": "Parsed security log entries including severity levels, event types, and offending IPs.",
    },
    "threats": {
        "title": "Suspicious Activity & Alerts Report",
        "description": "Rule-triggered security alerts with risk classification (Low, Medium, High) and remediation guidance.",
    },
    "network": {
        "title": "Network Security Scan Report",
        "description": "Authorized host scans, open ports, detected services, and exposure risk levels.",
    },
    "website": {
        "title": "Website Security Check Report",
        "description": "HTTPS enforcement, HTTP status codes, missing security headers, and computed grades.",
    },
}


def generate_csv_report(report_type: str) -> tuple[str, str]:
    """Build a CSV string and suggested filename for the selected report type."""
    timestamp_tag = datetime.now().strftime("%Y%m%d_%H%M%S")
    output = io.StringIO()
    writer = csv.writer(output)
    conn = get_connection()
    try:
        if report_type == "logins":
            writer.writerow(["ID", "Timestamp", "Username", "IP Address", "Status", "Source", "Notes", "User Agent"])
            rows = conn.execute("SELECT * FROM login_events ORDER BY timestamp DESC").fetchall()
            for r in rows:
                writer.writerow([r["id"], r["timestamp"], r["username"], r["ip_address"], r["status"], r["source"], r["notes"], r["user_agent"]])
        elif report_type == "logs":
            writer.writerow(["ID", "Timestamp", "Source", "IP Address", "Username", "Event Type", "Status Code", "Severity", "Message", "Batch ID"])
            rows = conn.execute("SELECT * FROM security_logs ORDER BY timestamp DESC").fetchall()
            for r in rows:
                writer.writerow([r["id"], r["timestamp"], r["source"], r["ip_address"], r["username"], r["event_type"], r["status_code"], r["severity"], r["message"], r["batch_id"]])
        elif report_type == "threats":
            writer.writerow(["ID", "Rule Code", "Rule Name", "Category", "Target/IP", "Risk Level", "Status", "Description", "Recommendation", "Created At", "Updated At"])
            rows = conn.execute("SELECT * FROM threat_alerts ORDER BY risk_level, updated_at DESC").fetchall()
            for r in rows:
                writer.writerow([r["id"], r["rule_code"], r["rule_name"], r["category"], r["ip_or_target"], r["risk_level"], r["status"], r["description"], r["recommendation"], r["created_at"], r["updated_at"]])
        elif report_type == "network":
            writer.writerow(["ID", "Timestamp", "Target Host", "Resolved IP", "Host Status", "Open Ports", "Risk Level", "Duration (ms)", "Scanned By"])
            rows = conn.execute("SELECT * FROM network_scans ORDER BY timestamp DESC").fetchall()
            for r in rows:
                ports = json.loads(r["open_ports_json"] or "[]")
                ports_str = "; ".join(f"{p['port']}/{p.get('service', 'TCP')} ({p.get('risk', 'Low')})" for p in ports)
                writer.writerow([r["id"], r["timestamp"], r["target_host"], r["resolved_ip"], r["host_status"], ports_str, r["risk_level"], r["scan_duration_ms"], r["scanned_by"]])
        elif report_type == "website":
            writer.writerow(["ID", "Timestamp", "Target URL", "Status Code", "HTTPS", "Response Time (ms)", "Score", "Grade", "Risk Level", "Missing Headers", "Server Header"])
            rows = conn.execute("SELECT * FROM website_checks ORDER BY timestamp DESC").fetchall()
            for r in rows:
                missing = ", ".join(json.loads(r["missing_headers_json"] or "[]"))
                writer.writerow([r["id"], r["timestamp"], r["target_url"], r["status_code"], "Yes" if r["is_https"] else "No", r["response_time_ms"], r["score"], r["grade"], r["risk_level"], missing, r["server_header"]])
        else:
            # Combined Executive Summary CSV
            writer.writerow(["Section", "Metric / Target", "Status / Risk", "Details", "Timestamp"])
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            logins = conn.execute("SELECT COUNT(*) c, SUM(CASE WHEN status='FAILED' THEN 1 ELSE 0 END) f FROM login_events").fetchone()
            writer.writerow(["Logins", "Total / Failed", "Summary", f"{logins['c']} total, {logins['f'] or 0} failed", now])
            logs = conn.execute("SELECT COUNT(*) c, SUM(CASE WHEN severity='HIGH' THEN 1 ELSE 0 END) h FROM security_logs").fetchone()
            writer.writerow(["Security Logs", "Total / High Severity", "Summary", f"{logs['c']} total, {logs['h'] or 0} high severity", now])
            for a in conn.execute("SELECT * FROM threat_alerts ORDER BY risk_level, updated_at DESC").fetchall():
                writer.writerow(["Threat Alert", a["ip_or_target"], f"{a['risk_level']} ({a['status']})", f"{a['rule_name']}: {a['description']}", a["updated_at"]])
            for s in conn.execute("SELECT * FROM network_scans ORDER BY timestamp DESC LIMIT 10").fetchall():
                ports = json.loads(s["open_ports_json"] or "[]")
                writer.writerow(["Network Scan", s["target_host"], s["risk_level"], f"{len(ports)} open ports on {s['resolved_ip']}", s["timestamp"]])
            for w in conn.execute("SELECT * FROM website_checks ORDER BY timestamp DESC LIMIT 10").fetchall():
                writer.writerow(["Website Check", w["target_url"], w["risk_level"], f"Score {w['score']}/100 (Grade {w['grade']}), HTTPS={'Yes' if w['is_https'] else 'No'}", w["timestamp"]])
    finally:
        conn.close()

    filename = f"cybershield_{report_type}_{timestamp_tag}.csv"
    return output.getvalue(), filename


def get_executive_report_data() -> dict[str, Any]:
    """Assemble full snapshot data for the reports page and printable report view."""
    conn = get_connection()
    try:
        login_stats = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN status='SUCCESS' THEN 1 ELSE 0 END) AS success_count,
                SUM(CASE WHEN status='FAILED' THEN 1 ELSE 0 END) AS failed_count
            FROM login_events
            """
        ).fetchone()
        log_stats = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN severity='HIGH' THEN 1 ELSE 0 END) AS high_count,
                SUM(CASE WHEN severity='MEDIUM' THEN 1 ELSE 0 END) AS medium_count
            FROM security_logs
            """
        ).fetchone()
        alerts = rows_to_dicts(
            conn.execute(
                """
                SELECT * FROM threat_alerts
                ORDER BY CASE risk_level WHEN 'High' THEN 0 WHEN 'Medium' THEN 1 ELSE 2 END, updated_at DESC
                LIMIT 25
                """
            ).fetchall()
        )
        scans = rows_to_dicts(conn.execute("SELECT * FROM network_scans ORDER BY timestamp DESC LIMIT 10").fetchall())
        for s in scans:
            s["open_ports"] = json.loads(s.get("open_ports_json") or "[]")

        checks = rows_to_dicts(conn.execute("SELECT * FROM website_checks ORDER BY timestamp DESC LIMIT 10").fetchall())
        for c in checks:
            c["missing_headers"] = json.loads(c.get("missing_headers_json") or "[]")

        top_ips = rows_to_dicts(
            conn.execute(
                """
                SELECT ip_address, COUNT(*) AS failed_attempts, MAX(timestamp) AS last_seen
                FROM login_events
                WHERE status = 'FAILED'
                GROUP BY ip_address
                ORDER BY failed_attempts DESC
                LIMIT 6
                """
            ).fetchall()
        )

        high_alerts = sum(1 for a in alerts if a["risk_level"] == "High" and a["status"] != "Resolved")
        med_alerts = sum(1 for a in alerts if a["risk_level"] == "Medium" and a["status"] != "Resolved")
        low_alerts = sum(1 for a in alerts if a["risk_level"] == "Low" and a["status"] != "Resolved")
        posture_score = max(15, 100 - (high_alerts * 15) - (med_alerts * 8) - (low_alerts * 3))

        return {
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "posture_score": posture_score,
            "login_stats": {k: int(login_stats[k] or 0) for k in login_stats.keys()},
            "log_stats": {k: int(log_stats[k] or 0) for k in log_stats.keys()},
            "alert_counts": {"high": high_alerts, "medium": med_alerts, "low": low_alerts, "total": len(alerts)},
            "alerts": alerts,
            "scans": scans,
            "checks": checks,
            "top_ips": top_ips,
            "counts": {
                "logins": int(conn.execute("SELECT COUNT(*) FROM login_events").fetchone()[0]),
                "logs": int(conn.execute("SELECT COUNT(*) FROM security_logs").fetchone()[0]),
                "threats": int(conn.execute("SELECT COUNT(*) FROM threat_alerts").fetchone()[0]),
                "network": int(conn.execute("SELECT COUNT(*) FROM network_scans").fetchone()[0]),
                "website": int(conn.execute("SELECT COUNT(*) FROM website_checks").fetchone()[0]),
            },
        }
    finally:
        conn.close()

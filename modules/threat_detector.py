"""Module 6: Rule-Based Suspicious Activity Detection Engine."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from config import HIGH_RISK_PORTS
from database import get_connection, rows_to_dicts


def _upsert_alert(
    conn,
    *,
    rule_code: str,
    rule_name: str,
    category: str,
    source_ref: str,
    ip_or_target: str,
    risk_level: str,
    description: str,
    recommendation: str,
    dedupe_key: str,
) -> bool:
    """Insert a new alert if not already recorded; update description if still open."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    existing = conn.execute(
        "SELECT id, status FROM threat_alerts WHERE dedupe_key = ?", (dedupe_key,)
    ).fetchone()
    if existing:
        if existing["status"] == "Open":
            conn.execute(
                """
                UPDATE threat_alerts
                SET description = ?, risk_level = ?, updated_at = ?
                WHERE id = ?
                """,
                (description, risk_level, now, existing["id"]),
            )
        return False
    conn.execute(
        """
        INSERT INTO threat_alerts
        (rule_code, rule_name, category, source_ref, ip_or_target, risk_level,
         description, recommendation, status, dedupe_key, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?, ?, ?)
        """,
        (
            rule_code,
            rule_name,
            category,
            source_ref,
            ip_or_target,
            risk_level,
            description,
            recommendation,
            dedupe_key,
            now,
            now,
        ),
    )
    return True


def run_detection_engine() -> dict[str, int]:
    """Evaluate all enabled rules across logins, logs, network scans, and website checks."""
    conn = get_connection()
    new_alerts = 0
    evaluated_rules = 0
    try:
        rules_rows = conn.execute(
            "SELECT * FROM detection_rules WHERE enabled = 1"
        ).fetchall()
        rules = {r["rule_code"]: dict(r) for r in rules_rows}

        # 1. Repeated Failed Logins (Brute Force by IP)
        if rule := rules.get("BRUTE_FORCE_IP"):
            evaluated_rules += 1
            rows = conn.execute(
                """
                SELECT ip_address, COUNT(*) AS cnt, MAX(timestamp) AS last_ts
                FROM login_events
                WHERE status = 'FAILED'
                GROUP BY ip_address
                HAVING cnt >= ?
                """,
                (rule["threshold"],),
            ).fetchall()
            for r in rows:
                if _upsert_alert(
                    conn,
                    rule_code=rule["rule_code"],
                    rule_name=rule["name"],
                    category="LOGIN",
                    source_ref="login_events",
                    ip_or_target=r["ip_address"],
                    risk_level=rule["risk_level"],
                    description=f"IP {r['ip_address']} recorded {r['cnt']} failed login attempts (latest: {r['last_ts']}).",
                    recommendation="Block or rate-limit this IP and review authentication logs for unauthorized access.",
                    dedupe_key=f"BRUTE_FORCE_IP:{r['ip_address']}",
                ):
                    new_alerts += 1

        # 2. Targeted Username Account Risk
        if rule := rules.get("USER_TARGETING"):
            evaluated_rules += 1
            rows = conn.execute(
                """
                SELECT username, COUNT(*) AS cnt, COUNT(DISTINCT ip_address) AS ips
                FROM login_events
                WHERE status = 'FAILED'
                GROUP BY username
                HAVING cnt >= ?
                """,
                (rule["threshold"],),
            ).fetchall()
            for r in rows:
                if _upsert_alert(
                    conn,
                    rule_code=rule["rule_code"],
                    rule_name=rule["name"],
                    category="LOGIN",
                    source_ref="login_events",
                    ip_or_target=r["username"],
                    risk_level=rule["risk_level"],
                    description=f"Account '{r['username']}' suffered {r['cnt']} failed login attempts across {r['ips']} IP(s).",
                    recommendation="Enforce MFA, temporary account lockout, and verify the user's password hygiene.",
                    dedupe_key=f"USER_TARGETING:{r['username']}",
                ):
                    new_alerts += 1

        # 3. Credential Stuffing / Multi-Account Spraying
        if rule := rules.get("CREDENTIAL_STUFFING"):
            evaluated_rules += 1
            rows = conn.execute(
                """
                SELECT ip_address, COUNT(DISTINCT username) AS users, COUNT(*) AS cnt
                FROM login_events
                WHERE status = 'FAILED'
                GROUP BY ip_address
                HAVING users >= ?
                """,
                (rule["threshold"],),
            ).fetchall()
            for r in rows:
                if _upsert_alert(
                    conn,
                    rule_code=rule["rule_code"],
                    rule_name=rule["name"],
                    category="LOGIN",
                    source_ref="login_events",
                    ip_or_target=r["ip_address"],
                    risk_level=rule["risk_level"],
                    description=f"IP {r['ip_address']} attempted {r['users']} distinct usernames ({r['cnt']} total failures).",
                    recommendation="Deploy IP throttling / WAF challenges and audit exposed usernames.",
                    dedupe_key=f"CREDENTIAL_STUFFING:{r['ip_address']}",
                ):
                    new_alerts += 1

        # 4. Off-Hours Successful Login
        if rule := rules.get("ODD_HOUR_LOGIN"):
            evaluated_rules += 1
            cutoff_hour = max(1, min(12, int(rule["threshold"])))
            rows = conn.execute(
                """
                SELECT id, username, ip_address, timestamp
                FROM login_events
                WHERE status = 'SUCCESS'
                  AND CAST(strftime('%H', timestamp) AS INTEGER) < ?
                """,
                (cutoff_hour,),
            ).fetchall()
            for r in rows:
                day_key = str(r["timestamp"])[:10]
                if _upsert_alert(
                    conn,
                    rule_code=rule["rule_code"],
                    rule_name=rule["name"],
                    category="LOGIN",
                    source_ref=f"login_events#{r['id']}",
                    ip_or_target=f"{r['username']} ({r['ip_address']})",
                    risk_level=rule["risk_level"],
                    description=f"Successful off-hours login by '{r['username']}' from {r['ip_address']} at {r['timestamp']}.",
                    recommendation="Confirm this login corresponds to scheduled maintenance or authorized remote work.",
                    dedupe_key=f"ODD_HOUR_LOGIN:{r['username']}:{day_key}",
                ):
                    new_alerts += 1

        # 5. Suspicious Security Log Bursts
        if rule := rules.get("LOG_ERROR_BURST"):
            evaluated_rules += 1
            rows = conn.execute(
                """
                SELECT ip_address, COUNT(*) AS cnt, GROUP_CONCAT(DISTINCT event_type) AS events
                FROM security_logs
                WHERE severity IN ('HIGH', 'MEDIUM') AND ip_address != ''
                GROUP BY ip_address
                HAVING cnt >= ?
                """,
                (rule["threshold"],),
            ).fetchall()
            for r in rows:
                if _upsert_alert(
                    conn,
                    rule_code=rule["rule_code"],
                    rule_name=rule["name"],
                    category="LOG",
                    source_ref="security_logs",
                    ip_or_target=r["ip_address"],
                    risk_level=rule["risk_level"],
                    description=f"IP {r['ip_address']} triggered {r['cnt']} Medium/High security log events ({r['events']}).",
                    recommendation="Correlate firewall rules and investigate payloads originating from this IP.",
                    dedupe_key=f"LOG_ERROR_BURST:{r['ip_address']}",
                ):
                    new_alerts += 1

        # 6. High-Risk Open Ports
        if rule := rules.get("RISKY_OPEN_PORTS"):
            evaluated_rules += 1
            scans = conn.execute("SELECT * FROM network_scans").fetchall()
            for s in scans:
                try:
                    open_ports = json.loads(s["open_ports_json"] or "[]")
                except json.JSONDecodeError:
                    open_ports = []
                risky = [p for p in open_ports if p.get("port") in HIGH_RISK_PORTS]
                if len(risky) >= rule["threshold"]:
                    port_list = ", ".join(f"{p['port']}/{p.get('service', 'TCP')}" for p in risky)
                    if _upsert_alert(
                        conn,
                        rule_code=rule["rule_code"],
                        rule_name=rule["name"],
                        category="NETWORK",
                        source_ref=f"network_scans#{s['id']}",
                        ip_or_target=s["target_host"],
                        risk_level=rule["risk_level"],
                        description=f"Host {s['target_host']} ({s['resolved_ip']}) exposes high-risk port(s): {port_list}.",
                        recommendation="Close unnecessary services or restrict access using firewall/VPN allowlists.",
                        dedupe_key=f"RISKY_OPEN_PORTS:{s['target_host']}",
                    ):
                        new_alerts += 1

        # 7. Wide Attack Surface
        if rule := rules.get("MANY_OPEN_PORTS"):
            evaluated_rules += 1
            scans = conn.execute("SELECT * FROM network_scans").fetchall()
            for s in scans:
                try:
                    open_ports = json.loads(s["open_ports_json"] or "[]")
                except json.JSONDecodeError:
                    open_ports = []
                if len(open_ports) >= rule["threshold"]:
                    if _upsert_alert(
                        conn,
                        rule_code=rule["rule_code"],
                        rule_name=rule["name"],
                        category="NETWORK",
                        source_ref=f"network_scans#{s['id']}",
                        ip_or_target=s["target_host"],
                        risk_level=rule["risk_level"],
                        description=f"Host {s['target_host']} has {len(open_ports)} open TCP ports detected.",
                        recommendation="Apply least-privilege networking and disable unused listening services.",
                        dedupe_key=f"MANY_OPEN_PORTS:{s['target_host']}",
                    ):
                        new_alerts += 1

        # 8. Insecure HTTP Website
        if rule := rules.get("WEB_INSECURE_HTTP"):
            evaluated_rules += 1
            checks = conn.execute(
                "SELECT * FROM website_checks WHERE is_https = 0 AND error_message = ''"
            ).fetchall()
            for c in checks:
                if _upsert_alert(
                    conn,
                    rule_code=rule["rule_code"],
                    rule_name=rule["name"],
                    category="WEBSITE",
                    source_ref=f"website_checks#{c['id']}",
                    ip_or_target=c["target_url"],
                    risk_level=rule["risk_level"],
                    description=f"Website {c['target_url']} responds over unencrypted HTTP (status {c['status_code']}).",
                    recommendation="Enable TLS/HTTPS with a valid certificate and redirect HTTP traffic to HTTPS.",
                    dedupe_key=f"WEB_INSECURE_HTTP:{c['target_url']}",
                ):
                    new_alerts += 1

        # 9. Low Security Header Score
        if rule := rules.get("WEB_LOW_HEADER_SCORE"):
            evaluated_rules += 1
            checks = conn.execute(
                "SELECT * FROM website_checks WHERE score < ? AND error_message = ''",
                (rule["threshold"],),
            ).fetchall()
            for c in checks:
                try:
                    missing = json.loads(c["missing_headers_json"] or "[]")
                except json.JSONDecodeError:
                    missing = []
                if _upsert_alert(
                    conn,
                    rule_code=rule["rule_code"],
                    rule_name=rule["name"],
                    category="WEBSITE",
                    source_ref=f"website_checks#{c['id']}",
                    ip_or_target=c["target_url"],
                    risk_level=rule["risk_level"],
                    description=f"{c['target_url']} scored {c['score']}/100 (Grade {c['grade']}). Missing {len(missing)} security headers.",
                    recommendation="Add HSTS, Content-Security-Policy, X-Content-Type-Options, and X-Frame-Options headers.",
                    dedupe_key=f"WEB_LOW_HEADER_SCORE:{c['target_url']}",
                ):
                    new_alerts += 1

        conn.commit()
    finally:
        conn.close()

    return {"new_alerts": new_alerts, "evaluated_rules": evaluated_rules}


def get_alerts(
    risk_filter: str = "",
    status_filter: str = "",
    category_filter: str = "",
) -> list[dict[str, Any]]:
    clauses = []
    params: list[Any] = []
    if risk_filter in {"Low", "Medium", "High"}:
        clauses.append("risk_level = ?")
        params.append(risk_filter)
    if status_filter in {"Open", "Investigating", "Resolved"}:
        clauses.append("status = ?")
        params.append(status_filter)
    if category_filter in {"LOGIN", "LOG", "NETWORK", "WEBSITE"}:
        clauses.append("category = ?")
        params.append(category_filter)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    conn = get_connection()
    try:
        rows = conn.execute(
            f"""
            SELECT * FROM threat_alerts
            {where_sql}
            ORDER BY
                CASE status WHEN 'Open' THEN 0 WHEN 'Investigating' THEN 1 ELSE 2 END,
                CASE risk_level WHEN 'High' THEN 0 WHEN 'Medium' THEN 1 ELSE 2 END,
                updated_at DESC
            """,
            params,
        ).fetchall()
        return rows_to_dicts(rows)
    finally:
        conn.close()


def get_threat_summary() -> dict[str, int]:
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN status != 'Resolved' THEN 1 ELSE 0 END) AS active_count,
                SUM(CASE WHEN risk_level = 'High' AND status != 'Resolved' THEN 1 ELSE 0 END) AS high_active,
                SUM(CASE WHEN risk_level = 'Medium' AND status != 'Resolved' THEN 1 ELSE 0 END) AS medium_active,
                SUM(CASE WHEN risk_level = 'Low' AND status != 'Resolved' THEN 1 ELSE 0 END) AS low_active,
                SUM(CASE WHEN risk_level = 'High' THEN 1 ELSE 0 END) AS high_total,
                SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END) AS medium_total,
                SUM(CASE WHEN risk_level = 'Low' THEN 1 ELSE 0 END) AS low_total,
                SUM(CASE WHEN status = 'Resolved' THEN 1 ELSE 0 END) AS resolved_count
            FROM threat_alerts
            """
        ).fetchone()
        return {k: int(row[k] or 0) for k in row.keys()}
    finally:
        conn.close()


def update_alert_status(alert_id: int, new_status: str) -> bool:
    if new_status not in {"Open", "Investigating", "Resolved"}:
        return False
    conn = get_connection()
    try:
        cur = conn.execute(
            "UPDATE threat_alerts SET status = ?, updated_at = ? WHERE id = ?",
            (new_status, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), int(alert_id)),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def get_rules() -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        rows = conn.execute("SELECT * FROM detection_rules ORDER BY category, id").fetchall()
        return rows_to_dicts(rows)
    finally:
        conn.close()


def update_rule(rule_id: int, threshold: int, risk_level: str, enabled: int) -> bool:
    if risk_level not in {"Low", "Medium", "High"}:
        return False
    threshold = max(1, min(1000, int(threshold)))
    enabled = 1 if enabled else 0
    conn = get_connection()
    try:
        cur = conn.execute(
            "UPDATE detection_rules SET threshold = ?, risk_level = ?, enabled = ? WHERE id = ?",
            (threshold, risk_level, enabled, int(rule_id)),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()

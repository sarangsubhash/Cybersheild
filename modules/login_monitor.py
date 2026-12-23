"""Module 2: Login Activity Monitoring."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from database import get_connection, rows_to_dicts


def record_login_event(
    username: str,
    ip_address: str,
    status: str,
    user_agent: str = "",
    source: str = "live",
    notes: str = "",
) -> int:
    """Persist a successful or failed login event into SQLite."""
    clean_status = "SUCCESS" if status.upper() == "SUCCESS" else "FAILED"
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_connection()
    try:
        cur = conn.execute(
            """
            INSERT INTO login_events (username, ip_address, status, user_agent, source, notes, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                (username or "unknown").strip()[:100],
                (ip_address or "0.0.0.0").strip()[:64],
                clean_status,
                (user_agent or "").strip()[:255],
                (source or "live").strip()[:32],
                (notes or "").strip()[:255],
                ts,
            ),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def get_login_events(
    status_filter: str = "",
    search_query: str = "",
    ip_filter: str = "",
    limit: int = 200,
) -> list[dict[str, Any]]:
    """Retrieve filtered login events ordered newest first."""
    clauses = []
    params: list[Any] = []

    if status_filter in {"SUCCESS", "FAILED"}:
        clauses.append("status = ?")
        params.append(status_filter)

    if ip_filter:
        clauses.append("ip_address = ?")
        params.append(ip_filter.strip())

    if search_query:
        like = f"%{search_query.strip()}%"
        clauses.append("(username LIKE ? OR ip_address LIKE ? OR notes LIKE ? OR source LIKE ?)")
        params.extend([like, like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(int(limit))

    conn = get_connection()
    try:
        rows = conn.execute(
            f"SELECT * FROM login_events {where_sql} ORDER BY timestamp DESC, id DESC LIMIT ?",
            params,
        ).fetchall()
        return rows_to_dicts(rows)
    finally:
        conn.close()


def get_login_summary() -> dict[str, Any]:
    """Compute aggregate login statistics and suspicious IP breakdown."""
    conn = get_connection()
    try:
        totals = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN status = 'SUCCESS' THEN 1 ELSE 0 END) AS success_count,
                SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) AS failed_count,
                COUNT(DISTINCT ip_address) AS unique_ips,
                COUNT(DISTINCT username) AS unique_users
            FROM login_events
            """
        ).fetchone()

        ip_rows = conn.execute(
            """
            SELECT
                ip_address,
                COUNT(*) AS total_attempts,
                SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) AS failed_attempts,
                SUM(CASE WHEN status = 'SUCCESS' THEN 1 ELSE 0 END) AS success_attempts,
                COUNT(DISTINCT CASE WHEN status = 'FAILED' THEN username END) AS distinct_failed_users,
                MAX(timestamp) AS last_seen
            FROM login_events
            GROUP BY ip_address
            ORDER BY failed_attempts DESC, total_attempts DESC
            LIMIT 12
            """
        ).fetchall()

        user_rows = conn.execute(
            """
            SELECT
                username,
                COUNT(*) AS total_attempts,
                SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) AS failed_attempts,
                MAX(timestamp) AS last_seen
            FROM login_events
            GROUP BY username
            ORDER BY failed_attempts DESC, total_attempts DESC
            LIMIT 8
            """
        ).fetchall()

        total = totals["total"] or 0
        success_count = totals["success_count"] or 0
        failed_count = totals["failed_count"] or 0
        fail_rate = round((failed_count / total) * 100, 1) if total > 0 else 0.0

        ip_summary = []
        for r in ip_rows:
            item = dict(r)
            fails = item["failed_attempts"] or 0
            distinct_users = item["distinct_failed_users"] or 0
            if fails >= 5 or distinct_users >= 3:
                item["risk"] = "High"
            elif fails >= 3:
                item["risk"] = "Medium"
            else:
                item["risk"] = "Low"
            ip_summary.append(item)

        return {
            "total": total,
            "success_count": success_count,
            "failed_count": failed_count,
            "fail_rate": fail_rate,
            "unique_ips": totals["unique_ips"] or 0,
            "unique_users": totals["unique_users"] or 0,
            "ip_summary": ip_summary,
            "user_summary": rows_to_dicts(user_rows),
        }
    finally:
        conn.close()

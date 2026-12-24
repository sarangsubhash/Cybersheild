"""SQLite database schema, helpers, and educational demo seed data."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta
from typing import Any

from werkzeug.security import generate_password_hash

from config import DB_PATH, DEFAULT_DETECTION_RULES


def get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    """Create all CyberShield tables and seed defaults if empty."""
    conn = get_connection()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'admin',
                full_name TEXT NOT NULL DEFAULT 'Administrator',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS login_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('SUCCESS', 'FAILED')),
                user_agent TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT 'live',
                notes TEXT NOT NULL DEFAULT '',
                timestamp TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_login_ip ON login_events(ip_address);
            CREATE INDEX IF NOT EXISTS idx_login_status ON login_events(status);
            CREATE INDEX IF NOT EXISTS idx_login_ts ON login_events(timestamp);

            CREATE TABLE IF NOT EXISTS security_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT 'system',
                ip_address TEXT NOT NULL DEFAULT '',
                username TEXT NOT NULL DEFAULT '',
                event_type TEXT NOT NULL DEFAULT 'INFO',
                status_code INTEGER,
                severity TEXT NOT NULL DEFAULT 'INFO',
                message TEXT NOT NULL DEFAULT '',
                batch_id TEXT NOT NULL DEFAULT 'default'
            );

            CREATE INDEX IF NOT EXISTS idx_logs_ip ON security_logs(ip_address);
            CREATE INDEX IF NOT EXISTS idx_logs_sev ON security_logs(severity);
            CREATE INDEX IF NOT EXISTS idx_logs_ts ON security_logs(timestamp);

            CREATE TABLE IF NOT EXISTS network_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_host TEXT NOT NULL,
                resolved_ip TEXT NOT NULL DEFAULT '',
                ports_scanned TEXT NOT NULL DEFAULT '',
                open_ports_json TEXT NOT NULL DEFAULT '[]',
                host_status TEXT NOT NULL DEFAULT 'UNKNOWN',
                scan_duration_ms INTEGER NOT NULL DEFAULT 0,
                risk_level TEXT NOT NULL DEFAULT 'Low',
                authorized_confirmed INTEGER NOT NULL DEFAULT 1,
                scanned_by TEXT NOT NULL DEFAULT 'admin',
                timestamp TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS website_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_url TEXT NOT NULL,
                final_url TEXT NOT NULL DEFAULT '',
                status_code INTEGER,
                is_https INTEGER NOT NULL DEFAULT 0,
                response_time_ms INTEGER NOT NULL DEFAULT 0,
                server_header TEXT NOT NULL DEFAULT '',
                headers_json TEXT NOT NULL DEFAULT '{}',
                missing_headers_json TEXT NOT NULL DEFAULT '[]',
                score INTEGER NOT NULL DEFAULT 0,
                grade TEXT NOT NULL DEFAULT 'F',
                risk_level TEXT NOT NULL DEFAULT 'High',
                error_message TEXT NOT NULL DEFAULT '',
                checked_by TEXT NOT NULL DEFAULT 'admin',
                timestamp TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS detection_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_code TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                threshold INTEGER NOT NULL,
                risk_level TEXT NOT NULL CHECK(risk_level IN ('Low', 'Medium', 'High')),
                enabled INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS threat_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_code TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                category TEXT NOT NULL,
                source_ref TEXT NOT NULL DEFAULT '',
                ip_or_target TEXT NOT NULL DEFAULT '',
                risk_level TEXT NOT NULL CHECK(risk_level IN ('Low', 'Medium', 'High')),
                description TEXT NOT NULL,
                recommendation TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'Open' CHECK(status IN ('Open', 'Investigating', 'Resolved')),
                dedupe_key TEXT UNIQUE NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_risk ON threat_alerts(risk_level);
            CREATE INDEX IF NOT EXISTS idx_alerts_status ON threat_alerts(status);
            """
        )

        # Ensure default admin account exists
        existing_admin = conn.execute(
            "SELECT id FROM users WHERE username = ?", ("admin",)
        ).fetchone()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if not existing_admin:
            conn.execute(
                """
                INSERT INTO users (username, password_hash, role, full_name, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    "admin",
                    generate_password_hash("Admin@123"),
                    "admin",
                    "Security Administrator",
                    now_str,
                ),
            )

        # Ensure detection rules exist
        for rule in DEFAULT_DETECTION_RULES:
            conn.execute(
                """
                INSERT OR IGNORE INTO detection_rules
                (rule_code, name, category, description, threshold, risk_level, enabled)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rule["rule_code"],
                    rule["name"],
                    rule["category"],
                    rule["description"],
                    rule["threshold"],
                    rule["risk_level"],
                    rule["enabled"],
                ),
            )

        # Seed educational demo dataset only on fresh database
        if conn.execute("SELECT COUNT(*) FROM login_events").fetchone()[0] == 0:
            _seed_demo_data(conn)

        conn.commit()
    finally:
        conn.close()


def _ts(days_ago: float = 0, hour: int | None = None, minute: int = 0) -> str:
    dt = datetime.now() - timedelta(days=days_ago)
    if hour is not None:
        dt = dt.replace(hour=hour, minute=minute, second=0, microsecond=0)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _seed_demo_data(conn: sqlite3.Connection) -> None:
    """Populate realistic sample monitoring records for demonstration."""
    login_rows = [
        # Normal activity
        ("admin", "127.0.0.1", "SUCCESS", "Mozilla/5.0 (Windows NT 10.0)", "demo", "Routine admin sign-in", _ts(5.2, 9, 14)),
        ("j.patel", "192.168.1.24", "SUCCESS", "Mozilla/5.0 (Windows NT 10.0)", "demo", "Morning shift", _ts(4.8, 8, 42)),
        ("s.mehta", "192.168.1.31", "SUCCESS", "Mozilla/5.0 (Macintosh; Intel Mac OS X)", "demo", "VPN session", _ts(4.1, 10, 5)),
        ("r.sharma", "192.168.1.40", "FAILED", "Mozilla/5.0 (X11; Linux x86_64)", "demo", "Typo in password", _ts(3.7, 11, 20)),
        ("r.sharma", "192.168.1.40", "SUCCESS", "Mozilla/5.0 (X11; Linux x86_64)", "demo", "Retry succeeded", _ts(3.7, 11, 21)),
        ("admin", "10.0.0.12", "SUCCESS", "Mozilla/5.0 (Windows NT 10.0)", "demo", "Internal console access", _ts(3.0, 14, 10)),
        ("m.nair", "192.168.1.52", "SUCCESS", "Mozilla/5.0 (Windows NT 10.0)", "demo", "Audit review", _ts(2.4, 15, 32)),
        # Off-hours login (triggers Low risk rule)
        ("s.mehta", "192.168.1.31", "SUCCESS", "Mozilla/5.0 (Macintosh; Intel Mac OS X)", "demo", "Late maintenance check", _ts(2.0, 2, 18)),
        # Brute-force burst from suspicious external IP (sample TEST-NET-3 IP)
        ("admin", "203.0.113.45", "FAILED", "python-requests/2.31.0", "demo", "Invalid password", _ts(1.5, 22, 10)),
        ("admin", "203.0.113.45", "FAILED", "python-requests/2.31.0", "demo", "Invalid password", _ts(1.5, 22, 11)),
        ("admin", "203.0.113.45", "FAILED", "python-requests/2.31.0", "demo", "Invalid password", _ts(1.5, 22, 12)),
        ("admin", "203.0.113.45", "FAILED", "python-requests/2.31.0", "demo", "Invalid password", _ts(1.5, 22, 13)),
        ("admin", "203.0.113.45", "FAILED", "python-requests/2.31.0", "demo", "Invalid password", _ts(1.5, 22, 14)),
        ("admin", "203.0.113.45", "FAILED", "python-requests/2.31.0", "demo", "Invalid password", _ts(1.5, 22, 15)),
        # Credential spraying across multiple usernames (sample TEST-NET-2 IP)
        ("root", "198.51.100.77", "FAILED", "curl/8.4.0", "demo", "Unknown account", _ts(1.1, 19, 3)),
        ("postgres", "198.51.100.77", "FAILED", "curl/8.4.0", "demo", "Unknown account", _ts(1.1, 19, 4)),
        ("backup", "198.51.100.77", "FAILED", "curl/8.4.0", "demo", "Unknown account", _ts(1.1, 19, 5)),
        ("admin", "198.51.100.77", "FAILED", "curl/8.4.0", "demo", "Invalid password", _ts(1.1, 19, 6)),
        # Today's normal activity
        ("j.patel", "192.168.1.24", "SUCCESS", "Mozilla/5.0 (Windows NT 10.0)", "demo", "Daily monitoring", _ts(0.4, 9, 5)),
        ("admin", "127.0.0.1", "SUCCESS", "Mozilla/5.0 (Windows NT 10.0)", "demo", "Dashboard check", _ts(0.2, 10, 45)),
        ("m.nair", "192.168.1.52", "FAILED", "Mozilla/5.0 (Windows NT 10.0)", "demo", "Expired password", _ts(0.15, 11, 12)),
        ("m.nair", "192.168.1.52", "SUCCESS", "Mozilla/5.0 (Windows NT 10.0)", "demo", "Signed in after reset", _ts(0.14, 11, 15)),
    ]
    conn.executemany(
        """
        INSERT INTO login_events (username, ip_address, status, user_agent, source, notes, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        login_rows,
    )

    log_rows = [
        (_ts(4.5, 10, 0), "web_gateway", "192.168.1.24", "j.patel", "HTTP_ACCESS", 200, "INFO", "GET /dashboard HTTP/1.1 succeeded", "demo-seed"),
        (_ts(4.2, 11, 12), "auth_service", "192.168.1.31", "s.mehta", "AUTH_SUCCESS", 200, "INFO", "Session token issued for s.mehta", "demo-seed"),
        (_ts(3.5, 16, 40), "firewall", "203.0.113.45", "", "PORT_PROBE", 403, "HIGH", "Blocked repeated TCP SYN scan targeting port 22", "demo-seed"),
        (_ts(3.4, 16, 42), "firewall", "203.0.113.45", "", "PORT_PROBE", 403, "HIGH", "Blocked repeated TCP SYN scan targeting port 3389", "demo-seed"),
        (_ts(3.3, 16, 44), "web_gateway", "203.0.113.45", "admin", "AUTH_FAILURE", 401, "MEDIUM", "POST /login unauthorized attempt from 203.0.113.45", "demo-seed"),
        (_ts(2.8, 13, 15), "web_gateway", "198.51.100.77", "", "SQLI_PATTERN", 403, "HIGH", "Blocked suspicious query string pattern on /search?q=' OR 1=1--", "demo-seed"),
        (_ts(2.7, 13, 18), "web_gateway", "198.51.100.77", "", "DIR_TRAVERSAL", 404, "HIGH", "Attempted path traversal /../../etc/passwd", "demo-seed"),
        (_ts(2.6, 13, 21), "web_gateway", "198.51.100.77", "", "RATE_LIMIT", 429, "MEDIUM", "Rate limit triggered: >100 req/min from 198.51.100.77", "demo-seed"),
        (_ts(2.1, 18, 5), "system", "127.0.0.1", "admin", "CONFIG_UPDATE", 200, "INFO", "Updated threat detection thresholds", "demo-seed"),
        (_ts(1.4, 21, 50), "ssh_daemon", "192.0.2.88", "root", "SSH_FAILURE", 401, "MEDIUM", "Failed password for invalid user root", "demo-seed"),
        (_ts(1.4, 21, 51), "ssh_daemon", "192.0.2.88", "admin", "SSH_FAILURE", 401, "MEDIUM", "Failed password for admin via SSH", "demo-seed"),
        (_ts(1.4, 21, 52), "ssh_daemon", "192.0.2.88", "ubuntu", "SSH_FAILURE", 401, "MEDIUM", "Failed password for invalid user ubuntu", "demo-seed"),
        (_ts(0.8, 12, 30), "web_gateway", "192.168.1.40", "r.sharma", "HTTP_ACCESS", 200, "INFO", "Exported weekly audit report", "demo-seed"),
        (_ts(0.5, 14, 12), "ids_sensor", "10.0.0.45", "", "CERT_WARNING", 200, "LOW", "TLS certificate expires in 18 days on internal portal", "demo-seed"),
        (_ts(0.25, 9, 25), "web_gateway", "192.168.1.52", "m.nair", "HTTP_ACCESS", 200, "INFO", "Viewed Website Security Checker summary", "demo-seed"),
    ]
    conn.executemany(
        """
        INSERT INTO security_logs (timestamp, source, ip_address, username, event_type, status_code, severity, message, batch_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        log_rows,
    )

    sample_open_ports = [
        {"port": 22, "service": "SSH", "risk": "Low", "banner": "OpenSSH_9.3"},
        {"port": 80, "service": "HTTP", "risk": "Low", "banner": "nginx/1.24"},
        {"port": 443, "service": "HTTPS", "risk": "Low", "banner": "TLSv1.3"},
        {"port": 3306, "service": "MySQL", "risk": "High", "banner": "MySQL 8.0"},
    ]
    conn.execute(
        """
        INSERT INTO network_scans
        (target_host, resolved_ip, ports_scanned, open_ports_json, host_status, scan_duration_ms, risk_level, authorized_confirmed, scanned_by, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "lab-server.local (Demo)",
            "192.168.1.10",
            "21,22,23,80,443,3306,3389,8080",
            json.dumps(sample_open_ports),
            "ONLINE",
            412,
            "High",
            1,
            "admin",
            _ts(1.2, 15, 0),
        ),
    )

    sample_headers = {
        "Strict-Transport-Security": {"present": False, "value": "", "severity": "High", "weight": 20},
        "Content-Security-Policy": {"present": False, "value": "", "severity": "High", "weight": 20},
        "X-Content-Type-Options": {"present": True, "value": "nosniff", "severity": "Medium", "weight": 12},
        "X-Frame-Options": {"present": True, "value": "SAMEORIGIN", "severity": "Medium", "weight": 12},
        "Referrer-Policy": {"present": True, "value": "strict-origin-when-cross-origin", "severity": "Low", "weight": 10},
        "Permissions-Policy": {"present": False, "value": "", "severity": "Low", "weight": 10},
        "Cross-Origin-Opener-Policy": {"present": False, "value": "", "severity": "Low", "weight": 8},
        "Cross-Origin-Resource-Policy": {"present": False, "value": "", "severity": "Low", "weight": 8},
    }
    sample_missing = [k for k, v in sample_headers.items() if not v["present"]]
    conn.execute(
        """
        INSERT INTO website_checks
        (target_url, final_url, status_code, is_https, response_time_ms, server_header, headers_json, missing_headers_json, score, grade, risk_level, error_message, checked_by, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            "http://example-lab.internal (Demo)",
            "http://example-lab.internal",
            200,
            0,
            184,
            "Apache/2.4.57",
            json.dumps(sample_headers),
            json.dumps(sample_missing),
            34,
            "F",
            "High",
            "",
            "admin",
            _ts(0.9, 13, 20),
        ),
    )


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


def rows_to_dicts(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    return [dict(r) for r in rows]

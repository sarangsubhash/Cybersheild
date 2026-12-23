"""CyberShield configuration and constants."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.environ.get("CYBERSHIELD_DB_PATH", DATA_DIR / "cybershield.db"))
SECRET_KEY_FILE = DATA_DIR / ".secret_key"


def get_secret_key() -> str:
    env_key = os.environ.get("CYBERSHIELD_SECRET_KEY")
    if env_key:
        return env_key
    if SECRET_KEY_FILE.exists():
        stored = SECRET_KEY_FILE.read_text(encoding="utf-8").strip()
        if len(stored) >= 32:
            return stored
    generated = secrets.token_hex(32)
    try:
        SECRET_KEY_FILE.write_text(generated, encoding="utf-8")
    except OSError:
        pass
    return generated


# Upload & scanner limits
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_PORTS_PER_SCAN = 128
DEFAULT_SOCKET_TIMEOUT = 0.6
REQUEST_TIMEOUT_SECONDS = 8

# Default security headers checked by the Website Security Checker module
SECURITY_HEADERS = [
    {
        "name": "Strict-Transport-Security",
        "weight": 20,
        "severity": "High",
        "description": "Forces browsers to communicate exclusively over HTTPS (HSTS).",
    },
    {
        "name": "Content-Security-Policy",
        "weight": 20,
        "severity": "High",
        "description": "Mitigates XSS and data-injection attacks by restricting resource origins.",
    },
    {
        "name": "X-Content-Type-Options",
        "weight": 12,
        "severity": "Medium",
        "description": "Prevents MIME-type sniffing (expected value: nosniff).",
    },
    {
        "name": "X-Frame-Options",
        "weight": 12,
        "severity": "Medium",
        "description": "Protects against clickjacking attacks (DENY or SAMEORIGIN).",
    },
    {
        "name": "Referrer-Policy",
        "weight": 10,
        "severity": "Low",
        "description": "Controls how much referrer information is shared across origins.",
    },
    {
        "name": "Permissions-Policy",
        "weight": 10,
        "severity": "Low",
        "description": "Restricts browser features such as camera, microphone, and geolocation.",
    },
    {
        "name": "Cross-Origin-Opener-Policy",
        "weight": 8,
        "severity": "Low",
        "description": "Isolates browsing context to help defend against cross-origin leaks.",
    },
    {
        "name": "Cross-Origin-Resource-Policy",
        "weight": 8,
        "severity": "Low",
        "description": "Prevents unauthorized cross-origin reads of sensitive responses.",
    },
]

# Common TCP service labels for the Network Security Scanner
COMMON_SERVICES = {
    20: ("FTP-Data", "Medium"),
    21: ("FTP", "High"),
    22: ("SSH", "Low"),
    23: ("Telnet", "High"),
    25: ("SMTP", "Medium"),
    53: ("DNS", "Low"),
    80: ("HTTP", "Low"),
    110: ("POP3", "Medium"),
    135: ("MSRPC", "High"),
    139: ("NetBIOS", "High"),
    143: ("IMAP", "Medium"),
    443: ("HTTPS", "Low"),
    445: ("SMB", "High"),
    1433: ("MSSQL", "High"),
    1521: ("Oracle DB", "High"),
    3000: ("Dev Web", "Low"),
    3306: ("MySQL", "High"),
    3389: ("RDP", "High"),
    5000: ("Flask/App", "Low"),
    5432: ("PostgreSQL", "High"),
    5900: ("VNC", "High"),
    6379: ("Redis", "High"),
    8000: ("HTTP-Alt", "Low"),
    8080: ("HTTP-Proxy", "Medium"),
    8443: ("HTTPS-Alt", "Low"),
    27017: ("MongoDB", "High"),
}

PORT_PRESETS = {
    "common": [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 3306, 3389, 5000, 5432, 8000, 8080, 8443],
    "web": [80, 443, 3000, 5000, 8000, 8080, 8443],
    "database": [1433, 1521, 3306, 5432, 6379, 27017],
    "remote_admin": [21, 22, 23, 135, 139, 445, 3389, 5900],
}

HIGH_RISK_PORTS = {21, 23, 135, 139, 445, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 27017}

DEFAULT_DETECTION_RULES = [
    {
        "rule_code": "BRUTE_FORCE_IP",
        "name": "Repeated Failed Logins (Brute Force)",
        "category": "LOGIN",
        "description": "Triggers when a single IP address records at least N failed login attempts.",
        "threshold": 5,
        "risk_level": "High",
        "enabled": 1,
    },
    {
        "rule_code": "USER_TARGETING",
        "name": "Account Lockout Risk",
        "category": "LOGIN",
        "description": "Triggers when a single username receives at least N failed login attempts.",
        "threshold": 4,
        "risk_level": "Medium",
        "enabled": 1,
    },
    {
        "rule_code": "CREDENTIAL_STUFFING",
        "name": "Multi-Account Spraying / Stuffing",
        "category": "LOGIN",
        "description": "Triggers when one IP fails authentication across at least N distinct usernames.",
        "threshold": 3,
        "risk_level": "High",
        "enabled": 1,
    },
    {
        "rule_code": "ODD_HOUR_LOGIN",
        "name": "Off-Hours Successful Login",
        "category": "LOGIN",
        "description": "Flags successful logins occurring between 00:00 and threshold hour (default 05:00).",
        "threshold": 5,
        "risk_level": "Low",
        "enabled": 1,
    },
    {
        "rule_code": "LOG_ERROR_BURST",
        "name": "Suspicious Security Log Burst",
        "category": "LOG",
        "description": "Triggers when an IP generates at least N Medium/High severity log events.",
        "threshold": 3,
        "risk_level": "Medium",
        "enabled": 1,
    },
    {
        "rule_code": "RISKY_OPEN_PORTS",
        "name": "High-Risk Open Ports Exposed",
        "category": "NETWORK",
        "description": "Triggers when an authorized host exposes at least N high-risk ports (e.g., Telnet, SMB, RDP, DB).",
        "threshold": 1,
        "risk_level": "High",
        "enabled": 1,
    },
    {
        "rule_code": "MANY_OPEN_PORTS",
        "name": "Wide Attack Surface (Open Ports)",
        "category": "NETWORK",
        "description": "Triggers when a scanned host exposes at least N total open ports.",
        "threshold": 4,
        "risk_level": "Medium",
        "enabled": 1,
    },
    {
        "rule_code": "WEB_INSECURE_HTTP",
        "name": "Insecure HTTP Website",
        "category": "WEBSITE",
        "description": "Flags scanned websites that do not enforce HTTPS (threshold unused, set to 1).",
        "threshold": 1,
        "risk_level": "High",
        "enabled": 1,
    },
    {
        "rule_code": "WEB_LOW_HEADER_SCORE",
        "name": "Missing Critical Security Headers",
        "category": "WEBSITE",
        "description": "Triggers when a website's security-header score falls below the threshold.",
        "threshold": 60,
        "risk_level": "Medium",
        "enabled": 1,
    },
]

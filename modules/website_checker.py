"""Module 5: Requests-based Website Security Checker."""

from __future__ import annotations

import ipaddress
import json
import socket
import time
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

import requests

from config import REQUEST_TIMEOUT_SECONDS, SECURITY_HEADERS
from database import get_connection, rows_to_dicts


def _normalize_url(raw_url: str) -> str:
    url = (raw_url or "").strip()
    if not url:
        raise ValueError("Please enter a website URL to inspect.")
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Only valid http:// and https:// URLs are supported.")
    return url


def _is_blocked_metadata_target(hostname: str) -> bool:
    """Prevent accidental requests to link-local cloud metadata endpoints."""
    low = hostname.lower()
    if low in {"metadata.google.internal", "169.254.169.254"}:
        return True
    try:
        ip_str = socket.gethostbyname(hostname)
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_link_local:
            return True
    except (socket.gaierror, ValueError):
        pass
    return False


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def check_website_security(raw_url: str, checked_by: str = "admin") -> dict[str, Any]:
    """Fetch a target URL with Requests and evaluate HTTPS + security headers."""
    target_url = _normalize_url(raw_url)
    parsed = urlparse(target_url)

    if _is_blocked_metadata_target(parsed.hostname or ""):
        raise ValueError("Link-local or cloud metadata addresses are blocked for safety.")

    start = time.perf_counter()
    final_url = target_url
    status_code: int | None = None
    is_https = False
    server_header = ""
    header_results: dict[str, dict[str, Any]] = {}
    missing_headers: list[str] = []
    score = 0
    error_message = ""
    redirect_count = 0

    try:
        resp = requests.get(
            target_url,
            timeout=REQUEST_TIMEOUT_SECONDS,
            allow_redirects=True,
            headers={"User-Agent": "CyberShield-Security-Checker/1.0 (Educational Audit)"},
        )
        duration_ms = int((time.perf_counter() - start) * 1000)
        final_url = resp.url
        status_code = resp.status_code
        is_https = final_url.lower().startswith("https://")
        redirect_count = len(resp.history)
        server_header = resp.headers.get("Server", "")

        # Case-insensitive lookup of response headers
        lower_headers = {k.lower(): v for k, v in resp.headers.items()}
        for spec in SECURITY_HEADERS:
            name = spec["name"]
            val = lower_headers.get(name.lower(), "")
            present = bool(val)
            header_results[name] = {
                "present": present,
                "value": val[:250],
                "severity": spec["severity"],
                "weight": spec["weight"],
                "description": spec["description"],
            }
            if present:
                score += spec["weight"]
            else:
                missing_headers.append(name)

        # Penalize plaintext HTTP responses
        if not is_https:
            score = max(0, score - 25)
    except requests.exceptions.RequestException as exc:
        duration_ms = int((time.perf_counter() - start) * 1000)
        error_message = str(exc)[:300]
        is_https = target_url.lower().startswith("https://")

    grade = _score_to_grade(score) if not error_message else "N/A"
    if error_message:
        risk_level = "Medium"
    elif not is_https or score < 40:
        risk_level = "High"
    elif score < 70:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_connection()
    try:
        cur = conn.execute(
            """
            INSERT INTO website_checks
            (target_url, final_url, status_code, is_https, response_time_ms, server_header,
             headers_json, missing_headers_json, score, grade, risk_level, error_message, checked_by, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                target_url,
                final_url,
                status_code,
                1 if is_https else 0,
                duration_ms,
                server_header[:120],
                json.dumps(header_results),
                json.dumps(missing_headers),
                score,
                grade,
                risk_level,
                error_message,
                checked_by,
                timestamp,
            ),
        )
        conn.commit()
        check_id = int(cur.lastrowid)
    finally:
        conn.close()

    return {
        "id": check_id,
        "target_url": target_url,
        "final_url": final_url,
        "status_code": status_code,
        "is_https": is_https,
        "redirect_count": redirect_count,
        "response_time_ms": duration_ms,
        "server_header": server_header,
        "headers": header_results,
        "missing_headers": missing_headers,
        "score": score,
        "grade": grade,
        "risk_level": risk_level,
        "error_message": error_message,
        "timestamp": timestamp,
    }


def get_website_history(limit: int = 50) -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM website_checks ORDER BY timestamp DESC, id DESC LIMIT ?",
            (int(limit),),
        ).fetchall()
        results = []
        for r in rows_to_dicts(rows):
            try:
                r["headers"] = json.loads(r.get("headers_json") or "{}")
            except json.JSONDecodeError:
                r["headers"] = {}
            try:
                r["missing_headers"] = json.loads(r.get("missing_headers_json") or "[]")
            except json.JSONDecodeError:
                r["missing_headers"] = []
            results.append(r)
        return results
    finally:
        conn.close()

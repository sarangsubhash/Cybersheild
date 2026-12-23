"""Module 4: Socket-based Authorized Network Security Scanner."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any

from config import (
    COMMON_SERVICES,
    DEFAULT_SOCKET_TIMEOUT,
    HIGH_RISK_PORTS,
    MAX_PORTS_PER_SCAN,
    PORT_PRESETS,
)
from database import get_connection, rows_to_dicts

HOSTNAME_PATTERN = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def parse_ports(port_spec: str, preset: str = "") -> list[int]:
    """Parse a comma/range port string or preset name into a bounded sorted list."""
    if preset and preset in PORT_PRESETS and not port_spec.strip():
        return list(PORT_PRESETS[preset])

    raw = (port_spec or "").strip()
    if not raw:
        return list(PORT_PRESETS["common"])

    ports: set[int] = set()
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            pieces = token.split("-", 1)
            start = int(pieces[0].strip())
            end = int(pieces[1].strip())
            if start > end:
                start, end = end, start
            start = max(1, start)
            end = min(65535, end)
            for p in range(start, end + 1):
                ports.add(p)
                if len(ports) >= MAX_PORTS_PER_SCAN:
                    break
        else:
            p = int(token)
            if 1 <= p <= 65535:
                ports.add(p)
        if len(ports) >= MAX_PORTS_PER_SCAN:
            break

    if not ports:
        raise ValueError("Please provide valid TCP ports between 1 and 65535.")
    return sorted(ports)[:MAX_PORTS_PER_SCAN]


def _validate_host(host: str) -> str:
    target = (host or "").strip()
    if not target:
        raise ValueError("Target host is required.")
    if "://" in target:
        raise ValueError("Enter a hostname or IP address without http:// or https://.")
    if not HOSTNAME_PATTERN.match(target):
        raise ValueError("Target host contains invalid characters.")
    return target


def _grab_banner(ip_addr: str, port: int, timeout: float = 0.35) -> str:
    """Attempt a minimal non-intrusive service banner read on open TCP ports."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip_addr, port))
            if port in (80, 8000, 8080, 5000, 3000):
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            data = s.recv(120)
            if data:
                first_line = data.decode("utf-8", errors="ignore").splitlines()[0].strip()
                return first_line[:60]
    except OSError:
        return ""
    return ""


def _scan_single_port(ip_addr: str, port: int, timeout: float) -> dict[str, Any] | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip_addr, port))
            if result == 0:
                service, default_risk = COMMON_SERVICES.get(port, ("Unknown", "Low"))
                banner = _grab_banner(ip_addr, port)
                return {
                    "port": port,
                    "service": service,
                    "risk": default_risk,
                    "banner": banner,
                }
    except OSError:
        return None
    return None


def is_authorized_scope(ip_str: str) -> bool:
    """Identify whether an IP falls in standard authorized local/lab ranges."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return ip_obj.is_loopback or ip_obj.is_private
    except ValueError:
        return False


def run_network_scan(
    target_host: str,
    port_spec: str = "",
    preset: str = "common",
    authorized_confirmed: bool = False,
    scanned_by: str = "admin",
) -> dict[str, Any]:
    """Perform an authorized TCP connect scan using Python sockets and store results."""
    if not authorized_confirmed:
        raise ValueError("You must confirm authorization to scan the target host.")

    host = _validate_host(target_host)
    ports = parse_ports(port_spec, preset)
    start_time = time.perf_counter()

    resolved_ip = ""
    host_status = "ONLINE"
    open_ports: list[dict[str, Any]] = []
    error_message = ""

    try:
        resolved_ip = socket.gethostbyname(host)
    except socket.gaierror as exc:
        host_status = "OFFLINE"
        error_message = f"DNS resolution failed: {exc}"

    if resolved_ip:
        with ThreadPoolExecutor(max_workers=min(24, len(ports))) as executor:
            futures = {
                executor.submit(_scan_single_port, resolved_ip, p, DEFAULT_SOCKET_TIMEOUT): p
                for p in ports
            }
            for fut in as_completed(futures):
                found = fut.result()
                if found:
                    open_ports.append(found)
        open_ports.sort(key=lambda x: x["port"])

        if not open_ports:
            # Verify host reachability hint: loopback is always online
            if resolved_ip.startswith("127."):
                host_status = "ONLINE"
            else:
                host_status = "NO_OPEN_PORTS"

    duration_ms = int((time.perf_counter() - start_time) * 1000)

    risky_count = sum(1 for p in open_ports if p["port"] in HIGH_RISK_PORTS)
    if risky_count >= 1:
        risk_level = "High"
    elif len(open_ports) >= 4:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    ports_summary = ",".join(str(p) for p in ports)
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn = get_connection()
    try:
        cur = conn.execute(
            """
            INSERT INTO network_scans
            (target_host, resolved_ip, ports_scanned, open_ports_json, host_status,
             scan_duration_ms, risk_level, authorized_confirmed, scanned_by, timestamp)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                host,
                resolved_ip,
                ports_summary,
                json.dumps(open_ports),
                host_status,
                duration_ms,
                risk_level,
                1,
                scanned_by,
                timestamp,
            ),
        )
        conn.commit()
        scan_id = int(cur.lastrowid)
    finally:
        conn.close()

    return {
        "id": scan_id,
        "target_host": host,
        "resolved_ip": resolved_ip,
        "ports_scanned_count": len(ports),
        "ports_scanned": ports_summary,
        "open_ports": open_ports,
        "host_status": host_status,
        "scan_duration_ms": duration_ms,
        "risk_level": risk_level,
        "is_local_lab": is_authorized_scope(resolved_ip) if resolved_ip else False,
        "error_message": error_message,
        "timestamp": timestamp,
    }


def get_scan_history(limit: int = 50) -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM network_scans ORDER BY timestamp DESC, id DESC LIMIT ?",
            (int(limit),),
        ).fetchall()
        results = []
        for r in rows_to_dicts(rows):
            try:
                r["open_ports"] = json.loads(r.get("open_ports_json") or "[]")
            except json.JSONDecodeError:
                r["open_ports"] = []
            r["ports_count"] = len([p for p in (r.get("ports_scanned") or "").split(",") if p.strip()])
            results.append(r)
        return results
    finally:
        conn.close()

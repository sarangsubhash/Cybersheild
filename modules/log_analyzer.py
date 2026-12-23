"""Module 3: Pandas-based Security Log Analysis."""

from __future__ import annotations

import io
import json
import re
import uuid
from datetime import datetime
from typing import Any

import pandas as pd

from database import get_connection, rows_to_dicts

IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
STATUS_REGEX = re.compile(r"\b(401|403|404|429|500|502|503|200|201|301|302)\b")
TS_REGEX = re.compile(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})")
USER_REGEX = re.compile(r"(?:user(?:name)?[=:\s]+|for\s+(?:invalid user\s+)?)([A-Za-z0-9._-]+)", re.IGNORECASE)

REQUIRED_COLUMNS = [
    "timestamp",
    "source",
    "ip_address",
    "username",
    "event_type",
    "status_code",
    "severity",
    "message",
]


def _infer_severity(event_type: str, status_code: int | None, message: str) -> str:
    text = f"{event_type} {message}".lower()
    if any(k in text for k in ["sqli", "xss", "traversal", "port_probe", "brute", "exploit", "malware", "critical", "high"]):
        return "HIGH"
    if any(k in text for k in ["fail", "unauthorized", "denied", "rate_limit", "forbidden", "invalid password", "medium"]):
        return "MEDIUM"
    if status_code in (403, 500, 502, 503):
        return "HIGH"
    if status_code in (401, 429):
        return "MEDIUM"
    if status_code == 404 or "warn" in text:
        return "LOW"
    return "INFO"


def _infer_event_type(message: str, status_code: int | None) -> str:
    low = message.lower()
    if "sql" in low or "or 1=1" in low or "union select" in low:
        return "SQLI_PATTERN"
    if "<script" in low or "xss" in low:
        return "XSS_PATTERN"
    if "../" in low or "etc/passwd" in low:
        return "DIR_TRAVERSAL"
    if "syn" in low or "port scan" in low or "port probe" in low:
        return "PORT_PROBE"
    if "ssh" in low and "fail" in low:
        return "SSH_FAILURE"
    if "fail" in low or "invalid password" in low or status_code == 401:
        return "AUTH_FAILURE"
    if "rate limit" in low or status_code == 429:
        return "RATE_LIMIT"
    if "denied" in low or "forbidden" in low or status_code == 403:
        return "ACCESS_DENIED"
    if "success" in low or "authenticated" in low:
        return "AUTH_SUCCESS"
    return "LOG_EVENT"


def _normalize_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """Normalize uploaded CSV/JSON columns into CyberShield's canonical schema."""
    df = df.copy()
    df.columns = [str(c).strip().lower().replace(" ", "_") for c in df.columns]

    rename_map = {
        "time": "timestamp",
        "date": "timestamp",
        "datetime": "timestamp",
        "ip": "ip_address",
        "client_ip": "ip_address",
        "src_ip": "ip_address",
        "user": "username",
        "event": "event_type",
        "action": "event_type",
        "status": "status_code",
        "code": "status_code",
        "level": "severity",
        "msg": "message",
        "details": "message",
        "description": "message",
    }
    df = df.rename(columns={k: v for k, v in rename_map.items() if k in df.columns and v not in df.columns})

    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for col in REQUIRED_COLUMNS:
        if col not in df.columns:
            if col == "timestamp":
                df[col] = now_str
            elif col == "source":
                df[col] = "uploaded_log"
            elif col == "status_code":
                df[col] = None
            elif col == "severity":
                df[col] = ""
            elif col == "event_type":
                df[col] = ""
            else:
                df[col] = ""

    df["timestamp"] = df["timestamp"].fillna(now_str).astype(str).str.strip()
    df.loc[df["timestamp"] == "", "timestamp"] = now_str
    df["source"] = df["source"].fillna("uploaded_log").astype(str).str.strip().replace("", "uploaded_log")
    df["ip_address"] = df["ip_address"].fillna("").astype(str).str.strip()
    df["username"] = df["username"].fillna("").astype(str).str.strip()
    df["message"] = df["message"].fillna("").astype(str).str.strip()

    def parse_code(val: Any) -> int | None:
        try:
            if pd.isna(val) or str(val).strip() == "":
                return None
            return int(float(val))
        except (ValueError, TypeError):
            return None

    df["status_code"] = df["status_code"].apply(parse_code)

    event_types = []
    severities = []
    for _, row in df.iterrows():
        ev = str(row["event_type"] or "").strip().upper()
        if not ev or ev == "NAN":
            ev = _infer_event_type(row["message"], row["status_code"])
        sev = str(row["severity"] or "").strip().upper()
        if sev not in {"INFO", "LOW", "MEDIUM", "HIGH"}:
            sev = _infer_severity(ev, row["status_code"], row["message"])
        event_types.append(ev)
        severities.append(sev)

    df["event_type"] = event_types
    df["severity"] = severities
    return df[REQUIRED_COLUMNS]


def parse_raw_log_text(raw_text: str, source: str = "pasted_log") -> pd.DataFrame:
    """Parse unstructured syslog/web/auth text lines into a structured DataFrame."""
    records = []
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    for line in raw_text.splitlines():
        clean = line.strip()
        if not clean:
            continue
        ts_match = TS_REGEX.search(clean)
        ip_match = IPV4_REGEX.search(clean)
        code_match = STATUS_REGEX.search(clean)
        user_match = USER_REGEX.search(clean)

        status_code = int(code_match.group(1)) if code_match else None
        event_type = _infer_event_type(clean, status_code)
        severity = _infer_severity(event_type, status_code, clean)

        records.append(
            {
                "timestamp": ts_match.group(1).replace("T", " ") if ts_match else now_str,
                "source": source,
                "ip_address": ip_match.group(0) if ip_match else "",
                "username": user_match.group(1)[:64] if user_match else "",
                "event_type": event_type,
                "status_code": status_code,
                "severity": severity,
                "message": clean[:500],
            }
        )
    return pd.DataFrame(records, columns=REQUIRED_COLUMNS)


def ingest_logs(
    content: str,
    filename: str = "pasted.log",
    source_label: str = "",
) -> tuple[int, str, str]:
    """Parse CSV, JSON, or plain text logs using Pandas and store in SQLite."""
    ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else "log"
    batch_id = f"batch-{uuid.uuid4().hex[:8]}"
    content = content.strip()
    if not content:
        return 0, batch_id, "No log content was provided."

    try:
        if ext == "csv" or ("," in content.splitlines()[0] and "timestamp" in content.splitlines()[0].lower()):
            df = pd.read_csv(io.StringIO(content))
            df = _normalize_dataframe(df)
        elif ext == "json" or content.startswith("[") or content.startswith("{"):
            parsed = json.loads(content)
            if isinstance(parsed, dict):
                parsed = [parsed]
            df = _normalize_dataframe(pd.DataFrame(parsed))
        else:
            df = parse_raw_log_text(content, source=source_label or "raw_log")
    except Exception as exc:
        # Fallback to raw line parsing for malformed CSV/JSON text
        try:
            df = parse_raw_log_text(content, source=source_label or "raw_log")
        except Exception:
            return 0, batch_id, f"Failed to parse logs: {exc}"

    if df.empty:
        return 0, batch_id, "No valid log records could be extracted."

    if source_label:
        df["source"] = source_label[:64]

    rows = [
        (
            str(r["timestamp"])[:32],
            str(r["source"])[:64],
            str(r["ip_address"])[:64],
            str(r["username"])[:64],
            str(r["event_type"])[:64],
            None if pd.isna(r["status_code"]) else int(r["status_code"]),
            str(r["severity"])[:16],
            str(r["message"])[:500],
            batch_id,
        )
        for _, r in df.head(2000).iterrows()
    ]

    conn = get_connection()
    try:
        conn.executemany(
            """
            INSERT INTO security_logs
            (timestamp, source, ip_address, username, event_type, status_code, severity, message, batch_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        conn.commit()
    finally:
        conn.close()

    return len(rows), batch_id, ""


def analyze_logs_with_pandas(
    severity_filter: str = "",
    search_query: str = "",
    limit: int = 200,
) -> dict[str, Any]:
    """Load security logs into a Pandas DataFrame and compute analytical insights."""
    conn = get_connection()
    try:
        all_df = pd.read_sql_query(
            "SELECT id, timestamp, source, ip_address, username, event_type, status_code, severity, message, batch_id FROM security_logs ORDER BY timestamp DESC, id DESC",
            conn,
        )
    finally:
        conn.close()

    if all_df.empty:
        return {
            "total_records": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "info_count": 0,
            "unique_ips": 0,
            "severity_counts": {},
            "event_counts": [],
            "top_ips": [],
            "status_counts": [],
            "records": [],
        }

    all_df["severity"] = all_df["severity"].fillna("INFO").str.upper()
    all_df["ip_address"] = all_df["ip_address"].fillna("").astype(str)
    all_df["event_type"] = all_df["event_type"].fillna("UNKNOWN").astype(str)

    sev_counts = all_df["severity"].value_counts().to_dict()
    event_series = all_df["event_type"].value_counts().head(8)
    event_counts = [{"event_type": k, "count": int(v)} for k, v in event_series.items()]

    # Suspicious / top active IPs analyzed via Pandas groupby
    non_empty_ips = all_df[all_df["ip_address"] != ""].copy()
    top_ips = []
    if not non_empty_ips.empty:
        non_empty_ips["is_risky"] = non_empty_ips["severity"].isin(["HIGH", "MEDIUM"]).astype(int)
        grouped = (
            non_empty_ips.groupby("ip_address")
            .agg(
                total_events=("id", "count"),
                risky_events=("is_risky", "sum"),
                last_seen=("timestamp", "max"),
            )
            .sort_values(by=["risky_events", "total_events"], ascending=[False, False])
            .head(10)
            .reset_index()
        )
        for _, row in grouped.iterrows():
            risky = int(row["risky_events"])
            risk_label = "High" if risky >= 3 else ("Medium" if risky >= 1 else "Low")
            top_ips.append(
                {
                    "ip_address": row["ip_address"],
                    "total_events": int(row["total_events"]),
                    "risky_events": risky,
                    "last_seen": str(row["last_seen"]),
                    "risk": risk_label,
                }
            )

    code_series = all_df["status_code"].dropna().astype(int).value_counts().head(6)
    status_counts = [{"code": int(k), "count": int(v)} for k, v in code_series.items()]

    filtered_df = all_df.copy()
    if severity_filter in {"INFO", "LOW", "MEDIUM", "HIGH"}:
        filtered_df = filtered_df[filtered_df["severity"] == severity_filter]
    if search_query:
        q = search_query.strip().lower()
        mask = (
            filtered_df["ip_address"].str.lower().str.contains(q, regex=False)
            | filtered_df["message"].fillna("").str.lower().str.contains(q, regex=False)
            | filtered_df["event_type"].str.lower().str.contains(q, regex=False)
            | filtered_df["username"].fillna("").str.lower().str.contains(q, regex=False)
            | filtered_df["source"].fillna("").str.lower().str.contains(q, regex=False)
        )
        filtered_df = filtered_df[mask]

    records = []
    for _, row in filtered_df.head(limit).iterrows():
        records.append(
            {
                "id": int(row["id"]),
                "timestamp": str(row["timestamp"]),
                "source": str(row["source"]),
                "ip_address": str(row["ip_address"]),
                "username": str(row["username"]),
                "event_type": str(row["event_type"]),
                "status_code": None if pd.isna(row["status_code"]) else int(row["status_code"]),
                "severity": str(row["severity"]),
                "message": str(row["message"]),
                "batch_id": str(row["batch_id"]),
            }
        )

    return {
        "total_records": int(len(all_df)),
        "high_count": int(sev_counts.get("HIGH", 0)),
        "medium_count": int(sev_counts.get("MEDIUM", 0)),
        "low_count": int(sev_counts.get("LOW", 0)),
        "info_count": int(sev_counts.get("INFO", 0)),
        "unique_ips": int(non_empty_ips["ip_address"].nunique()) if not non_empty_ips.empty else 0,
        "severity_counts": {k: int(v) for k, v in sev_counts.items()},
        "event_counts": event_counts,
        "top_ips": top_ips,
        "status_counts": status_counts,
        "records": records,
    }


def get_recent_logs(limit: int = 10) -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM security_logs ORDER BY timestamp DESC, id DESC LIMIT ?",
            (int(limit),),
        ).fetchall()
        return rows_to_dicts(rows)
    finally:
        conn.close()

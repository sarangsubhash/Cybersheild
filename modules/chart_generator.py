"""Matplotlib visualization generator for CyberShield Admin Dashboard."""

from __future__ import annotations

import base64
import io
import os
import tempfile
from datetime import datetime, timedelta
from typing import Any

from database import get_connection

BG_COLOR = "#111927"
GRID_COLOR = "#233044"
TEXT_COLOR = "#cbd5e1"
MUTED_COLOR = "#7c8ea6"
CYAN = "#38bdf8"
GREEN = "#22c55e"
AMBER = "#f59e0b"
RED = "#ef4444"
INDIGO = "#818cf8"


def _load_plotting_libs():
    """Lazy-import Matplotlib and Pandas so serverless cold starts stay fast."""
    if not os.environ.get("MPLCONFIGDIR"):
        mpl_dir = os.path.join(tempfile.gettempdir(), "cybershield_matplotlib")
        try:
            os.makedirs(mpl_dir, exist_ok=True)
            os.environ["MPLCONFIGDIR"] = mpl_dir
        except OSError:
            pass

    import matplotlib
    matplotlib.use("Agg")  # Thread-safe headless backend
    from matplotlib.figure import Figure
    import pandas as pd
    return Figure, pd


def _fig_to_base64(fig: Any) -> str:
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=130, bbox_inches="tight", facecolor=BG_COLOR)
    buf.seek(0)
    return "data:image/png;base64," + base64.b64encode(buf.read()).decode("ascii")


def _fallback_svg(title: str, lines: list[str]) -> str:
    """Render a clean dark-theme SVG fallback if Matplotlib is unavailable."""
    y = 68
    body_rows = []
    for line in lines[:7]:
        safe = (
            str(line)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )
        body_rows.append(
            f'<text x="24" y="{y}" fill="{TEXT_COLOR}" font-family="Segoe UI, Arial, sans-serif" font-size="13">{safe}</text>'
        )
        y += 24
    safe_title = title.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="520" height="220" viewBox="0 0 520 220">'
        f'<rect width="520" height="220" rx="8" fill="{BG_COLOR}"/>'
        f'<text x="24" y="34" fill="{CYAN}" font-family="Segoe UI, Arial, sans-serif" font-size="14" font-weight="bold">{safe_title}</text>'
        f'{"".join(body_rows)}'
        f'</svg>'
    )
    return "data:image/svg+xml;base64," + base64.b64encode(svg.encode("utf-8")).decode("ascii")


def _style_axes(ax: Any, title: str = "") -> None:
    ax.set_facecolor(BG_COLOR)
    ax.tick_params(colors=TEXT_COLOR, labelsize=8.5)
    for spine in ("top", "right"):
        ax.spines[spine].set_visible(False)
    for spine in ("left", "bottom"):
        ax.spines[spine].set_color(GRID_COLOR)
    ax.grid(color=GRID_COLOR, linestyle="--", linewidth=0.6, alpha=0.7)
    ax.set_axisbelow(True)
    if title:
        ax.set_title(title, color="#f1f5f9", fontsize=10.5, fontweight="bold", pad=10, loc="left")


def _build_fallback_charts() -> dict[str, str]:
    """Generate lightweight SVG summaries using stdlib SQLite only."""
    conn = get_connection()
    try:
        logins = conn.execute(
            "SELECT status, COUNT(*) c FROM login_events GROUP BY status"
        ).fetchall()
        alerts = conn.execute(
            "SELECT risk_level, COUNT(*) c FROM threat_alerts GROUP BY risk_level"
        ).fetchall()
        ips = conn.execute(
            "SELECT ip_address, COUNT(*) c FROM login_events WHERE status='FAILED' GROUP BY ip_address ORDER BY c DESC LIMIT 5"
        ).fetchall()
        sevs = conn.execute(
            "SELECT UPPER(severity) s, COUNT(*) c FROM security_logs GROUP BY UPPER(severity)"
        ).fetchall()
    finally:
        conn.close()

    return {
        "login_trend": _fallback_svg(
            "Login Activity Summary",
            [f"{r['status']}: {r['c']} events" for r in logins] or ["No login events yet"],
        ),
        "risk_donut": _fallback_svg(
            "Alert Risk Distribution",
            [f"{r['risk_level']}: {r['c']} alerts" for r in alerts] or ["No alerts detected"],
        ),
        "top_ips": _fallback_svg(
            "Top Failed Login IPs",
            [f"{r['ip_address']}: {r['c']} failed" for r in ips] or ["No failed login IPs"],
        ),
        "log_severity": _fallback_svg(
            "Security Log Severity",
            [f"{r['s']}: {r['c']} logs" for r in sevs] or ["No log entries yet"],
        ),
    }


def build_dashboard_charts() -> dict[str, str]:
    """Generate dashboard charts using Matplotlib + Pandas (with safe SVG fallback)."""
    try:
        Figure, pd = _load_plotting_libs()
        conn = get_connection()
        try:
            logins_df = pd.read_sql_query("SELECT timestamp, status, ip_address FROM login_events", conn)
            alerts_df = pd.read_sql_query("SELECT risk_level, status FROM threat_alerts", conn)
            logs_df = pd.read_sql_query("SELECT severity FROM security_logs", conn)
        finally:
            conn.close()

        return {
            "login_trend": _chart_login_trend(Figure, logins_df),
            "risk_donut": _chart_risk_donut(Figure, alerts_df),
            "top_ips": _chart_top_failed_ips(Figure, pd, logins_df),
            "log_severity": _chart_log_severity(Figure, logs_df),
        }
    except Exception:
        return _build_fallback_charts()


def _chart_login_trend(Figure: Any, df: Any) -> str:
    fig = Figure(figsize=(6.4, 2.9), facecolor=BG_COLOR)
    ax = fig.subplots()
    _style_axes(ax)

    today = datetime.now().date()
    days = [(today - timedelta(days=i)) for i in range(6, -1, -1)]
    labels = [d.strftime("%b %d") for d in days]
    day_strs = [d.strftime("%Y-%m-%d") for d in days]

    succ_vals = [0] * 7
    fail_vals = [0] * 7
    if not df.empty:
        df = df.copy()
        df["day"] = df["timestamp"].astype(str).str[:10]
        grouped = df.groupby(["day", "status"]).size().unstack(fill_value=0)
        for idx, ds in enumerate(day_strs):
            if ds in grouped.index:
                succ_vals[idx] = int(grouped.loc[ds].get("SUCCESS", 0))
                fail_vals[idx] = int(grouped.loc[ds].get("FAILED", 0))

    x = list(range(len(labels)))
    width = 0.38
    ax.bar([i - width / 2 for i in x], succ_vals, width=width, color=GREEN, label="Successful", alpha=0.92)
    ax.bar([i + width / 2 for i in x], fail_vals, width=width, color=RED, label="Failed", alpha=0.92)

    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Attempts", color=MUTED_COLOR, fontsize=8.5)
    ax.yaxis.get_major_locator().set_params(integer=True)
    ax.legend(
        frameon=False,
        labelcolor=TEXT_COLOR,
        fontsize=8.5,
        loc="upper left",
        ncol=2,
    )
    fig.tight_layout()
    return _fig_to_base64(fig)


def _chart_risk_donut(Figure: Any, df: Any) -> str:
    fig = Figure(figsize=(3.8, 2.9), facecolor=BG_COLOR)
    ax = fig.subplots()
    ax.set_facecolor(BG_COLOR)

    counts = {"High": 0, "Medium": 0, "Low": 0}
    if not df.empty:
        for lvl in counts:
            counts[lvl] = int((df["risk_level"] == lvl).sum())

    total = sum(counts.values())
    if total == 0:
        ax.text(0.5, 0.5, "No Alerts Detected", color=MUTED_COLOR, ha="center", va="center", fontsize=10)
        ax.axis("off")
    else:
        vals = [counts["High"], counts["Medium"], counts["Low"]]
        labels = [f"High ({counts['High']})", f"Medium ({counts['Medium']})", f"Low ({counts['Low']})"]
        colors = [RED, AMBER, CYAN]
        wedges, _ = ax.pie(
            vals,
            colors=colors,
            startangle=90,
            wedgeprops={"width": 0.42, "edgecolor": BG_COLOR, "linewidth": 2},
        )
        ax.text(0, 0.06, str(total), color="#f8fafc", ha="center", va="center", fontsize=19, fontweight="bold")
        ax.text(0, -0.22, "Alerts", color=MUTED_COLOR, ha="center", va="center", fontsize=8.5)
        ax.legend(
            wedges,
            labels,
            loc="lower center",
            bbox_to_anchor=(0.5, -0.14),
            ncol=3,
            frameon=False,
            labelcolor=TEXT_COLOR,
            fontsize=8,
            handlelength=1.0,
        )

    fig.tight_layout()
    return _fig_to_base64(fig)


def _chart_top_failed_ips(Figure: Any, pd: Any, df: Any) -> str:
    fig = Figure(figsize=(5.2, 2.7), facecolor=BG_COLOR)
    ax = fig.subplots()
    _style_axes(ax)

    failed = df[df["status"] == "FAILED"] if not df.empty else pd.DataFrame()
    if failed.empty:
        ax.text(0.5, 0.5, "No Failed Login IPs", color=MUTED_COLOR, ha="center", va="center", fontsize=9.5, transform=ax.transAxes)
        ax.set_xticks([])
        ax.set_yticks([])
    else:
        top = failed["ip_address"].value_counts().head(5).sort_values()
        colors = [RED if v >= 5 else (AMBER if v >= 3 else CYAN) for v in top.values]
        ax.barh(top.index.astype(str), top.values, color=colors, height=0.55)
        ax.set_xlabel("Failed Attempts", color=MUTED_COLOR, fontsize=8.5)
        ax.xaxis.get_major_locator().set_params(integer=True)
        for i, v in enumerate(top.values):
            ax.text(v + 0.12, i, str(int(v)), color=TEXT_COLOR, va="center", fontsize=8.5, fontweight="bold")

    fig.tight_layout()
    return _fig_to_base64(fig)


def _chart_log_severity(Figure: Any, df: Any) -> str:
    fig = Figure(figsize=(4.8, 2.7), facecolor=BG_COLOR)
    ax = fig.subplots()
    _style_axes(ax)

    levels = ["INFO", "LOW", "MEDIUM", "HIGH"]
    colors = [INDIGO, CYAN, AMBER, RED]
    vals = [0] * 4
    if not df.empty:
        s = df["severity"].fillna("INFO").str.upper()
        vals = [int((s == lvl).sum()) for lvl in levels]

    bars = ax.bar(levels, vals, color=colors, width=0.56, alpha=0.92)
    ax.set_ylabel("Log Entries", color=MUTED_COLOR, fontsize=8.5)
    ax.yaxis.get_major_locator().set_params(integer=True)
    for bar, v in zip(bars, vals):
        if v > 0:
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + 0.15,
                str(v),
                ha="center",
                va="bottom",
                color=TEXT_COLOR,
                fontsize=8.5,
                fontweight="bold",
            )

    fig.tight_layout()
    return _fig_to_base64(fig)

"""CyberShield — Python-Based Cybersecurity Monitoring and Threat Detection System."""

from __future__ import annotations

import os
import secrets
from functools import wraps
from pathlib import Path
from typing import Any, Callable

from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from werkzeug.security import check_password_hash

from config import (
    BASE_DIR,
    DB_PATH,
    MAX_PORTS_PER_SCAN,
    MAX_UPLOAD_BYTES,
    PORT_PRESETS,
    get_secret_key,
)
from database import get_connection, init_db
from modules.chart_generator import build_dashboard_charts
from modules.log_analyzer import analyze_logs_with_pandas, get_recent_logs, ingest_logs
from modules.login_monitor import get_login_events, get_login_summary, record_login_event
from modules.network_scanner import get_scan_history, run_network_scan
from modules.report_generator import (
    REPORT_TYPES,
    generate_csv_report,
    get_executive_report_data,
)
from modules.threat_detector import (
    get_alerts,
    get_rules,
    get_threat_summary,
    run_detection_engine,
    update_alert_status,
    update_rule,
)
from modules.website_checker import check_website_security, get_website_history

app = Flask(__name__)
app.config["SECRET_KEY"] = get_secret_key()
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

_db_initialized = False


def _ensure_db_ready() -> None:
    """Initialize SQLite schema & demo data lazily (safe for Vercel /tmp cold starts)."""
    global _db_initialized
    if not _db_initialized or not DB_PATH.exists():
        init_db()
        run_detection_engine()
        _db_initialized = True


@app.before_request
def before_request_init() -> None:
    if request.path.startswith("/static/") or request.path == "/api/health":
        return
    _ensure_db_ready()


def _get_csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def _validate_csrf() -> None:
    expected = session.get("_csrf_token")
    provided = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
    if not expected or not provided or not secrets.compare_digest(str(expected), str(provided)):
        abort(400, description="Invalid or missing CSRF token. Please refresh the page and try again.")


@app.context_processor
def inject_globals() -> dict[str, Any]:
    threat_badge = 0
    if session.get("user_id"):
        threat_badge = get_threat_summary().get("active_count", 0)
    return {
        "csrf_token": _get_csrf_token,
        "current_user": session.get("username", ""),
        "current_full_name": session.get("full_name", "Administrator"),
        "active_threat_count": threat_badge,
    }


@app.after_request
def add_security_headers(response: Response) -> Response:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    return response


def login_required(view: Callable) -> Callable:
    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def _client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return forwarded or (request.remote_addr or "127.0.0.1")


# ---------------------------------------------------------------------------
# Authentication Routes
# ---------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login() -> Any:
    if session.get("user_id"):
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        _validate_csrf()
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        ip_addr = _client_ip()
        ua = request.headers.get("User-Agent", "")

        conn = get_connection()
        try:
            user = conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
        finally:
            conn.close()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["full_name"] = user["full_name"]
            session["role"] = user["role"]
            _get_csrf_token()
            record_login_event(
                username=user["username"],
                ip_address=ip_addr,
                status="SUCCESS",
                user_agent=ua,
                source="live",
                notes="Admin portal login",
            )
            run_detection_engine()
            next_url = request.args.get("next") or ""
            if next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            return redirect(url_for("dashboard"))

        record_login_event(
            username=username or "unknown",
            ip_address=ip_addr,
            status="FAILED",
            user_agent=ua,
            source="live",
            notes="Invalid credentials on admin portal",
        )
        run_detection_engine()
        flash("Invalid username or password. This failed attempt has been logged.", "danger")

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout() -> Any:
    _validate_csrf()
    session.clear()
    flash("You have been signed out safely.", "info")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Module 1: Admin Dashboard
# ---------------------------------------------------------------------------
@app.route("/")
@app.route("/dashboard")
@login_required
def dashboard() -> Any:
    login_summary = get_login_summary()
    log_summary = analyze_logs_with_pandas(limit=6)
    threat_summary = get_threat_summary()
    recent_alerts = get_alerts()[:6]
    recent_scans = get_scan_history(limit=4)
    recent_checks = get_website_history(limit=4)
    charts = build_dashboard_charts()

    high_active = threat_summary.get("high_active", 0)
    med_active = threat_summary.get("medium_active", 0)
    low_active = threat_summary.get("low_active", 0)
    posture_score = max(15, 100 - (high_active * 15) - (med_active * 8) - (low_active * 3))

    return render_template(
        "dashboard.html",
        login_summary=login_summary,
        log_summary=log_summary,
        threat_summary=threat_summary,
        recent_alerts=recent_alerts,
        recent_scans=recent_scans,
        recent_checks=recent_checks,
        recent_logs=get_recent_logs(limit=6),
        charts=charts,
        posture_score=posture_score,
        active_page="dashboard",
    )


# ---------------------------------------------------------------------------
# Module 2: Login Activity Monitoring
# ---------------------------------------------------------------------------
@app.route("/logins", methods=["GET", "POST"])
@login_required
def logins() -> Any:
    if request.method == "POST":
        _validate_csrf()
        username = (request.form.get("username") or "").strip()
        ip_address = (request.form.get("ip_address") or "").strip()
        status = (request.form.get("status") or "FAILED").upper()
        notes = (request.form.get("notes") or "Simulated monitoring event").strip()
        repeat_count = 1
        try:
            repeat_count = max(1, min(10, int(request.form.get("repeat_count") or 1)))
        except ValueError:
            repeat_count = 1

        if not username or not ip_address:
            flash("Username and IP address are required to record a login event.", "warning")
        else:
            for _ in range(repeat_count):
                record_login_event(
                    username=username,
                    ip_address=ip_address,
                    status=status,
                    user_agent="CyberShield Simulator",
                    source="simulated",
                    notes=notes,
                )
            det = run_detection_engine()
            msg = f"Recorded {repeat_count} {status} login event(s) for '{username}' from {ip_address}."
            if det["new_alerts"] > 0:
                msg += f" Detection engine raised {det['new_alerts']} new alert(s)!"
            flash(msg, "success")
        return redirect(url_for("logins"))

    status_filter = (request.args.get("status") or "").upper()
    search_query = (request.args.get("q") or "").strip()
    ip_filter = (request.args.get("ip") or "").strip()

    events = get_login_events(
        status_filter=status_filter,
        search_query=search_query,
        ip_filter=ip_filter,
        limit=250,
    )
    summary = get_login_summary()

    return render_template(
        "logins.html",
        events=events,
        summary=summary,
        status_filter=status_filter,
        search_query=search_query,
        ip_filter=ip_filter,
        active_page="logins",
    )


# ---------------------------------------------------------------------------
# Module 3: Security Log Analysis (Pandas)
# ---------------------------------------------------------------------------
@app.route("/logs", methods=["GET", "POST"])
@login_required
def logs() -> Any:
    if request.method == "POST":
        _validate_csrf()
        action = request.form.get("action") or "ingest"
        source_label = (request.form.get("source_label") or "").strip()

        if action == "load_sample":
            sample_path = BASE_DIR / "sample_data" / "sample_security_logs.csv"
            if sample_path.exists():
                content = sample_path.read_text(encoding="utf-8")
                count, batch_id, err = ingest_logs(content, "sample_security_logs.csv", "sample_upload")
                if err:
                    flash(err, "danger")
                else:
                    det = run_detection_engine()
                    flash(
                        f"Loaded {count} sample log records (batch {batch_id}). "
                        f"New threat alerts: {det['new_alerts']}.",
                        "success",
                    )
            else:
                flash("Sample log file not found.", "danger")
            return redirect(url_for("logs"))

        file_obj = request.files.get("log_file")
        pasted_text = (request.form.get("raw_logs") or "").strip()

        if file_obj and file_obj.filename:
            raw_bytes = file_obj.read()
            try:
                content = raw_bytes.decode("utf-8", errors="replace")
            except Exception:
                content = ""
            count, batch_id, err = ingest_logs(content, file_obj.filename, source_label)
        elif pasted_text:
            count, batch_id, err = ingest_logs(pasted_text, "pasted.log", source_label or "pasted_log")
        else:
            count, batch_id, err = 0, "", "Please upload a CSV/JSON/LOG file or paste raw log lines."

        if err:
            flash(err, "warning")
        else:
            det = run_detection_engine()
            flash(
                f"Analyzed and stored {count} log record(s) with Pandas (batch {batch_id}). "
                f"New alerts triggered: {det['new_alerts']}.",
                "success",
            )
        return redirect(url_for("logs"))

    severity_filter = (request.args.get("severity") or "").upper()
    search_query = (request.args.get("q") or "").strip()
    analysis = analyze_logs_with_pandas(
        severity_filter=severity_filter,
        search_query=search_query,
        limit=250,
    )
    return render_template(
        "logs.html",
        analysis=analysis,
        severity_filter=severity_filter,
        search_query=search_query,
        active_page="logs",
    )


@app.route("/sample-log/download")
@login_required
def download_sample_log() -> Any:
    sample_path: Path = BASE_DIR / "sample_data" / "sample_security_logs.csv"
    if not sample_path.exists():
        abort(404)
    return send_file(sample_path, as_attachment=True, download_name="sample_security_logs.csv")


# ---------------------------------------------------------------------------
# Module 4: Network Security Scanner (Socket)
# ---------------------------------------------------------------------------
@app.route("/network-scan", methods=["GET", "POST"])
@login_required
def network_scan() -> Any:
    latest_result = None
    if request.method == "POST":
        _validate_csrf()
        target_host = (request.form.get("target_host") or "").strip()
        preset = (request.form.get("preset") or "common").strip()
        custom_ports = (request.form.get("ports") or "").strip()
        authorized = request.form.get("authorized") == "on"

        try:
            latest_result = run_network_scan(
                target_host=target_host,
                port_spec=custom_ports,
                preset=preset,
                authorized_confirmed=authorized,
                scanned_by=session.get("username", "admin"),
            )
            det = run_detection_engine()
            if latest_result.get("error_message"):
                flash(f"Scan finished with warning: {latest_result['error_message']}", "warning")
            else:
                flash(
                    f"Scanned {latest_result['target_host']} ({latest_result['ports_scanned_count']} ports) in "
                    f"{latest_result['scan_duration_ms']} ms — {len(latest_result['open_ports'])} open port(s) found. "
                    f"New alerts: {det['new_alerts']}.",
                    "success",
                )
        except ValueError as exc:
            flash(str(exc), "danger")

    history = get_scan_history(limit=30)
    return render_template(
        "network_scan.html",
        latest_result=latest_result,
        history=history,
        presets=PORT_PRESETS,
        max_ports=MAX_PORTS_PER_SCAN,
        active_page="network_scan",
    )


# ---------------------------------------------------------------------------
# Module 5: Website Security Checker (Requests)
# ---------------------------------------------------------------------------
@app.route("/website-check", methods=["GET", "POST"])
@login_required
def website_check() -> Any:
    latest_result = None
    if request.method == "POST":
        _validate_csrf()
        target_url = (request.form.get("target_url") or "").strip()
        try:
            latest_result = check_website_security(
                raw_url=target_url,
                checked_by=session.get("username", "admin"),
            )
            det = run_detection_engine()
            if latest_result.get("error_message"):
                flash(f"Could not reach target URL: {latest_result['error_message']}", "warning")
            else:
                flash(
                    f"Checked {latest_result['final_url']} — HTTP {latest_result['status_code']}, "
                    f"Score {latest_result['score']}/100 (Grade {latest_result['grade']}). "
                    f"New alerts: {det['new_alerts']}.",
                    "success",
                )
        except ValueError as exc:
            flash(str(exc), "danger")

    history = get_website_history(limit=30)
    return render_template(
        "website_check.html",
        latest_result=latest_result,
        history=history,
        active_page="website_check",
    )


# ---------------------------------------------------------------------------
# Module 6: Suspicious Activity Detection
# ---------------------------------------------------------------------------
@app.route("/threats", methods=["GET", "POST"])
@login_required
def threats() -> Any:
    if request.method == "POST":
        _validate_csrf()
        action = request.form.get("action") or ""

        if action == "run_detection":
            result = run_detection_engine()
            flash(
                f"Detection engine evaluated {result['evaluated_rules']} active rule(s) "
                f"and generated {result['new_alerts']} new alert(s).",
                "success",
            )
        elif action == "update_alert":
            alert_id = int(request.form.get("alert_id") or 0)
            new_status = request.form.get("status") or ""
            if update_alert_status(alert_id, new_status):
                flash(f"Alert #{alert_id} marked as {new_status}.", "info")
            else:
                flash("Could not update alert status.", "warning")
        elif action == "update_rule":
            try:
                rule_id = int(request.form.get("rule_id") or 0)
                threshold = int(request.form.get("threshold") or 1)
                risk_level = request.form.get("risk_level") or "Medium"
                enabled = 1 if request.form.get("enabled") == "on" else 0
                if update_rule(rule_id, threshold, risk_level, enabled):
                    flash("Detection rule updated successfully.", "success")
                else:
                    flash("Invalid rule parameters.", "warning")
            except ValueError:
                flash("Threshold must be a valid integer.", "warning")

        return redirect(url_for("threats"))

    risk_filter = (request.args.get("risk") or "").capitalize()
    status_filter = (request.args.get("status") or "").capitalize()
    category_filter = (request.args.get("category") or "").upper()

    alerts = get_alerts(
        risk_filter=risk_filter,
        status_filter=status_filter,
        category_filter=category_filter,
    )
    summary = get_threat_summary()
    rules = get_rules()

    return render_template(
        "threats.html",
        alerts=alerts,
        summary=summary,
        rules=rules,
        risk_filter=risk_filter,
        status_filter=status_filter,
        category_filter=category_filter,
        active_page="threats",
    )


# ---------------------------------------------------------------------------
# Module 7: Report Generation & CSV Export
# ---------------------------------------------------------------------------
@app.route("/reports")
@login_required
def reports() -> Any:
    report_data = get_executive_report_data()
    return render_template(
        "reports.html",
        report_types=REPORT_TYPES,
        report_data=report_data,
        active_page="reports",
    )


@app.route("/reports/export/<report_type>")
@login_required
def export_report(report_type: str) -> Any:
    if report_type not in REPORT_TYPES:
        abort(404)
    csv_content, filename = generate_csv_report(report_type)
    return Response(
        csv_content,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.route("/reports/print")
@login_required
def print_report() -> Any:
    report_data = get_executive_report_data()
    return render_template("report_print.html", report_data=report_data)


# ---------------------------------------------------------------------------
# Lightweight Health Endpoint
# ---------------------------------------------------------------------------
@app.route("/api/health")
def health() -> Any:
    return jsonify({"status": "ok", "application": "CyberShield"})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    host = "0.0.0.0" if os.environ.get("PORT") else "127.0.0.1"
    app.run(host=host, port=port, debug=False)

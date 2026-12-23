# CyberShield — Python-Based Cybersecurity Monitoring and Threat Detection System

CyberShield is a centralized web-based cybersecurity monitoring platform built with **Python**, **Flask**, **HTML5**, **CSS3**, **Bootstrap 5**, **JavaScript**, and **SQLite**, integrating **Socket**, **Requests**, **Pandas**, and **Matplotlib**.

> **Educational & Authorized Use Only:** The Network Security Scanner and Website Security Checker are intended solely for educational labs, local systems, and targets where you have explicit authorization.

## Modules Implemented

1. **Admin Dashboard** — Security KPIs, posture score, recent alerts, and Matplotlib visualizations (7-day login trend, alert risk distribution, top failed IPs, log severity breakdown).
2. **Login Activity Monitoring** — Tracks live portal logins and simulated events, highlights repeat offenders and suspicious IPs, with search and status filters.
3. **Security Log Analysis** — Uses **Pandas** to parse CSV, JSON, or raw text logs, extract frequencies, status codes, severity counts, and suspicious IPs. Includes a sample dataset at `sample_data/sample_security_logs.csv`.
4. **Network Security Scanner** — Uses Python **Socket** (with authorization confirmation and port caps) to check host availability, detect open TCP ports, grab non-intrusive banners, and assign risk levels.
5. **Website Security Checker** — Uses **Requests** to inspect HTTP response status, HTTPS usage, latency, server banners, and 8 protective security headers, calculating a 0–100 score and A–F grade.
6. **Suspicious Activity Detection** — Configurable rule engine evaluating logins, logs, network scans, and website checks to classify risks into **Low**, **Medium**, and **High** levels.
7. **Report Generation** — Generates downloadable **CSV reports** across all modules plus a printable executive security report.

## Quick Start

```powershell
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run CyberShield
python app.py
```

Open **http://127.0.0.1:5000** in your browser.

### Default Demo Credentials
- **Username:** `admin`
- **Password:** `Admin@123`

The SQLite database (`data/cybershield.db`) is created automatically on first launch and seeded with sample monitoring records so every dashboard chart and module works immediately.

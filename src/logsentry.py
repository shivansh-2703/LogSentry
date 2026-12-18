"""Core parsing and transparent heuristic detection for LogSentry."""
from dataclasses import dataclass
from io import BytesIO, StringIO
import re
import pandas as pd

REQUIRED = {"timestamp", "ip", "method", "path", "status"}
SUSPICIOUS_PATH = re.compile(r"(?:\.env|wp-admin|phpmyadmin|\.git|\.\./|/etc/passwd|/admin(?:/|$))", re.I)

@dataclass
class Analysis:
    events: pd.DataFrame
    alerts: pd.DataFrame


def load_csv(source) -> pd.DataFrame:
    """Load and normalize a CSV upload. Raises ValueError for invalid schemas."""
    df = pd.read_csv(source)
    df.columns = [str(c).strip().lower() for c in df.columns]
    missing = REQUIRED - set(df.columns)
    if missing:
        raise ValueError("Missing required columns: " + ", ".join(sorted(missing)))
    if "user_agent" not in df.columns:
        df["user_agent"] = "Unknown"
    if "response_bytes" not in df.columns:
        df["response_bytes"] = 0
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    df["status"] = pd.to_numeric(df["status"], errors="coerce")
    df = df.dropna(subset=["timestamp", "status", "ip", "path", "method"]).copy()
    df["status"] = df["status"].astype(int)
    df["ip"] = df["ip"].astype(str)
    df["path"] = df["path"].astype(str)
    df["method"] = df["method"].astype(str).str.upper()
    return df.sort_values("timestamp").reset_index(drop=True)


def make_sample_logs() -> pd.DataFrame:
    """Create deterministic synthetic events for a safe product demo."""
    rows = []
    base = pd.Timestamp("2026-12-18T02:00:00Z")
    normal_ips = ["198.51.100.10", "198.51.100.11", "198.51.100.12", "203.0.113.8"]
    paths = ["/", "/products", "/login", "/about", "/api/status", "/assets/app.css"]
    for i in range(90):
        rows.append({"timestamp": base + pd.Timedelta(minutes=i*2), "ip": normal_ips[i % len(normal_ips)],
                     "method": "GET" if i % 5 else "POST", "path": paths[i % len(paths)],
                     "status": 200 if i % 9 else 304, "user_agent": "Mozilla/5.0 (Demo Browser)", "response_bytes": 1200 + i*7})
    # Synthetic patterns deliberately included to demonstrate detections.
    for i in range(7):
        rows.append({"timestamp": base + pd.Timedelta(minutes=8, seconds=i*12), "ip": "203.0.113.42", "method": "POST", "path": "/login", "status": 401, "user_agent": "DemoClient/1.0", "response_bytes": 320})
    for i, path in enumerate(["/.env", "/.git/config", "/wp-admin", "/phpmyadmin", "/admin/login", "/etc/passwd", "/../../config"]):
        rows.append({"timestamp": base + pd.Timedelta(minutes=40, seconds=i*8), "ip": "192.0.2.77", "method": "GET", "path": path, "status": 404, "user_agent": "ResearchScanner/0.1", "response_bytes": 180})
    for i in range(36):
        rows.append({"timestamp": base + pd.Timedelta(minutes=90, seconds=i*4), "ip": "198.51.100.88", "method": "GET", "path": "/api/search", "status": 200 if i % 4 else 500, "user_agent": "DemoLoadClient/2.0", "response_bytes": 900})
    df = pd.DataFrame(rows)
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    return df.sort_values("timestamp").reset_index(drop=True)


def analyze_logs(events: pd.DataFrame) -> Analysis:
    """Apply explainable heuristics and return one row per finding."""
    df = events.copy()
    if df.empty:
        return Analysis(df, pd.DataFrame(columns=["severity", "rule", "ip", "evidence", "recommendation"]))
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)
    alerts = []
    def add(severity, rule, ip, evidence, recommendation):
        alerts.append({"severity": severity, "rule": rule, "ip": str(ip), "evidence": evidence, "recommendation": recommendation})

    auth = df[df["status"].isin([401, 403])].groupby("ip").size()
    for ip, count in auth[auth >= 5].items():
        add("High", "Repeated authentication failures", ip, f"{int(count)} responses with status 401/403", "Review authentication events and apply rate limiting where appropriate.")

    probes = df[df["path"].astype(str).str.contains(SUSPICIOUS_PATH, na=False)]
    for ip, group in probes.groupby("ip"):
        sev = "Critical" if len(group) >= 5 else "High"
        add(sev, "Sensitive-path probing", ip, f"{len(group)} requests for paths matching sensitive-file/admin patterns", "Validate whether these requests are expected; review edge and application access controls.")

    timed = df.sort_values("timestamp").set_index("timestamp")
    for ip, group in timed.groupby("ip"):
        counts = group["ip"].rolling("5min").count()
        peak = int(counts.max()) if len(counts) else 0
        if peak >= 30:
            add("High", "High request burst", ip, f"Peak of {peak} requests in a rolling 5-minute window", "Check for automation or abusive traffic; consider adaptive throttling.")

    errors = df[df["status"].between(500, 599)].groupby("ip").size()
    for ip, count in errors[errors >= 5].items():
        add("Medium", "Repeated server errors", ip, f"{int(count)} responses with status 5xx", "Correlate timestamps with application and infrastructure error logs.")

    out = pd.DataFrame(alerts, columns=["severity", "rule", "ip", "evidence", "recommendation"])
    if not out.empty:
        order = {"Critical": 0, "High": 1, "Medium": 2}
        out["_order"] = out["severity"].map(order)
        out = out.sort_values(["_order", "ip", "rule"]).drop(columns="_order").reset_index(drop=True)
    return Analysis(df, out)

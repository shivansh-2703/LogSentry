from pathlib import Path
import sys
import pandas as pd
import streamlit as st
import plotly.express as px

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "src"))
from logsentry import analyze_logs, load_csv, make_sample_logs

st.set_page_config(page_title="LogSentry | Security Insights", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
:root { --ink:#e8eef8; --muted:#93a4bd; --panel:#111c2e; --line:#263650; }
.stApp { background: radial-gradient(circle at 12% 0%, #172a45 0, #0a1220 42%, #080e19 100%); color:var(--ink); }
[data-testid="stSidebar"] { background:#0c1727; border-right:1px solid #263650; }
.block-container { padding-top:2rem; max-width:1450px; }
.hero { padding:24px 28px; border:1px solid #2b4262; border-radius:18px; background:linear-gradient(120deg,rgba(31,57,88,.85),rgba(15,27,45,.85)); margin-bottom:20px; }
.hero h1 { margin:0; font-size:2.25rem; letter-spacing:-1px; }
.hero p { color:#a9bad1; margin:.45rem 0 0; }
.metric { background:rgba(17,28,46,.88); border:1px solid #263650; border-radius:14px; padding:15px 18px; }
.metric-label { color:#93a4bd; font-size:.82rem; }
.metric-value { font-size:1.75rem; font-weight:700; margin-top:3px; }
.small-note { color:#93a4bd; font-size:.85rem; }
section[data-testid="stFileUploader"] { border:1px dashed #456080; border-radius:12px; padding:8px; }
</style>
<div class="hero">
  <h1>🛡️ LogSentry</h1>
  <p>Turn raw web-server logs into actionable security insights. Detect suspicious patterns, investigate IPs, and export incident reports.</p>
</div>
""", unsafe_allow_html=True)

with st.sidebar:
    st.markdown("## Data source")
    uploaded = st.file_uploader("Upload a CSV log file", type=["csv"], help="Required columns: timestamp, ip, method, path, status. user_agent and response_bytes are optional.")
    use_sample = st.toggle("Use included demo dataset", value=uploaded is None)
    st.divider()
    st.markdown("### Detection rules")
    st.caption("Transparent, rule-based checks — no external API or API key required.")
    st.markdown("- Repeated authentication failures\n- Suspicious path probing\n- High request bursts\n- Server-error spikes")
    st.divider()
    st.caption("LogSentry · Portfolio project · Local analysis")

try:
    if uploaded is not None:
        df = load_csv(uploaded)
        source_label = uploaded.name
    elif use_sample:
        df = make_sample_logs()
        source_label = "Included demo dataset"
    else:
        st.info("Upload a CSV file or enable the demo dataset in the sidebar.")
        st.stop()
except Exception as exc:
    st.error(f"Could not read this file: {exc}")
    st.stop()

result = analyze_logs(df)
clean = result.events
alerts = result.alerts

# Filters
st.markdown(f"**Source:** `{source_label}` &nbsp; · &nbsp; **Records loaded:** {len(clean):,}")
left, right = st.columns([1, 2])
with left:
    status_options = sorted(clean["status"].dropna().astype(str).unique().tolist())
    selected_status = st.multiselect("Filter by HTTP status", status_options, default=status_options)
with right:
    search_ip = st.text_input("Find an IP address", placeholder="e.g. 203.0.113.42")
filtered = clean[clean["status"].astype(str).isin(selected_status)]
if search_ip.strip():
    filtered = filtered[filtered["ip"].astype(str).str.contains(search_ip.strip(), regex=False)]

# KPI row
critical = int((alerts["severity"] == "Critical").sum()) if not alerts.empty else 0
high = int((alerts["severity"] == "High").sum()) if not alerts.empty else 0
unique_ips = clean["ip"].nunique()
error_rate = (clean["status"].astype(int).ge(400).mean() * 100) if len(clean) else 0
kpis = [("TOTAL REQUESTS", f"{len(clean):,}"), ("UNIQUE IPs", f"{unique_ips:,}"), ("ALERTS GENERATED", f"{len(alerts):,}"), ("CRITICAL / HIGH", f"{critical} / {high}"), ("4xx + 5xx RATE", f"{error_rate:.1f}%")]
cols = st.columns(5)
for col, (label, value) in zip(cols, kpis):
    with col:
        st.markdown(f'<div class="metric"><div class="metric-label">{label}</div><div class="metric-value">{value}</div></div>', unsafe_allow_html=True)

st.markdown("## Security overview")
chart1, chart2 = st.columns(2)
with chart1:
    status_counts = clean["status"].astype(str).value_counts().sort_index().rename_axis("HTTP status").reset_index(name="Requests")
    fig = px.bar(status_counts, x="HTTP status", y="Requests", color="HTTP status", title="HTTP response distribution", template="plotly_dark")
    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", showlegend=False, margin=dict(l=10,r=10,t=50,b=10))
    st.plotly_chart(fig, use_container_width=True)
with chart2:
    timeline = clean.copy()
    timeline["minute"] = timeline["timestamp"].dt.floor("5min")
    timeline = timeline.groupby("minute").size().reset_index(name="Requests")
    fig = px.area(timeline, x="minute", y="Requests", title="Request volume over time (5-minute buckets)", template="plotly_dark")
    fig.update_traces(line=dict(width=2))
    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", margin=dict(l=10,r=10,t=50,b=10))
    st.plotly_chart(fig, use_container_width=True)

st.markdown("## Detected security alerts")
if alerts.empty:
    st.success("No suspicious patterns matched the current detection rules.")
else:
    severity_filter = st.multiselect("Severity", ["Critical", "High", "Medium"], default=["Critical", "High", "Medium"])
    visible_alerts = alerts[alerts["severity"].isin(severity_filter)]
    st.dataframe(visible_alerts, use_container_width=True, hide_index=True,
                 column_config={"severity": st.column_config.TextColumn("Severity"), "evidence": st.column_config.TextColumn("Evidence", width="large")})
    report = visible_alerts.to_csv(index=False).encode("utf-8")
    st.download_button("⬇️ Download filtered alert report", report, "logsentry_alert_report.csv", "text/csv")

st.markdown("## IP investigation")
if not alerts.empty:
    ip_summary = alerts.groupby("ip").agg(alert_count=("rule", "count"), highest_severity=("severity", "first"), findings=("rule", lambda x: ", ".join(sorted(set(x))))).reset_index().sort_values("alert_count", ascending=False)
    st.dataframe(ip_summary, use_container_width=True, hide_index=True)
else:
    st.caption("IP investigation summary appears when alerts are detected.")

st.markdown("## Filtered log events")
st.dataframe(filtered.sort_values("timestamp", ascending=False), use_container_width=True, hide_index=True)
st.download_button("⬇️ Export filtered events", filtered.to_csv(index=False).encode("utf-8"), "logsentry_filtered_events.csv", "text/csv")
st.markdown('<p class="small-note">Note: LogSentry is a defensive triage aid. Alerts are heuristic indicators, not proof of an intrusion. Validate findings against your environment and retention policies.</p>', unsafe_allow_html=True)

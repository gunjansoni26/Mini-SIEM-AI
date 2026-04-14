from __future__ import annotations

import os
import random
import threading
import time
from datetime import datetime

import pandas as pd
import plotly.express as px
import streamlit as st
from streamlit_autorefresh import st_autorefresh

from engine.detector import detect_alerts
from engine.parser import parse_log_file
from engine.responder import suggest_response

# =========================================================
# CONFIG
# =========================================================
LOG_FILE = "data/sample_logs.txt"
AUTO_LOG_INTERVAL_SECONDS = 3
AUTO_REFRESH_MS = 3000

st.set_page_config(
    page_title="Mini SIEM Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Auto-refresh whole app
st_autorefresh(interval=AUTO_REFRESH_MS, key="mini_siem_auto_refresh")

# =========================================================
# STYLING
# =========================================================
st.markdown(
    """
    <style>
    html, body, [class*="css"] {
        font-family: 'Segoe UI', sans-serif;
    }

    .stApp {
        background: linear-gradient(-45deg, #050816, #0b1220, #111827, #1e1b4b);
        background-size: 400% 400%;
        animation: gradientMove 14s ease infinite;
        color: #f8fafc;
        overflow-x: hidden;
    }

    @keyframes gradientMove {
        0% { background-position: 0% 50%; }
        50% { background-position: 100% 50%; }
        100% { background-position: 0% 50%; }
    }

    .bg-orb {
        position: fixed;
        border-radius: 999px;
        filter: blur(75px);
        opacity: 0.22;
        z-index: -1;
        animation: floatOrb 16s ease-in-out infinite alternate;
    }

    .orb1 {
        width: 300px;
        height: 300px;
        top: 8%;
        left: 5%;
        background: #3b82f6;
    }

    .orb2 {
        width: 260px;
        height: 260px;
        top: 20%;
        right: 8%;
        background: #8b5cf6;
        animation-duration: 18s;
    }

    .orb3 {
        width: 240px;
        height: 240px;
        bottom: 10%;
        left: 30%;
        background: #ec4899;
        animation-duration: 20s;
    }

    @keyframes floatOrb {
        0% { transform: translateY(0px) translateX(0px) scale(1); }
        50% { transform: translateY(-30px) translateX(18px) scale(1.05); }
        100% { transform: translateY(25px) translateX(-15px) scale(0.96); }
    }

    .hero-card {
        background: linear-gradient(135deg, rgba(59,130,246,0.18), rgba(168,85,247,0.18), rgba(236,72,153,0.10));
        border: 1px solid rgba(255,255,255,0.10);
        border-radius: 28px;
        padding: 28px;
        margin-bottom: 1.2rem;
        box-shadow: 0 10px 35px rgba(0,0,0,0.35);
        backdrop-filter: blur(12px);
        -webkit-backdrop-filter: blur(12px);
    }

    .main-title {
        font-size: 3rem;
        font-weight: 800;
        color: #f8fafc;
        margin-bottom: 0.3rem;
        text-shadow: 0 0 14px rgba(99,102,241,0.35);
    }

    .subtitle {
        color: #cbd5e1;
        font-size: 1.05rem;
        margin-bottom: 0.6rem;
    }

    .small-note {
        color: #94a3b8;
        font-size: 0.92rem;
    }

    .live-badge {
        display: inline-block;
        padding: 6px 12px;
        border-radius: 999px;
        background: rgba(34,197,94,0.18);
        border: 1px solid rgba(34,197,94,0.35);
        color: #86efac;
        font-weight: 700;
        margin-top: 10px;
    }

    .metric-box {
        background: rgba(255,255,255,0.05);
        border: 1px solid rgba(255,255,255,0.08);
        border-radius: 20px;
        padding: 18px;
        text-align: center;
        box-shadow: 0 8px 20px rgba(0,0,0,0.20);
        margin-bottom: 0.8rem;
    }

    .metric-title {
        color: #cbd5e1;
        font-size: 0.95rem;
        margin-bottom: 0.3rem;
    }

    .metric-value {
        font-size: 1.9rem;
        font-weight: 800;
        color: #f8fafc;
    }

    .glass-card {
        background: rgba(255,255,255,0.06);
        border: 1px solid rgba(255,255,255,0.10);
        border-radius: 24px;
        padding: 22px;
        box-shadow: 0 8px 30px rgba(0,0,0,0.30);
        backdrop-filter: blur(12px);
        -webkit-backdrop-filter: blur(12px);
        margin-bottom: 1rem;
    }

    .section-title {
        font-size: 1.25rem;
        font-weight: 700;
        color: #f8fafc;
        margin-bottom: 0.4rem;
    }

    .alert-card {
        background: rgba(255,255,255,0.05);
        border-left: 5px solid #3b82f6;
        border-radius: 16px;
        padding: 16px;
        margin-bottom: 12px;
    }

    .alert-critical { border-left-color: #ef4444; }
    .alert-high { border-left-color: #f97316; }
    .alert-medium { border-left-color: #eab308; }
    .alert-low { border-left-color: #22c55e; }

    .severity-critical { color: #ef4444; font-weight: 800; }
    .severity-high { color: #f97316; font-weight: 800; }
    .severity-medium { color: #eab308; font-weight: 800; }
    .severity-low { color: #22c55e; font-weight: 800; }
    </style>

    <div class="bg-orb orb1"></div>
    <div class="bg-orb orb2"></div>
    <div class="bg-orb orb3"></div>
    """,
    unsafe_allow_html=True,
)

# =========================================================
# HELPERS
# =========================================================
def ensure_log_file() -> None:
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, "w", encoding="utf-8"):
            pass


def append_log_line(line: str) -> None:
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def generate_demo_event() -> str:
    templates = [
        "INFO User login successful for user=alice ip=192.168.1.10",
        "WARNING Failed login attempt for user=admin ip=45.33.21.9",
        "WARNING Failed login attempt for user=root ip=91.22.11.9",
        "ALERT Possible brute force detected for user=admin ip=45.33.21.9",
        "CRITICAL Privilege escalation attempt detected for user=bob ip=172.16.5.20",
        "ALERT Malware signature detected in file=/tmp/payload.exe user=carol ip=10.0.0.15",
        "WARNING Suspicious PowerShell command executed by user=dave ip=10.10.1.7",
        "CRITICAL Ransomware keyword detected in process=encryptor.exe user=eve ip=88.23.4.5",
        "INFO File accessed user=alice file=/home/alice/report.pdf ip=192.168.1.10",
        "WARNING Failed login attempt for user=finance ip=203.44.19.7",
        "ALERT Possible brute force detected for user=root ip=91.22.11.9",
    ]
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return f"{now} {random.choice(templates)}"


def log_generator_loop() -> None:
    while True:
        if st.session_state.get("auto_logs_enabled", True):
            append_log_line(generate_demo_event())
        time.sleep(AUTO_LOG_INTERVAL_SECONDS)


def start_background_log_generator() -> None:
    if st.session_state.get("generator_started", False):
        return

    thread = threading.Thread(target=log_generator_loop, daemon=True)
    thread.start()
    st.session_state.generator_started = True


def load_alerts() -> pd.DataFrame:
    ensure_log_file()
    try:
        events = parse_log_file(LOG_FILE)
        alerts = detect_alerts(events)
        return pd.DataFrame(alerts)
    except Exception as exc:
        st.error(f"Failed to load logs: {exc}")
        return pd.DataFrame(
            columns=["timestamp", "level", "message", "user", "ip", "severity", "score", "reason"]
        )


def clear_logs() -> None:
    with open(LOG_FILE, "w", encoding="utf-8"):
        pass

# =========================================================
# SESSION STATE DEFAULTS
# =========================================================
if "auto_logs_enabled" not in st.session_state:
    st.session_state.auto_logs_enabled = True

ensure_log_file()
start_background_log_generator()

df = load_alerts()

# =========================================================
# SIDEBAR
# =========================================================
with st.sidebar:
    st.title("🛡️ Mini SIEM")
    st.caption("Fully Automatic Near Real-Time SOC Dashboard")
    st.markdown("---")

    auto_logs = st.toggle("Auto-generate logs", value=st.session_state.auto_logs_enabled)
    st.session_state.auto_logs_enabled = auto_logs

    if st.button("Add One Demo Threat"):
        append_log_line(generate_demo_event())
        st.success("One new event added.")

    if st.button("Clear Log File"):
        clear_logs()
        st.success("Log file cleared.")

    st.markdown("---")
    st.write(f"Log generation: every **{AUTO_LOG_INTERVAL_SECONDS} sec**")
    st.write(f"Dashboard refresh: every **{AUTO_REFRESH_MS // 1000} sec**")

# =========================================================
# HERO
# =========================================================
st.markdown(
    f"""
    <div class="hero-card">
        <div class="main-title">Mini SIEM Dashboard</div>
        <div class="subtitle">
            AI Log Analyzer + SOC Automation for modern security monitoring.
        </div>
        <div class="small-note">
            This app automatically generates demo security events in the background and refreshes the dashboard every
            {AUTO_REFRESH_MS // 1000} seconds. No second script is required.
        </div>
        <div class="live-badge">● FULLY AUTOMATIC DEMO MODE</div>
    </div>
    """,
    unsafe_allow_html=True,
)

# =========================================================
# METRICS
# =========================================================
total_events = len(df)
critical_count = len(df[df["severity"] == "Critical"]) if not df.empty else 0
high_count = len(df[df["severity"] == "High"]) if not df.empty else 0
medium_count = len(df[df["severity"] == "Medium"]) if not df.empty else 0
low_count = len(df[df["severity"] == "Low"]) if not df.empty else 0

m1, m2, m3, m4, m5 = st.columns(5)
with m1:
    st.markdown(f'<div class="metric-box"><div class="metric-title">Total Events</div><div class="metric-value">{total_events}</div></div>', unsafe_allow_html=True)
with m2:
    st.markdown(f'<div class="metric-box"><div class="metric-title">Critical</div><div class="metric-value">{critical_count}</div></div>', unsafe_allow_html=True)
with m3:
    st.markdown(f'<div class="metric-box"><div class="metric-title">High</div><div class="metric-value">{high_count}</div></div>', unsafe_allow_html=True)
with m4:
    st.markdown(f'<div class="metric-box"><div class="metric-title">Medium</div><div class="metric-value">{medium_count}</div></div>', unsafe_allow_html=True)
with m5:
    st.markdown(f'<div class="metric-box"><div class="metric-title">Low</div><div class="metric-value">{low_count}</div></div>', unsafe_allow_html=True)

# =========================================================
# CHART
# =========================================================
st.markdown('<div class="glass-card">', unsafe_allow_html=True)
st.markdown('<div class="section-title">Threat Overview</div>', unsafe_allow_html=True)

if df.empty:
    st.info("No events yet.")
else:
    severity_counts = df["severity"].value_counts().reset_index()
    severity_counts.columns = ["severity", "count"]

    fig_bar = px.bar(
        severity_counts,
        x="severity",
        y="count",
        color="severity",
        title="Alert Severity Distribution",
    )
    fig_bar.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font_color="white",
    )
    st.plotly_chart(fig_bar, use_container_width=True)

st.markdown('</div>', unsafe_allow_html=True)

# =========================================================
# TABLE
# =========================================================
st.markdown('<div class="glass-card">', unsafe_allow_html=True)
st.markdown('<div class="section-title">Live Event & Alert Table</div>', unsafe_allow_html=True)

if df.empty:
    st.info("Waiting for logs...")
else:
    st.dataframe(df.sort_values("timestamp", ascending=False), use_container_width=True, hide_index=True)

st.markdown('</div>', unsafe_allow_html=True)

# =========================================================
# RESPONSES
# =========================================================
st.markdown('<div class="glass-card">', unsafe_allow_html=True)
st.markdown('<div class="section-title">Suggested SOC Responses</div>', unsafe_allow_html=True)

if df.empty:
    st.info("No alerts yet.")
else:
    live_alerts = df[df["severity"].isin(["Critical", "High", "Medium"])].sort_values(
        "timestamp", ascending=False
    )

    for _, row in live_alerts.iterrows():
        sev_class = row["severity"].lower()
        st.markdown(
            f"""
            <div class="alert-card alert-{sev_class}">
                <b>{row['timestamp']}</b><br><br>
                <b>User:</b> {row['user']}<br>
                <b>IP:</b> {row['ip']}<br>
                <b>Severity:</b> <span class="severity-{sev_class}">{row['severity']}</span><br>
                <b>Reason:</b> {row['reason']}<br>
                <b>Message:</b> {row['message']}<br>
                <b>Recommended Response:</b> {suggest_response(row['severity'])}
            </div>
            """,
            unsafe_allow_html=True,
        )

st.markdown('</div>', unsafe_allow_html=True)

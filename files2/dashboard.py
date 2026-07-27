
import streamlit as st
import pandas as pd
import plotly.graph_objects as go
from datetime import datetime
import numpy as np
import time
import os
 
from predictor         import predict
from risk_engine       import get_risk
from alert_engine      import get_alert
from prevention_engine import get_prevention
 
st.set_page_config(
    page_title="CyberSentinel IDS",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)
 
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
 
/* CHANGED: dark navy background */
.stApp { background:#0f172a !important; }
#MainMenu,footer,header { visibility:hidden; }
section[data-testid="stSidebar"] { display:none; }
.block-container { max-width:1600px; padding:2rem 3rem !important; }
h1,h2,h3,h4,h5,h6 { color:#e2e8f0 !important; font-weight:700 !important; }
 
[data-testid="metric-container"] {
    background:#1e293b !important;
    border:1px solid rgba(99,102,241,0.30) !important;
    border-radius:14px !important;
    padding:18px !important;
    box-shadow:0 2px 12px rgba(0,0,0,0.40);
}
[data-testid="stMetricLabel"] {
    color:#94a3b8 !important; font-size:14px !important;
    font-weight:600 !important; font-family:'Inter',sans-serif !important;
    text-transform:uppercase !important; letter-spacing:1px !important;
}
[data-testid="stMetricValue"] {
    color:#f1f5f9 !important; font-size:34px !important;
    font-weight:700 !important; font-family:'Inter',sans-serif !important;
}
/* Dataframe outer container */
[data-testid="stDataFrame"] {
    background:#1e293b !important;
    border:1px solid rgba(99,102,241,0.30) !important;
    border-radius:12px !important;
    overflow:hidden !important;
}
/* The iframe that holds the actual table */
[data-testid="stDataFrame"] iframe {
    background:#1e293b !important;
    color-scheme: dark !important;
}
/* Glide data grid (Streamlit's internal table renderer) */
[data-testid="stDataFrame"] > div {
    background:#1e293b !important;
}
.dvn-scroller, .dvn-stack {
    background:#1e293b !important;
}
/* Force dark on the canvas-based dataframe wrapper */
[data-testid="stDataFrame"] [class*="wrapper"] {
    background:#1e293b !important;
}
[data-testid="stDataFrame"] [class*="gdg"] {
    background:#1e293b !important;
    color:#cbd5e1 !important;
}
.stButton>button {
    background:linear-gradient(135deg,#2563eb,#7c3aed) !important;
    color:white !important; border:none !important;
    border-radius:10px !important; font-size:15px !important;
    font-weight:600 !important; padding:12px 24px !important;
}
.stButton>button:hover { transform:translateY(-2px); }
.stAlert { border-radius:12px !important; font-size:14px !important; font-weight:600 !important; }
details {
    background:#1e293b !important;
    border:1px solid rgba(99,102,241,0.30) !important;
    border-radius:12px !important; padding:12px !important;
}
.eyebrow {
    color:#818cf8 !important; font-size:14px !important; font-weight:700 !important;
    text-transform:uppercase !important; letter-spacing:2px !important;
    font-family:'Inter',sans-serif !important; margin-top:10px !important;
    margin-bottom:15px !important; border-bottom:1px solid rgba(99,102,241,0.25);
    padding-bottom:8px;
}
.live-dot {
    display:inline-block; width:8px; height:8px; border-radius:50%;
    background:#10b981; margin-right:6px; animation:blink 2s infinite;
}
@keyframes blink { 0%{opacity:1} 50%{opacity:.3} 100%{opacity:1} }
hr { border-color:rgba(99,102,241,0.20) !important; }
p,span,label,div { color:#cbd5e1; }
</style>
""", unsafe_allow_html=True)
 
 
def make_layout(title_text, height, xaxis=None, yaxis=None, showlegend=False):
    layout = dict(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter, sans-serif", color="#94a3b8", size=11),
        margin=dict(l=10, r=10, t=40, b=10),
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(size=10, color="#94a3b8")),
        title=dict(text=title_text, font=dict(size=12, color="#94a3b8")),
        height=height, showlegend=showlegend,
    )
    if xaxis: layout["xaxis"] = xaxis
    if yaxis: layout["yaxis"] = yaxis
    return layout
 
 
GRID  = dict(gridcolor="rgba(99,102,241,0.15)", zeroline=False, linecolor="rgba(99,102,241,0.20)", color="#94a3b8")
CLEAN = dict(gridcolor="rgba(0,0,0,0)", zeroline=False, tickfont=dict(size=10, color="#94a3b8"))
 
 
def get_threat_score(risk, alert):
    level = {"SAFE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    k     = next((k for k in level if k in alert.upper()), "SAFE")
    return round(min(risk * 0.7 + level[k] * 7.5, 100), 2)
 
 
# ── Header ───────────────────────────────────────────────────────────────────
st.markdown("""
<div style="display:flex;align-items:center;justify-content:space-between;
            border-bottom:0.5px solid rgba(99,102,241,0.30);
            padding-bottom:18px;margin-bottom:24px">
  <div style="display:flex;align-items:center;gap:12px">
    <div style="width:38px;height:38px;border-radius:9px;
                background:linear-gradient(135deg,#4f46e5,#7c3aed);
                display:flex;align-items:center;justify-content:center">
      <span style="font-size:20px">🛡️</span>
    </div>
    <div>
      <div style="font-size:20px;font-weight:500;color:#f1f5f9">
        CyberSentinel — Real-Time Intrusion Detection System
      </div>
      <div style="font-size:11px;color:#64748b;font-family:'Inter',sans-serif">
        TON-IOT · LightGBM · 10 attack classes
      </div>
    </div>
  </div>
  <div style="background:rgba(16,185,129,0.10);border:0.5px solid rgba(16,185,129,0.4);
              border-radius:20px;padding:4px 14px;
              font-size:11px;font-family:'Inter',sans-serif;color:#10b981">
    <span class="live-dot"></span>LIVE
  </div>
</div>
""", unsafe_allow_html=True)
 
# ── Model Performance ─────────────────────────────────────────────────────────
st.markdown('<div class="eyebrow">Model Performance</div>', unsafe_allow_html=True)
p1, p2, p3, p4 = st.columns(4)
p1.metric("Accuracy",  "99.67%", "LightGBM classifier")
p2.metric("Precision", "99%",    "Low false positive")
p3.metric("Recall",    "99%",    "Low false negative")
p4.metric("F1 Score",  "99%",    "Weighted macro avg")
 
with st.expander("Dataset & model info"):
    st.markdown("""
| Field | Value |
|---|---|
| Dataset | TON-IOT |
| Model | LightGBM |
| Attack classes | 10 |
 
| Inference speed | ~0.2 s / packet |
""")
 
st.divider()
 
# ── Dataset ───────────────────────────────────────────────────────────────────
CSV_PATH = "test_data.csv"
st.markdown('<div class="eyebrow">Dataset</div>', unsafe_allow_html=True)
 
 
@st.cache_data
def load_csv():
    if not os.path.exists(CSV_PATH):
        return None, f"❌ File not found: {CSV_PATH}"
    df        = pd.read_csv(CSV_PATH)
    drop_cols = [c for c in df.columns if c.lower() in ["label", "attack", "prediction", "class"]]
    X         = df.drop(columns=drop_cols, errors="ignore")
    X         = X.apply(pd.to_numeric, errors="coerce").fillna(0)
    return X, None
 
 
X, load_error = load_csv()
 
if load_error:
    st.error(load_error)
    st.stop()
else:
    st.success(f"✅ Loaded `{CSV_PATH}` — {len(X):,} packets · {X.shape[1]} features")
 
st.divider()
 
# ── Session state ─────────────────────────────────────────────────────────────
if "log"          not in st.session_state: st.session_state.log          = []
if "threat_trend" not in st.session_state: st.session_state.threat_trend = []
if "running"      not in st.session_state: st.session_state.running      = False
 
# ── Controls ──────────────────────────────────────────────────────────────────
st.markdown('<div class="eyebrow">Security Operations Center</div>', unsafe_allow_html=True)
 
btn1, btn2, btn3 = st.columns([1, 1, 4])
with btn1:
    start = st.button("▶  Start Monitoring")
with btn2:
    reset = st.button("🔄  Reset")
 
if reset:
    st.session_state.log          = []
    st.session_state.threat_trend = []
    st.session_state.running      = False
    st.rerun()
 
placeholder = st.empty()
 
if start:
    st.session_state.running      = True
    st.session_state.log          = []
    st.session_state.threat_trend = []
 
    for i in range(len(X)):
        row          = X.iloc[[i]]
        current_time = datetime.now().strftime("%H:%M:%S")
 
        try:
            attack, prob, _ = predict(row)
        except Exception as e:
            st.error(f"Prediction error on row {i}: {e}")
            break
 
        risk  = get_risk(prob, attack=attack)
        alert = get_alert(risk)
 
        threat_score = get_threat_score(risk, alert)
 
        prevention = get_prevention(attack)
 
        st.session_state.log.append({
            "Time":        current_time,
            "Packet":      i + 1,
            "Attack":      attack,
            "Risk":        round(risk, 2),
            "Alert":       alert,
            "ThreatScore": threat_score,
        })
        st.session_state.threat_trend.append(threat_score)
 
        log_df = pd.DataFrame(st.session_state.log)
 
        with placeholder.container():
 
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Packets Analyzed", f"{i+1:,}")
            m2.metric("Risk Score", f"{risk:.1f}%",
                      delta="elevated" if risk > 50 else "normal",
                      delta_color="inverse")
 
            alert_parts = alert.split()
            alert_label = alert_parts[-1] if alert_parts else "UNKNOWN"
            m3.metric("Alert Level", alert_label)
 
            m4.metric("Threat Score", f"{threat_score:.1f}/100",
                      delta="critical" if threat_score > 80 else "stable",
                      delta_color="inverse" if threat_score > 80 else "off")
 
            st.markdown(
                f'<p style="font-size:11px;color:#64748b;font-family:Inter,sans-serif;'
                f'margin:4px 0 10px">🕒 {current_time}</p>',
                unsafe_allow_html=True
            )
 
            if   threat_score > 80: st.error(  f"🔴 CRITICAL THREAT — {attack}")
            elif threat_score > 60: st.warning(f"🟠 HIGH THREAT — {attack}")
            elif threat_score > 30: st.info(   f"🟡 MEDIUM THREAT — {attack}")
            else:                   st.success( f"🟢 LOW THREAT — {attack}")
 
            st.divider()
 
            # ── Row 1: Attack Bar (full width) ────────────────────────────────
            attack_count = (
                log_df.groupby("Attack").size()
                .reset_index(name="Count")
                .sort_values("Count", ascending=False)
                .head(5)
                .sort_values("Count", ascending=True)
            )
            fig_bar = go.Figure(go.Bar(
                x=attack_count["Count"], y=attack_count["Attack"],
                orientation="h",
                marker=dict(
                    color=attack_count["Count"],
                    colorscale=[[0.0, "#bfdbfe"], [1.0, "#1d4ed8"]],
                    showscale=False, line=dict(width=0),
                ),
                text=attack_count["Count"],
                textfont=dict(family="Inter", size=10, color="#94a3b8"),
                textposition="outside",
            ))
            fig_bar.update_layout(**make_layout("Top 5 Attack Distribution", 260, GRID, CLEAN))
            st.plotly_chart(fig_bar, use_container_width=True, key=f"bar_{i}")
 
 
            # ── Row 2: Threat Score Line Chart + Pie Chart (NOT donut) ────────
            col_line, col_pie = st.columns([3, 2])
 
            with col_line:
                # CHANGED: Threat score as a dedicated line chart (no area fill, cleaner lines)
                if len(st.session_state.threat_trend) > 1:
                    trend_df = pd.DataFrame({
                        "Packet": range(1, len(st.session_state.threat_trend) + 1),
                        "Score":  st.session_state.threat_trend,
                    })
                    fig_line = go.Figure()
                    fig_line.add_hrect(y0=80, y1=100, fillcolor="rgba(239,68,68,0.08)",  line_width=0)
                    fig_line.add_hrect(y0=60, y1=80,  fillcolor="rgba(245,158,11,0.08)", line_width=0)
                    fig_line.add_hrect(y0=35, y1=60,  fillcolor="rgba(59,130,246,0.05)", line_width=0)
 
                    # CHANGED: pure line chart — no fill, markers only at data points
                    fig_line.add_trace(go.Scatter(
                        x=trend_df["Packet"], y=trend_df["Score"],
                        mode="lines+markers",
                        line=dict(color="#6366f1", width=2.5, shape="spline"),
                        marker=dict(
                            size=5,
                            color=trend_df["Score"],
                            colorscale=[
                                [0.0,  "#22c55e"],
                                [0.35, "#3b82f6"],
                                [0.60, "#f59e0b"],
                                [1.0,  "#ef4444"],
                            ],
                            cmin=0, cmax=100,
                            line=dict(color="#0f172a", width=1),
                        ),
                        name="Threat Score",
                        hovertemplate="Packet %{x}<br>Score: %{y:.1f}<extra></extra>",
                    ))
                    fig_line.add_hline(y=80, line=dict(color="#ef4444", width=1, dash="dot"),
                                       annotation_text="Critical",
                                       annotation_font=dict(size=10, color="#ef4444"),
                                       annotation_position="top right")
                    fig_line.add_hline(y=60, line=dict(color="#f59e0b", width=1, dash="dot"),
                                       annotation_text="High",
                                       annotation_font=dict(size=10, color="#f59e0b"),
                                       annotation_position="top right")
                    fig_line.add_hline(y=35, line=dict(color="#3b82f6", width=1, dash="dot"),
                                       annotation_text="Medium",
                                       annotation_font=dict(size=10, color="#3b82f6"),
                                       annotation_position="top right")
                    fig_line.update_layout(**make_layout(
                        "Threat Score Over Time", 300,
                        xaxis={**GRID, "title": "Packet #"},
                        yaxis={**GRID, "range": [0, 105], "title": "Score"},
                    ))
                    st.plotly_chart(fig_line, use_container_width=True, key=f"line_{i}")
 
            with col_pie:
                # CHANGED: hole=0 makes it a full pie chart (was hole=0.65 = donut)
                attack_counts = (
                    log_df["Attack"].value_counts().head(5)
                    .reset_index()
                )
                attack_counts.columns = ["Attack", "Count"]
                fig_pie = go.Figure(go.Pie(
                    labels=attack_counts["Attack"],
                    values=attack_counts["Count"],
                    hole=0,                          # CHANGED: 0 = full pie, not donut
                    textinfo="percent+label",
                    textfont=dict(size=10, color="#f1f5f9"),
                    marker=dict(
                        colors=["#1d4ed8", "#7c3aed", "#0891b2", "#059669", "#dc2626"],
                        line=dict(color="#0f172a", width=2)
                    )
                ))
                fig_pie.update_layout(
                    title=dict(text="Top 5 Attack Share (%)", font=dict(size=12, color="#94a3b8")),
                    font=dict(color="#94a3b8"),
                    paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                    showlegend=False,               # labels shown on pie slices directly
                    margin=dict(l=10, r=10, t=40, b=10), height=300,
                )
                st.plotly_chart(fig_pie, use_container_width=True, key=f"pie_{i}")
 
            st.divider()
 
            # ── Prevention Engine ─────────────────────────────────────────────
            st.markdown(
                '<p style="font-size:11px;font-weight:500;color:#94a3b8;'
                'text-transform:uppercase;letter-spacing:.07em;'
                'margin-bottom:6px;font-family:Inter,sans-serif">🛡️ Prevention Engine</p>',
                unsafe_allow_html=True,
            )
            st.markdown(prevention, unsafe_allow_html=True)
 
            st.divider()
 
            # ── Live Log ──────────────────────────────────────────────────────
            st.markdown(
                '<p style="font-size:11px;font-weight:500;color:#94a3b8;'
                'text-transform:uppercase;letter-spacing:.07em;'
                'margin-bottom:6px;font-family:Inter,sans-serif">📜 Live Security Log</p>',
                unsafe_allow_html=True,
            )
            display_df = log_df.tail(20).iloc[::-1].copy()
 
            def alert_badge(alert):
                a = alert.upper()
                if "CRITICAL" in a: return '<span style="color:#fca5a5;font-weight:600">🔴 CRITICAL</span>'
                elif "HIGH"   in a: return '<span style="color:#fdba74;font-weight:600">🟠 HIGH</span>'
                elif "MEDIUM" in a: return '<span style="color:#fde68a;font-weight:600">🟡 MEDIUM</span>'
                elif "LOW"    in a: return '<span style="color:#93c5fd;font-weight:600">🔵 LOW</span>'
                else:               return '<span style="color:#86efac;font-weight:600">🟢 SAFE</span>'
 
            def risk_color(r):
                if r >= 80:   c = "#fca5a5"
                elif r >= 60: c = "#fdba74"
                elif r >= 35: c = "#fde68a"
                else:         c = "#86efac"
                return f'<span style="color:{c};font-weight:600">{r:.2f}%</span>'
 
            rows_html = ""
            for _, rd in display_df.iterrows():
                rows_html += f"""<tr style="border-bottom:1px solid rgba(99,102,241,0.12)">
  <td style="padding:10px 14px;color:#94a3b8;font-size:13px">{rd["Time"]}</td>
  <td style="padding:10px 14px;color:#818cf8;font-size:13px;text-align:right">{int(rd["Packet"])}</td>
  <td style="padding:10px 14px;color:#e2e8f0;font-size:13px;font-weight:500">{rd["Attack"]}</td>
  <td style="padding:10px 14px;font-size:13px">{risk_color(rd["Risk"])}</td>
  <td style="padding:10px 14px;font-size:13px">{alert_badge(rd["Alert"])}</td>
  <td style="padding:10px 14px;color:#cbd5e1;font-size:13px">{rd["ThreatScore"]:.1f}</td>
</tr>"""
 
            table_html = f"""<div style="background:#1e293b;border:1px solid rgba(99,102,241,0.30);border-radius:12px;overflow:hidden;width:100%">
<table style="width:100%;border-collapse:collapse;font-family:Inter,sans-serif">
<thead><tr style="background:#0f172a;border-bottom:1px solid rgba(99,102,241,0.30)">
  <th style="padding:10px 14px;color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:1px;text-align:left">Time</th>
  <th style="padding:10px 14px;color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:1px;text-align:right">Packet</th>
  <th style="padding:10px 14px;color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:1px;text-align:left">Attack Type</th>
  <th style="padding:10px 14px;color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:1px;text-align:left">Risk</th>
  <th style="padding:10px 14px;color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:1px;text-align:left">Alert</th>
  <th style="padding:10px 14px;color:#64748b;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:1px;text-align:left">Threat Score</th>
</tr></thead>
<tbody>{rows_html}</tbody>
</table></div>"""
            st.markdown(table_html, unsafe_allow_html=True)
 
        time.sleep(0.2)
 
    st.divider()
    if st.session_state.log:
        final_log_df = pd.DataFrame(st.session_state.log)
        st.download_button(
            label="📄 Download Security Report",
            data=final_log_df.to_csv(index=False),
            file_name=f"IDS_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv",
            key="dl_final",
        )
 
else:
    if st.session_state.log:
        st.info(f"Showing last run — {len(st.session_state.log)} packets analyzed.")
        prev_df = pd.DataFrame(st.session_state.log)
        st.download_button(
            label="📄 Download Last Report",
            data=prev_df.to_csv(index=False),
            file_name=f"IDS_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv",
            key="dl_prev",
        )
    else:
        st.info("Click **▶ Start Monitoring** to begin.")
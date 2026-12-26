
import streamlit as st
import pandas as pd
import plotly.graph_objects as go
from datetime import datetime
from ipaddress import ip_address
import time

# ==========================================
# 1. Page Configuration
# ==========================================

st.set_page_config(
    page_title="VESPER | Security Monitor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ==========================================
# 2. Custom CSS
# ==========================================

st.markdown("""
<style>
    .block-container {
        padding-top: 2.5rem;
        padding-bottom: 1rem;
        max-width: 1500px;
    }

    h1 {
        font-size: 2.1rem !important;
        padding-bottom: 0 !important;
    }

    h2 {
        font-size: 1.3rem !important;
    }

    h3 {
        font-size: 1.1rem !important;
    }

    div[data-testid="stMetricValue"] {
        font-size: 1.45rem !important;
    }

    div[data-testid="stMetricValue"] > div {
        overflow: visible;
        white-space: normal;
        overflow-wrap: anywhere;
    }

    div[data-testid="stMetric"] {
        background-color: #172033;
        border: 1px solid #334155;
        padding: 14px;
        border-radius: 10px;
    }

    div[data-testid="stButton"] button {
        min-height: 42px;
        border-radius: 7px;
    }

    hr {
        margin-top: 0.7rem !important;
        margin-bottom: 0.7rem !important;
    }
</style>
""", unsafe_allow_html=True)

# ==========================================
# 3. Session State
# ==========================================

def initial_state():
    return {
        "status": "Standby",
        "model_ready": False,
        "monitoring": False,
        "simulation": False,
        "training_progress": 0,
        "score": None,
        "history": [],
        "logs": [],
        "trained_config": None
    }


for key, value in initial_state().items():
    if key not in st.session_state:
        st.session_state[key] = value

s = st.session_state


def add_log(message):
    timestamp = datetime.now().strftime("%H:%M:%S")
    s.logs.append(f"[{timestamp}] {message}")


def add_samples(labels, scenario):
    for label in labels:
        previous = [
            row["Prediction"] for row in s.history
        ]

        recent = (previous + [label])[-window_size:]
        score = sum(recent) / len(recent)

        s.history.append({
            "Timestamp": datetime.now().isoformat(
                timespec="seconds"
            ),
            "Probe": len(s.history) + 1,
            "Prediction": label,
            "Score": score,
            "Status": "Abnormal" if score < 0 else "Normal",
            "Scenario": scenario,
            "Source": "Simulated"
        })

        s.score = score
        s.status = "Abnormal" if score < 0 else "Normal"


# ==========================================
# 4. Sidebar Configuration
# ==========================================

with st.sidebar:
    st.title("Configuration")

    target_ip = st.text_input(
        "Target IP Address",
        value="192.168.56.102",
        disabled=s.monitoring
    )

    training_samples = st.number_input(
        "Training Samples",
        min_value=10,
        max_value=1000,
        value=200,
        step=10,
        disabled=s.monitoring
    )

    window_size = st.number_input(
        "Detection Window",
        min_value=1,
        max_value=100,
        value=10,
        disabled=s.monitoring
    )

    st.text_input(
        "Detection Algorithm",
        value="Local Outlier Factor (LOF)",
        disabled=True
    )

    st.divider()

    st.subheader("System Information")

    st.write("Mode: Prototype")
    st.write("Version: 2.0")
    st.write("Team: 5")

    st.caption(
        "Vesper-based MITM Detection System"
    )

config = (
    target_ip,
    training_samples,
    window_size
)

try:
    ip_address(target_ip)
    valid_ip = True
except ValueError:
    valid_ip = False

if (
    s.model_ready
    and not s.monitoring
    and s.trained_config != config
):
    s.model_ready = False
    s.training_progress = 0
    s.status = "Standby"
    s.score = None
    s.history = []
    add_log("[INFO] Configuration changed. Retraining required.")

# ==========================================
# 5. Header
# ==========================================

st.title("🛡️ VESPER")

st.caption(
    "MAN-IN-THE-MIDDLE DETECTION SYSTEM"
    "  |  ECHO ANALYSIS  |  TEAM 5"
)

st.warning(
    "PROTOTYPE MODE — All results are simulated."
)

if not valid_ip:
    st.error("Please enter a valid IP address.")

# ==========================================
# 6. Network Overview
# ==========================================

m1, m2, m3, m4 = st.columns(
    [1, 1.4, 1, 0.8]
)

m1.metric("Network Status", s.status)
m2.metric("Target Host", target_ip)

m3.metric(
    "Detection Score",
    "N/A" if s.score is None else f"{s.score:+.2f}"
)

m4.metric("Detection Model", "LOF")

if s.status == "Abnormal":
    st.error("SIMULATED ALERT: Possible MITM detected.")

elif s.status == "Normal":
    st.success("SIMULATED STATUS: Network is normal.")

elif s.status == "Ready":
    st.info("Model ready. Start detection to continue.")

elif s.status == "Stopped":
    st.info("Detection stopped.")

else:
    st.info("System standby.")

# ==========================================
# 7. Training Progress
# ==========================================

st.progress(
    s.training_progress / training_samples,
    text=(
        f"Simulated Training Progress: "
        f"{s.training_progress}/{training_samples}"
    )
)

# ==========================================
# 8. Experiment Control
# ==========================================

st.subheader("Experiment Control")

c1, c2, c3 = st.columns(3)

with c1:
    if st.button(
        "▶ Start Training",
        width="stretch",
        disabled=s.monitoring or not valid_ip
    ):
        s.model_ready = False
        s.status = "Training"
        s.history = []
        s.score = None
        s.training_progress = 0

        add_log("[TRAINING] Simulated training started.")

        progress = st.progress(0)

        for step in range(1, 21):
            time.sleep(0.04)

            s.training_progress = int(
                training_samples * step / 20
            )

            progress.progress(step / 20)

        s.model_ready = True
        s.trained_config = config
        s.status = "Ready"

        add_log("[TRAINING] Simulated model ready.")

        st.rerun()

with c2:
    if st.button(
        "▶ Start Detection",
        width="stretch",
        disabled=(
            not s.model_ready
            or s.monitoring
            or not valid_ip
        )
    ):
        s.monitoring = True
        s.simulation = False
        s.history = []

        add_samples(
            [1] * window_size,
            "Baseline"
        )

        add_log("[INFO] Simulated detection started.")

        st.rerun()

with c3:
    if st.button(
        "■ Stop Detection",
        width="stretch",
        disabled=not s.monitoring
    ):
        s.monitoring = False
        s.simulation = False
        s.status = "Stopped"

        add_log("[INFO] Detection stopped.")

        st.rerun()

c4, c5, c6 = st.columns(3)

with c4:
    if st.button(
        "⚠ Start Simulation",
        width="stretch",
        disabled=(
            not s.monitoring
            or s.simulation
        )
    ):
        s.simulation = True

        add_log("[SIMULATION] Anomaly scenario started.")

        add_samples(
            [-1] * window_size,
            "Anomaly Simulation"
        )

        add_log("[ALERT] Simulated MITM warning.")

        st.rerun()

with c5:
    if st.button(
        "Stop Simulation",
        width="stretch",
        disabled=not s.simulation
    ):
        s.simulation = False

        add_samples(
            [1] * window_size,
            "Recovery"
        )

        add_log("[INFO] Simulation stopped.")
        add_log("[INFO] Simulated network recovery.")

        st.rerun()

with c6:
    if st.button(
        "↻ Reset System",
        width="stretch"
    ):
        for key, value in initial_state().items():
            s[key] = value

        st.rerun()

st.divider()

# ==========================================
# 9. Detection Chart and System Logs
# ==========================================

chart_col, log_col = st.columns([1.7, 1])

with chart_col:

    st.subheader("Detection Score")

    df = pd.DataFrame(s.history)

    fig = go.Figure()

    if not df.empty:

        fig.add_trace(
            go.Scatter(
                x=df["Probe"],
                y=df["Score"],
                mode="lines+markers",
                name="Detection Score",
                line=dict(
                    color="#38BDF8",
                    width=3
                ),
                marker=dict(size=5)
            )
        )

    fig.add_hline(
        y=0,
        line_dash="dash",
        line_color="#F59E0B",
        annotation_text="Decision Boundary"
    )

    fig.add_hrect(
        y0=-1.1,
        y1=0,
        fillcolor="red",
        opacity=0.08,
        line_width=0
    )

    fig.update_layout(
        template="plotly_dark",
        height=300,
        paper_bgcolor="#0B1120",
        plot_bgcolor="#111B2E",
        xaxis_title="Probe Number (Simulated)",
        yaxis_title="Score",
        yaxis=dict(
            range=[-1.1, 1.1]
        ),
        margin=dict(
            l=15,
            r=15,
            t=20,
            b=15
        )
    )

    st.plotly_chart(
        fig,
        width="stretch"
    )

with log_col:

    st.subheader("System Logs")

    with st.container(
        height=300,
        border=True
    ):
        if s.logs:
            for log in reversed(s.logs[-50:]):
                if "[ALERT]" in log:
                    st.error(log)
                else:
                    st.caption(log)
        else:
            st.caption(
                "[SYSTEM] Waiting for operation..."
            )

st.divider()

# ==========================================
# 10. Experiment Results
# ==========================================

st.subheader("Experiment Results")

total = len(s.history)

normal = sum(
    row["Status"] == "Normal"
    for row in s.history
)

abnormal = sum(
    row["Status"] == "Abnormal"
    for row in s.history
)

r1, r2, r3, r4 = st.columns(4)

r1.metric("Total Probes", total)
r2.metric("Normal Probes", normal)
r3.metric("Abnormal Probes", abnormal)

with r4:
    st.download_button(
        "⬇ Export CSV",
        data=df.to_csv(index=False),
        file_name="vesper_simulated_results.csv",
        mime="text/csv",
        disabled=df.empty,
        width="stretch"
    )

with st.expander("View Experiment Data"):
    if not df.empty:
        st.dataframe(
            df,
            width="stretch",
            hide_index=True
        )
    else:
        st.info("No experiment data available.")

st.caption(
    "VESPER Security Monitor v2.0"
    " | Team 5 | Prototype Mode"
)

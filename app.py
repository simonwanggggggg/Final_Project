# Prompt：
# 我們這要做 Vesper 中間人攻擊偵測，(提供作業要求及論文內容之pdf檔）
# 我主要負責 GUI 跟實驗環境。
# 幫我用Python的Streamlit做一個GUI: 中文、深色模式、簡單、方便Demo
# 功能：設定目標IP、訓練次數跟window大小
# 按鍵：開始訓練、開始偵測、停止偵測、開始模擬、停止模擬跟重置系統
# 畫面上可看到偵測狀態、分數變化圖、系統執行紀錄,讓我可以把結果匯出成CSV
# 分數按照Vesper window邏輯計算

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
    page_title="VESPER｜網路安全偵測系統",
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
    st.title("系統設定")

    target_ip = st.text_input(
        "目標 IP 位址",
        value="192.168.56.102",
        disabled=s.monitoring
    )

    training_samples = st.number_input(
        "訓練樣本數",
        min_value=10,
        max_value=1000,
        value=200,
        step=10,
        disabled=s.monitoring
    )

    window_size = st.number_input(
        "滑動視窗大小",
        min_value=1,
        max_value=100,
        value=10,
        disabled=s.monitoring
    )

    st.text_input(
        "偵測演算法",
        value="Local Outlier Factor (LOF)",
        disabled=True
    )

    st.divider()

    st.subheader("系統資訊")

    st.write("模式：原型測試")
    st.write("版本：2.0")
    st.write("組別：第 5 組")

    st.caption(
        "Vesper 中間人攻擊偵測系統"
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
    add_log("[資訊] 設定已變更，請重新訓練。")

# ==========================================
# 5. Header
# ==========================================

st.title("🛡️ VESPER 網路安全偵測系統")

st.caption(
    "中間人攻擊偵測系統"
    "｜回聲分析（Echo Analysis）｜第 5 組"
)

st.warning(
    "原型測試模式：所有結果均為模擬資料。"
)

if not valid_ip:
    st.error("請輸入有效的 IP 位址。")

# ==========================================
# 6. Network Overview
# ==========================================

m1, m2, m3, m4 = st.columns(
    [1, 1.4, 1, 0.8]
)

status_zh = {"Standby": "待命中", "Training": "訓練中", "Ready": "已就緒",
             "Normal": "正常", "Abnormal": "異常", "Stopped": "已停止"}
m1.metric("網路狀態", status_zh.get(s.status, s.status))
m2.metric("目標主機", target_ip)

m3.metric(
    "偵測分數",
    "尚無資料" if s.score is None else f"{s.score:+.2f}"
)

m4.metric("偵測模型", "LOF")

if s.status == "Abnormal":
    st.error("模擬警報：偵測到可能的中間人攻擊。")

elif s.status == "Normal":
    st.success("模擬狀態：網路正常。")

elif s.status == "Ready":
    st.info("模型已就緒，請開始偵測。")

elif s.status == "Stopped":
    st.info("偵測已停止。")

else:
    st.info("系統待命中。")

# ==========================================
# 7. Training Progress
# ==========================================

st.progress(
    s.training_progress / training_samples,
    text=(
        f"模擬訓練進度："
        f"{s.training_progress}/{training_samples}"
    )
)

# ==========================================
# 8. Experiment Control
# ==========================================

st.subheader("實驗控制")

c1, c2, c3 = st.columns(3)

with c1:
    if st.button(
        "▶ 開始訓練",
        width="stretch",
        disabled=s.monitoring or not valid_ip
    ):
        s.model_ready = False
        s.status = "Training"
        s.history = []
        s.score = None
        s.training_progress = 0

        add_log("[訓練] 開始模擬訓練。")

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

        add_log("[訓練] 模擬模型已就緒。")

        st.rerun()

with c2:
    if st.button(
        "▶ 開始偵測",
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

        add_log("[資訊] 開始模擬偵測。")

        st.rerun()

with c3:
    if st.button(
        "■ 停止偵測",
        width="stretch",
        disabled=not s.monitoring
    ):
        s.monitoring = False
        s.simulation = False
        s.status = "Stopped"

        add_log("[資訊] 偵測已停止。")

        st.rerun()

c4, c5, c6 = st.columns(3)

with c4:
    if st.button(
        "⚠ 開始模擬",
        width="stretch",
        disabled=(
            not s.monitoring
            or s.simulation
        )
    ):
        s.simulation = True

        add_log("[模擬] 異常情境已啟動。")

        add_samples(
            [-1] * window_size,
            "Anomaly Simulation"
        )

        add_log("[ALERT] 模擬中間人攻擊警報。")

        st.rerun()

with c5:
    if st.button(
        "停止模擬",
        width="stretch",
        disabled=not s.simulation
    ):
        s.simulation = False

        add_samples(
            [1] * window_size,
            "Recovery"
        )

        add_log("[資訊] 模擬已停止。")
        add_log("[資訊] 模擬網路已恢復。")

        st.rerun()

with c6:
    if st.button(
        "↻ 重置系統",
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

    st.subheader("偵測分數")

    df = pd.DataFrame(s.history)

    fig = go.Figure()

    if not df.empty:

        fig.add_trace(
            go.Scatter(
                x=df["Probe"],
                y=df["Score"],
                mode="lines+markers",
                name="偵測分數",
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
        annotation_text="判定門檻"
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
        xaxis_title="探測序號（模擬）",
        yaxis_title="分數",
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

    st.subheader("系統執行紀錄")

    with st.container(
        height=300,
        border=True
    ):
        if s.logs:
            for log in reversed(s.logs[-50:]):
                if "[ALERT]" in log:
                    st.error(log.replace("[ALERT]", "[警報]"))
                else:
                    st.caption(log)
        else:
            st.caption(
                "[系統] 等待操作中…"
            )

st.divider()

# ==========================================
# 10. Experiment Results
# ==========================================

st.subheader("實驗結果")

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

r1.metric("總探測次數", total)
r2.metric("正常次數", normal)
r3.metric("異常次數", abnormal)

with r4:
    st.download_button(
        "⬇ 匯出 CSV",
        data=df.to_csv(index=False),
        file_name="vesper_simulated_results.csv",
        mime="text/csv",
        disabled=df.empty,
        width="stretch"
    )

with st.expander("查看實驗資料"):
    if not df.empty:
        display_df = df.copy()
        display_df["Status"] = display_df["Status"].map({"Normal": "正常", "Abnormal": "異常"})
        display_df["Scenario"] = display_df["Scenario"].map({"Baseline": "正常基準", "Anomaly Simulation": "異常模擬", "Recovery": "恢復"})
        display_df["Source"] = display_df["Source"].replace({"Simulated": "模擬"})
        display_df = display_df.rename(columns={"Timestamp": "時間", "Probe": "探測序號", "Prediction": "預測標籤", "Score": "分數", "Status": "狀態", "Scenario": "情境", "Source": "資料來源"})
        st.dataframe(
            display_df,
            width="stretch",
            hide_index=True
        )
    else:
        st.info("目前尚無實驗資料。")

st.caption(
    "VESPER 網路安全偵測系統 v2.0"
    "｜第 5 組｜原型測試模式"
)

# Prompt：
# 我們要做 Vesper 中間人攻擊偵測，(提供作業要求及論文內容之pdf檔）
# 我主要負責 GUI 跟實驗環境。
# 幫我用Python的Streamlit做一個GUI: 中文、深色模式、簡單、方便Demo
# 功能：設定目標IP、訓練次數跟window大小
# 按鍵：開始訓練、開始偵測、停止偵測、開始模擬、停止模擬跟重置系統
# 畫面上可看到偵測狀態、分數變化圖、系統執行紀錄,讓我可以把結果匯出成CSV
# 分數按照Vesper window邏輯計算

# V2 Prompt：
# 我要改GUI介面深色介面跟操作按鈕保留，
# 把模擬資料改成從mock_backend.py取得，每秒更新一筆探測資料。
# 然後我要三項特徵圖表、異常比例跟即時警報，根據window score判斷。

import streamlit as st
import pandas as pd
import plotly.graph_objects as go

from datetime import datetime
from ipaddress import ip_address
from collections import deque
from mock_backend import generate_probe

import time
import math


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
        padding-top: 2rem;
        padding-bottom: 1rem;
        max-width: 1500px;
    }

    h1 {
        font-size: 2.1rem !important;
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
</style>
""", unsafe_allow_html=True)


# ==========================================
# 3. Session State
# ==========================================

def initial_state():
    return {
        "status": "Standby",
        "model_ready": False,
        "training": False,
        "monitoring": False,
        "simulation": False,
        "training_progress": 0,
        "score": None,
        "history": [],
        "logs": [],
        "trained_config": None,
        "active_config": None,
        "scenario": "Baseline",
        "predictions": deque(),
        "last_update": 0.0,
        "alert_count": 0
    }


for key, value in initial_state().items():
    if key not in st.session_state:
        st.session_state[key] = value

s = st.session_state


def add_log(message):
    timestamp = datetime.now().strftime("%H:%M:%S")
    s.logs.append(f"[{timestamp}] {message}")


# ==========================================
# 4. Backend Data Interface
# ==========================================

def receive_probe():

    target, _, window = s.active_config

    sample = generate_probe(
        target_ip=target,
        probe_id=len(s.history) + 1,
        scenario=s.scenario
    )

    prediction = sample["Prediction"]

    s.predictions.append(prediction)

    while len(s.predictions) > window:
        s.predictions.popleft()

    score = sum(s.predictions) / len(s.predictions)

    previous_status = s.status

    new_status = (
        "Abnormal" if score < 0 else "Normal"
    )

    sample["Score"] = round(score, 4)
    sample["Status"] = new_status

    s.history.append(sample)

    s.score = score
    s.status = new_status

    if (
        new_status == "Abnormal"
        and previous_status != "Abnormal"
    ):
        s.alert_count += 1

        add_log(
            f"[ALERT] 模擬異常警報，"
            f"Window Score = {score:+.2f}"
        )

    elif (
        new_status == "Normal"
        and previous_status == "Abnormal"
    ):
        add_log(
            f"[恢復] 偵測分數回到正常範圍，"
            f"Score = {score:+.2f}"
        )


# ==========================================
# 5. System Update
# ==========================================

def update_system():

    now = time.monotonic()

    if not (s.training or s.monitoring):
        return

    if now - s.last_update < 0.95:
        return

    s.last_update = now

    if s.training:

        total = s.active_config[1]

        # 模擬訓練進度，約20秒完成
        batch = max(1, math.ceil(total / 20))

        s.training_progress = min(
            s.training_progress + batch,
            total
        )

        if s.training_progress >= total:

            s.training = False
            s.model_ready = True
            s.trained_config = s.active_config
            s.status = "Ready"

            add_log("[訓練] 模擬模型已就緒。")

            st.rerun()

    elif s.monitoring:
        receive_probe()


# ==========================================
# 6. Sidebar Configuration
# ==========================================

with st.sidebar:

    st.title("系統設定")

    locked = s.monitoring or s.training

    target_ip = st.text_input(
        "目標 IP 位址",
        value="192.168.56.102",
        disabled=locked
    )

    training_samples = st.number_input(
        "訓練樣本數",
        min_value=10,
        max_value=1000,
        value=200,
        step=10,
        disabled=locked
    )

    window_size = st.number_input(
        "滑動視窗大小",
        min_value=1,
        max_value=100,
        value=10,
        disabled=locked
    )

    st.text_input(
        "預定偵測演算法",
        value="Local Outlier Factor (LOF)",
        disabled=True
    )

    st.divider()

    st.subheader("系統資訊")

    st.write("模式：模擬後端")
    st.write("資料來源：mock_backend.py")
    st.write("更新頻率：約 1 秒")
    st.write("版本：2.0")
    st.write("組別：第 5 組")

    st.caption(
        "Vesper 中間人攻擊偵測系統"
    )


config = (
    target_ip,
    int(training_samples),
    int(window_size)
)

try:
    ip_address(target_ip)
    valid_ip = True

except ValueError:
    valid_ip = False


if (
    s.model_ready
    and not s.monitoring
    and not s.training
    and s.trained_config != config
):
    s.model_ready = False
    s.training_progress = 0
    s.status = "Standby"
    s.score = None
    s.history = []
    s.predictions.clear()
    s.alert_count = 0

    add_log("[資訊] 設定已變更，請重新訓練。")


# ==========================================
# 7. Header
# ==========================================

st.title("🛡️ VESPER 網路安全偵測系統")

st.caption(
    "中間人攻擊偵測系統"
    "｜回聲分析（Echo Analysis）｜第 5 組"
)

st.warning(
    "模擬後端模式：目前所有特徵、模型訓練"
    "及偵測結果均為模擬資料，"
    "尚未串接真正的 Vesper 後端。"
)

if not valid_ip:
    st.error("請輸入有效的 IP 位址。")


# ==========================================
# 8. Chart Functions
# ==========================================

def create_chart(
    df,
    column,
    name,
    color,
    height=250,
    score_chart=False
):

    fig = go.Figure()

    if not df.empty:

        recent_df = df.tail(120)

        fig.add_trace(
            go.Scatter(
                x=recent_df["Probe"],
                y=recent_df[column],
                mode="lines+markers",
                name=name,
                line=dict(
                    color=color,
                    width=2
                ),
                marker=dict(size=4)
            )
        )

    if score_chart:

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

        fig.update_yaxes(
            range=[-1.1, 1.1]
        )

    elif column == "Jitter_Feature":

        fig.update_yaxes(
            range=[-0.1, 1.1],
            dtick=1
        )

    fig.update_layout(
        template="plotly_dark",
        height=height,
        paper_bgcolor="#0B1120",
        plot_bgcolor="#111B2E",
        xaxis_title="探測序號（模擬）",
        yaxis_title=name,
        margin=dict(
            l=15,
            r=15,
            t=20,
            b=15
        ),
        showlegend=False
    )

    return fig


# ==========================================
# 9. Live Dashboard
# ==========================================

@st.fragment(
    run_every=1 if locked else None
)
def dashboard():

    update_system()

    status_zh = {
        "Standby": "待命中",
        "Training": "訓練中",
        "Ready": "已就緒",
        "Normal": "正常",
        "Abnormal": "異常",
        "Stopped": "已停止"
    }

    df = pd.DataFrame(s.history)

    total = len(s.history)

    abnormal = sum(
        row["Status"] == "Abnormal"
        for row in s.history
    )

    normal = total - abnormal

    abnormal_rate = (
        abnormal / total * 100
        if total else 0
    )

    # --------------------------------------
    # Network Overview
    # --------------------------------------

    m1, m2, m3, m4 = st.columns(4)

    m1.metric(
        "偵測狀態",
        status_zh.get(s.status, s.status)
    )

    m2.metric(
        "目標主機",
        target_ip
    )

    m3.metric(
        "Window Score",
        "尚無資料"
        if s.score is None
        else f"{s.score:+.2f}"
    )

    m4.metric(
        "異常比例",
        f"{abnormal_rate:.1f}%"
    )

    if s.status == "Abnormal":

        st.error(
            "模擬警報：偵測到可能的中間人攻擊。"
        )

    elif s.status == "Normal":

        st.success(
            "模擬狀態：網路正常。"
        )

    elif s.status == "Training":

        st.info("正在進行模擬模型訓練。")

    elif s.status == "Ready":

        st.info("模型已就緒，請開始偵測。")

    elif s.status == "Stopped":

        st.info("偵測已停止。")

    else:

        st.info("系統待命中。")

    # --------------------------------------
    # Training Progress
    # --------------------------------------

    st.progress(
        min(
            s.training_progress / training_samples,
            1.0
        ),
        text=(
            f"模擬訓練進度："
            f"{s.training_progress}/{training_samples}"
        )
    )

    # --------------------------------------
    # Experiment Control
    # --------------------------------------

    st.subheader("實驗控制")

    c1, c2, c3 = st.columns(3)

    with c1:

        if st.button(
            "▶ 開始訓練",
            width="stretch",
            disabled=(
                s.monitoring
                or s.training
                or not valid_ip
            )
        ):

            s.model_ready = False
            s.training = True
            s.status = "Training"
            s.training_progress = 0
            s.history = []
            s.score = None
            s.predictions.clear()
            s.alert_count = 0
            s.active_config = config
            s.last_update = 0.0

            add_log("[訓練] 開始模擬訓練。")

            st.rerun()

    with c2:

        if st.button(
            "▶ 開始偵測",
            width="stretch",
            disabled=(
                not s.model_ready
                or s.monitoring
                or s.training
                or not valid_ip
            )
        ):

            s.monitoring = True
            s.simulation = False
            s.scenario = "Baseline"
            s.active_config = config
            s.history = []
            s.predictions.clear()
            s.alert_count = 0
            s.score = None
            s.status = "Ready"
            s.last_update = 0.0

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
            s.scenario = "Anomaly Simulation"

            add_log("[模擬] 異常情境已啟動。")

            st.rerun()

    with c5:

        if st.button(
            "停止模擬",
            width="stretch",
            disabled=not s.simulation
        ):

            s.simulation = False
            s.scenario = "Recovery"

            add_log("[模擬] 異常情境已結束。")

            st.rerun()

    with c6:

        if st.button(
            "↻ 重置系統",
            width="stretch"
        ):

            for key, value in initial_state().items():
                s[key] = value

            st.rerun()

    scenario_zh = {
        "Baseline": "正常基準",
        "Anomaly Simulation": "異常模擬",
        "Recovery": "恢復階段"
    }

    st.caption(
        "目前實驗情境："
        + (
            scenario_zh.get(s.scenario, s.scenario)
            if s.monitoring else "未執行"
        )
    )

    st.divider()

    # --------------------------------------
    # Score Chart and Logs
    # --------------------------------------

    chart_col, log_col = st.columns([1.7, 1])

    with chart_col:

        st.subheader("即時偵測分數")

        st.plotly_chart(
            create_chart(
                df,
                "Score",
                "Window Score",
                "#38BDF8",
                height=320,
                score_chart=True
            ),
            width="stretch",
            key="score_chart"
        )

    with log_col:

        st.subheader("系統執行紀錄")

        with st.container(
            height=320,
            border=True
        ):

            if s.logs:

                for log in reversed(s.logs[-50:]):

                    if "[ALERT]" in log:

                        st.error(
                            log.replace(
                                "[ALERT]", "[警報]"
                            )
                        )

                    else:
                        st.caption(log)

            else:

                st.caption(
                    "[系統] 等待操作中…"
                )

    st.divider()

    # --------------------------------------
    # Vesper Feature Charts
    # --------------------------------------

    st.subheader("Vesper 特徵分析")

    st.caption(
        "以下三項特徵目前由模擬後端提供。"
    )

    latest = s.history[-1] if s.history else None

    f1, f2, f3 = st.columns(3)

    with f1:

        st.metric(
            "Impulse Response Energy",
            f'{latest["Impulse_Energy"]:.5f}'
            if latest else "—"
        )

        st.plotly_chart(
            create_chart(
                df,
                "Impulse_Energy",
                "Energy",
                "#38BDF8"
            ),
            width="stretch",
            key="energy_chart"
        )

    with f2:

        st.metric(
            "Mean RTT",
            f'{latest["Mean_RTT_ms"]:.3f} ms'
            if latest else "—"
        )

        st.plotly_chart(
            create_chart(
                df,
                "Mean_RTT_ms",
                "RTT (ms)",
                "#A78BFA"
            ),
            width="stretch",
            key="rtt_chart"
        )

    with f3:

        st.metric(
            "Jitter Feature",
            f'{latest["Jitter_Feature"]:.1f}'
            if latest else "—"
        )

        st.plotly_chart(
            create_chart(
                df,
                "Jitter_Feature",
                "Jitter",
                "#F59E0B"
            ),
            width="stretch",
            key="jitter_chart"
        )

    st.divider()

    # --------------------------------------
    # Experiment Statistics
    # --------------------------------------

    st.subheader("實驗結果")

    r1, r2, r3, r4 = st.columns(4)

    r1.metric("總探測次數", total)
    r2.metric("正常判定次數", normal)
    r3.metric("異常判定次數", abnormal)
    r4.metric("警報事件次數", s.alert_count)

    st.caption(
        "正常及異常次數依 Window Score 判定，"
        "警報事件次數則計算進入異常狀態的次數。"
    )

    st.download_button(
        "⬇ 匯出完整實驗結果 CSV",
        data=df.to_csv(
            index=False
        ).encode("utf-8-sig"),
        file_name="vesper_simulated_results.csv",
        mime="text/csv",
        disabled=df.empty,
        width="stretch"
    )

    with st.expander("查看實驗資料"):

        if not df.empty:

            display_df = df.tail(200).copy()

            display_df["Status"] = (
                display_df["Status"].map({
                    "Normal": "正常",
                    "Abnormal": "異常"
                })
            )

            display_df["Scenario"] = (
                display_df["Scenario"].map(
                    scenario_zh
                )
            )

            display_df["Source"] = (
                display_df["Source"].replace({
                    "Simulated": "模擬"
                })
            )

            display_df = display_df.rename(
                columns={
                    "Timestamp": "時間",
                    "Target_IP": "目標IP",
                    "Probe": "探測序號",
                    "Impulse_Energy": "脈衝響應能量",
                    "Mean_RTT_ms": "平均RTT(ms)",
                    "Jitter_Feature": "Jitter特徵",
                    "Prediction": "預測標籤",
                    "Score": "分數",
                    "Status": "狀態",
                    "Scenario": "情境",
                    "Source": "資料來源"
                }
            )

            st.dataframe(
                display_df,
                width="stretch",
                hide_index=True
            )

        else:

            st.info("目前尚無實驗資料。")

    st.caption(
        "圖表顯示最近120筆資料，"
        "表格顯示最近200筆，"
        "CSV保留本次完整偵測紀錄。"
    )


dashboard()


# ==========================================
# 10. Footer
# ==========================================

st.caption(
    "VESPER 網路安全偵測系統 v2.0"
    "｜第 5 組｜模擬後端模式"
)

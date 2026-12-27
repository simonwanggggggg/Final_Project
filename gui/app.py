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

# V3：接收真實 Vesper Adapter 的資料，不再由 GUI 生成分數。
# 使用每台主機自己的 Autoencoder RMSE、Threshold 及訓練進度。

import json
import math
import re
import subprocess
from datetime import datetime
from ipaddress import IPv4Address, ip_address, ip_network

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

st.set_page_config(
    page_title="VESPER｜網路安全偵測系統",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
    .block-container {
        padding-top: 2rem;
        padding-bottom: 1rem;
        max-width: 1500px;
    }
    h1 { font-size: 2.1rem !important; }
    h2 { font-size: 1.3rem !important; }
    h3 { font-size: 1.1rem !important; }
    div[data-testid="stMetricValue"] { font-size: 1.45rem !important; }
    div[data-testid="stMetricValue"] > div {
        overflow: visible;
        white-space: normal;
        overflow-wrap: anywhere;
    }
    div[data-testid="stMetric"] {
        background-color: #172033;
        color: #E2E8F0;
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
# 1. Backend Interface / Session State
# ==========================================

LAB_SUBNET = ip_network("192.168.56.0/24")
LAB_INTERFACE = "eth0"

try:
    from backend_bridge import VesperBackendAdapter
    adapter_error = None
except Exception as exc:
    VesperBackendAdapter = None
    adapter_error = str(exc)

STATUS_ZH = {
    "Training": "訓練中",
    "Normal": "正常",
    "Abnormal": "異常",
    "Waiting": "等待探測",
}

COLUMNS = [
    "Timestamp", "Target_IP", "Probe",
    "Impulse_Energy", "Mean_RTT_ms", "Jitter_Feature",
    "Score", "Threshold", "Mode", "Progress",
    "Is_Anomaly", "Status", "Source",
]


def initial_state():
    return {
        "backend": None,
        "phase": "idle",
        "history": [],
        "latest": {},
        "host_counts": {},
        "logs": [],
        "alert_count": 0,
        "manual_targets": [],
        "active_config": None,
        "error_message": None,
        "stop_reason": None,
    }


s = st.session_state
for key, value in initial_state().items():
    if key not in s:
        s[key] = value


def add_log(message, timestamp=None):
    s.logs.append({
        "Timestamp": timestamp or datetime.now().isoformat(timespec="seconds"),
        "Message": str(message),
    })


def parse_targets(raw):
    """驗證手動輸入的實驗 LAN IPv4，不接受任意網段。"""
    targets = []
    for item in re.split(r"[,，\s]+", raw.strip()):
        if not item:
            continue
        try:
            address = ip_address(item)
        except ValueError:
            raise ValueError(f"無效的 IP 位址：{item}") from None
        if (
            not isinstance(address, IPv4Address)
            or address not in LAB_SUBNET
            or address in (LAB_SUBNET.network_address, LAB_SUBNET.broadcast_address)
        ):
            raise ValueError(f"目標 IP 必須位於實驗網段 {LAB_SUBNET}：{item}")
        if str(address) not in targets:
            targets.append(str(address))
    return targets


def read_ip_json(*args):
    """僅讀取本機介面與路由設定，不發送探測封包。"""
    result = subprocess.run(
        ["ip", "-j", *args], capture_output=True, text=True,
        check=True, timeout=3,
    )
    return json.loads(result.stdout or "[]")


def verify_lab_network(targets):
    # 只允許既有隔離實驗網段；啟用 NAT 時仍可開啟 GUI，但不可開始探測。
    try:
        default_routes = (
            read_ip_json("-4", "route", "show", "default")
            + read_ip_json("-6", "route", "show", "default")
        )
        interfaces = read_ip_json("addr", "show")
    except Exception as exc:
        raise RuntimeError(f"無法確認實驗網路設定：{exc}") from exc

    if default_routes:
        raise RuntimeError("請先關閉 NAT 或其他外部網路連線，再開始實驗。")

    local_ips = []
    for interface in interfaces:
        name = interface.get("ifname")
        if name == "lo":
            continue
        is_up = "UP" in interface.get("flags", [])
        addresses = interface.get("addr_info", [])
        if name != LAB_INTERFACE:
            if is_up and any(a.get("family") == "inet" or
                             (a.get("family") == "inet6" and a.get("scope") == "global")
                             for a in addresses):
                raise RuntimeError(f"發現其他啟用的網路介面 {name}，請先隔離實驗環境。")
            continue
        if is_up:
            local_ips.extend(
                a["local"] for a in addresses
                if a.get("family") == "inet"
                and a.get("prefixlen") == LAB_SUBNET.prefixlen
                and ip_address(a["local"]) in LAB_SUBNET
            )

    if not local_ips:
        raise RuntimeError(f"{LAB_INTERFACE} 未設定 {LAB_SUBNET} 的實驗 IP。")
    if any(target in local_ips for target in targets):
        raise ValueError("目標 IP 不可包含本機 IP。")


def finite_float(value):
    try:
        number = float(value)
        return number if math.isfinite(number) else None
    except (TypeError, ValueError, OverflowError):
        return None


def consume_result(raw):
    """採用後端判定結果；GUI 不重新訓練或計算異常分數。"""
    row = {key: raw.get(key) for key in COLUMNS}
    host = str(row["Target_IP"] or "").strip()
    if not host:
        raise ValueError("後端結果缺少 Target_IP")
    address = ip_address(host)
    if (not isinstance(address, IPv4Address) or address not in LAB_SUBNET
            or address in (LAB_SUBNET.network_address, LAB_SUBNET.broadcast_address)):
        raise ValueError(f"收到實驗網段外的結果：{host}")

    mode = str(row["Mode"] or "").upper()
    status = str(row["Status"] or "").capitalize()
    if mode == "TRAINING" or status == "Training":
        status = "Training"
    elif status not in ("Normal", "Abnormal"):
        if row["Is_Anomaly"] is None:
            raise ValueError("後端結果缺少偵測判定")
        status = "Abnormal" if bool(row["Is_Anomaly"]) else "Normal"

    for key in ("Impulse_Energy", "Mean_RTT_ms", "Jitter_Feature", "Score", "Threshold"):
        row[key] = finite_float(row[key])

    row["Timestamp"] = row["Timestamp"] or datetime.now().isoformat(timespec="milliseconds")
    row["Target_IP"] = host
    row["Status"] = status
    row["Is_Anomaly"] = None if status == "Training" else status == "Abnormal"
    row["Source"] = row["Source"] or "Vesper"

    counts = s.host_counts.setdefault(host, {
        "Training": 0, "Normal": 0, "Abnormal": 0,
    })
    counts[status] += 1
    # 保留後端 Probe 序號；圖表另用該主機自己的連續序號。
    row["Host_Probe"] = sum(counts.values())
    previous = s.latest.get(host, {}).get("Status")
    s.latest[host] = row
    s.history.append(row)

    if status == "Abnormal" and previous != "Abnormal":
        s.alert_count += 1
        add_log(f"[ALERT] {host} 偵測到連線異常。"
                f" RMSE={format_number(row['Score'])}，"
                f"門檻={format_number(row['Threshold'])}。")
    elif status == "Normal" and previous == "Abnormal":
        add_log(f"[恢復] {host} 回到正常範圍。")


def format_number(value, digits=4):
    number = finite_float(value)
    return "—" if number is None else f"{number:.{digits}f}"


def drain_backend():
    """每秒接收佇列資料；實際探測頻率由 Vesper 後端決定。"""
    backend = s.backend
    if backend is None:
        return
    try:
        for entry in backend.get_logs() or []:
            if isinstance(entry, dict):
                add_log(entry.get("Message", ""), entry.get("Timestamp"))
            else:
                add_log(entry)
        for row in backend.get_results() or []:
            try:
                consume_result(row)
            except Exception as exc:
                add_log(f"[錯誤] 略過無法解析的後端資料：{exc}")
    except Exception as exc:
        s.error_message = f"讀取後端資料失敗：{exc}"
        add_log(f"[錯誤] {s.error_message}")
        if s.phase == "running":
            request_stop(reason="error")

    if s.phase in ("running", "stopping") and not backend.running:
        if s.phase == "running":
            # 後端可能因權限或網路錯誤提早結束。
            s.phase = "error"
            s.error_message = s.error_message or "後端已結束執行，請檢查系統紀錄。"
        else:
            s.phase = "error" if s.stop_reason == "error" else "stopped"
        add_log("[資訊] 後端已結束，本次紀錄仍可匯出。")
        st.rerun()


def request_stop(reason="user"):
    if s.backend is None:
        return
    s.phase = "stopping"
    s.stop_reason = reason
    try:
        s.backend.stop()
        add_log("[資訊] 已要求停止監控，等待後端結束。")
    except Exception as exc:
        s.error_message = f"停止後端時發生錯誤：{exc}"
        add_log(f"[錯誤] {s.error_message}")


def start_monitoring(targets, samples, factor, auto, reuse_models):
    if s.backend is not None and s.backend.running:
        raise RuntimeError("先等待上一個後端停止。")
    if VesperBackendAdapter is None:
        raise RuntimeError(f"無法匯入 backend_adapter.py：{adapter_error}")
    verify_lab_network(targets)

    # 新一輪監控依設定載入本機模型，或由後端重新收集訓練樣本。
    for key, value in initial_state().items():
        s[key] = value
    s.manual_targets = targets.copy()
    s.active_config = (samples, factor, auto, reuse_models)

    backend = VesperBackendAdapter(
        interface=LAB_INTERFACE,
        subnet=str(LAB_SUBNET),
        train_samples=samples,
        threshold_factor=factor,
        min_threshold=0.05,
        learning_rate=0.05,
        reuse_models=reuse_models,
    )
    s.backend = backend
    try:
        backend.set_auto_discovery(auto)
        accepted = []
        for host in targets:
            result = backend.add_host(host)
            # 某些 Adapter 成功不回傳值，僅將明確 False 視為拒絕。
            if result is False:
                add_log(f"[注意] 無法註冊 {host}，請檢查目標是否可達。")
            else:
                accepted.append(host)
        s.manual_targets = accepted
        if not accepted and not auto:
            raise RuntimeError("未能加入任何監控目標。")

        s.phase = "running"
        add_log("[資訊] 啟動 Vesper，各主機先訓練，再自動進入偵測。")
        backend.start()
    except Exception:
        if backend.running:
            request_stop(reason="error")
        else:
            s.phase = "error"
        raise


# ==========================================
# 2. Sidebar Configuration
# ==========================================

locked = s.phase in ("running", "stopping")

with st.sidebar:
    st.title("系統設定")

    target_input = st.text_area(
        "監控目標 IP（可多台）",
        value="192.168.56.102",
        help="以換行、逗號或空格分隔 IPv4 位址。",
        disabled=locked,
    )
    auto_discovery = st.checkbox(
        "啟用自動 IP 探索",
        value=False,
        disabled=locked,
        help="Demo 建議關閉，僅監控手動指定的主機。",
    )
    reuse_models = st.checkbox(
        "優先載入已儲存模型",
        value=False,
        disabled=locked,
        help="設定相符時使用先前模型，沒有可用模型則重新訓練。",
    )
    training_samples = int(st.number_input(
        "每台主機訓練樣本數",
        min_value=10, max_value=1000, value=50, step=10,
        disabled=locked,
    ))
    threshold_factor = float(st.number_input(
        "異常門檻倍率（Threshold Factor）",
        min_value=1.0, max_value=10.0, value=1.2, step=0.1,
        disabled=locked,
    ))

    st.text_input("偵測演算法", value="Autoencoder", disabled=True)
    st.divider()
    st.subheader("系統資訊")
    st.write(f"實驗介面：{LAB_INTERFACE}")
    st.write(f"實驗網段：{LAB_SUBNET}")
    st.write("資料來源：Vesper 後端")
    st.write("畫面更新：約 1 秒")
    st.caption("第 5 組｜GUI v3.0")

try:
    targets = parse_targets(target_input)
    if not targets and not auto_discovery:
        raise ValueError("請輸入至少一個監控 IP，或啟用自動 IP 探索。")
    target_error = None
except ValueError as exc:
    targets = []
    target_error = str(exc)

# ==========================================
# 3. Header / Controls
# ==========================================

st.title("🛡️ VESPER 網路安全偵測系統")
st.caption("中間人攻擊偵測｜回聲分析（Echo Analysis）｜第 5 組")

if adapter_error is not None:
    st.error(f"後端載入失敗：{adapter_error}")
if target_error:
    st.error(target_error)
if s.error_message:
    st.error(s.error_message)

st.subheader("實驗控制")
c1, c2, c3 = st.columns(3)

with c1:
    if st.button("▶ 啟動監控", width="stretch", type="primary",
                 disabled=locked or bool(target_error) or adapter_error is not None):
        try:
            start_monitoring(targets, training_samples, threshold_factor, auto_discovery, reuse_models)
        except Exception as exc:
            s.error_message = f"啟動失敗：{exc}"
            add_log(f"[錯誤] {s.error_message}")
            if s.phase != "stopping":
                s.phase = "error"
        st.rerun()

with c2:
    if st.button("■ 停止監控", width="stretch", disabled=s.phase != "running"):
        request_stop()
        st.rerun()

with c3:
    if st.button("↻ 重置系統", width="stretch", disabled=locked):
        for key, value in initial_state().items():
            s[key] = value
        st.rerun()

st.caption("各主機獨立訓練並自動儲存正常基準；勾選載入模型可跳過相同設定的訓練。")

# ==========================================
# 4. Chart Functions
# ==========================================

def create_chart(df, column, name, color, height=250, score_chart=False):
    fig = go.Figure()

    if not df.empty:
        if score_chart:
            recent = df[df["Status"].isin(["Normal", "Abnormal"])].tail(120)
        else:
            recent = df.tail(120)

        fig.add_trace(go.Scatter(
            x=recent["Host_Probe"], y=recent[column],
            mode="lines+markers", name=name,
            line=dict(color=color, width=2),
            marker=dict(size=4), connectgaps=False,
        ))

        if score_chart:
            fig.add_trace(go.Scatter(
                x=recent["Host_Probe"], y=recent["Threshold"],
                mode="lines", name="異常門檻",
                line=dict(color="#F59E0B", dash="dash", width=2),
                connectgaps=False,
            ))
            abnormal = recent[recent["Status"] == "Abnormal"]
            fig.add_trace(go.Scatter(
                x=abnormal["Host_Probe"], y=abnormal["Score"],
                mode="markers", name="異常判定",
                marker=dict(color="#F87171", size=8),
            ))

    if score_chart:
        fig.update_yaxes(rangemode="tozero")

    fig.update_layout(
        template="plotly_dark", height=height,
        paper_bgcolor="#0B1120", plot_bgcolor="#111B2E",
        xaxis_title="該主機探測序號", yaxis_title=name,
        margin=dict(l=15, r=15, t=20, b=15),
        showlegend=score_chart,
        legend=dict(orientation="h", y=1.05, x=0),
    )
    return fig


def progress_text(row):
    if not row:
        return "等待探測"
    if row.get("Status") in ("Normal", "Abnormal"):
        return "已完成"
    value = row.get("Progress")
    if value is None:
        return "訓練中"
    return "已完成" if str(value).upper() == "READY" else str(value)


def progress_fraction(row):
    if not row:
        return 0.0
    if row.get("Status") in ("Normal", "Abnormal"):
        return 1.0
    value = str(row.get("Progress", "")).strip()
    if value.upper() == "READY":
        return 1.0
    try:
        current, total = value.split("/", 1)
        return max(0.0, min(float(current) / float(total), 1.0))
    except (ValueError, ZeroDivisionError):
        return 0.0


# ==========================================
# 5. Live Dashboard
# ==========================================

@st.fragment(run_every=1 if locked else None)
def dashboard():
    drain_backend()

    df = pd.DataFrame(s.history, columns=COLUMNS + ["Host_Probe"])
    hosts = sorted(set(s.manual_targets) | set(s.latest), key=ip_address)
    trained = sum(
        s.latest.get(host, {}).get("Status") in ("Normal", "Abnormal")
        for host in hosts
    )
    training = sum(c["Training"] for c in s.host_counts.values())
    normal = sum(c["Normal"] for c in s.host_counts.values())
    abnormal = sum(c["Abnormal"] for c in s.host_counts.values())
    detection_total = normal + abnormal
    abnormal_rate = abnormal / detection_total * 100 if detection_total else 0

    active_abnormal = [
        host for host in hosts if s.latest.get(host, {}).get("Status") == "Abnormal"
    ]
    phase_zh = {
        "idle": "待命中",
        "running": "監控中",
        "stopping": "停止中",
        "stopped": "已停止",
        "error": "執行失敗",
    }

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("系統狀態", phase_zh.get(s.phase, s.phase))
    m2.metric("監控主機數", len(hosts))
    m3.metric("已完成訓練", f"{trained}/{len(hosts)}")
    m4.metric("異常比例", f"{abnormal_rate:.1f}%" if detection_total else "—")

    if s.phase == "running":
        if active_abnormal:
            st.error("異常警報： " + "、".join(active_abnormal)
                     + "。可能有連線變化，需進一步確認原因。")
        elif not hosts or trained < len(hosts):
            st.info("等待主機資料或進行模型訓練。")
        else:
            st.success("目前已訓練主機的最新判定均為正常。")
    elif s.phase == "stopping":
        st.info("正在等待後端結束，請勿重複啟動。")
    elif s.phase == "stopped":
        st.info("監控已停止，以下為本次實驗最後紀錄。")
    elif s.phase == "error":
        st.warning("後端未正常完成。請檢查執行紀錄。")
    else:
        st.info("系統待命中。請先設定目標 IP 並啟動監控。")

    # 各 IP 獨立呈現訓練狀況、分數、門檻。
    st.subheader("主機監控總覽")
    host_table = []
    for host in hosts:
        latest = s.latest.get(host, {})
        status = latest.get("Status", "Waiting")
        host_table.append({
            "IP 位址": host,
            "最新判定": STATUS_ZH.get(status, status),
            "訓練進度": progress_text(latest),
            "RMSE": format_number(latest.get("Score")) if status != "Training" else "—",
            "門檻": format_number(latest.get("Threshold")),
            "異常次數": s.host_counts.get(host, {}).get("Abnormal", 0),
        })

    if hosts:
        st.dataframe(pd.DataFrame(host_table), width="stretch", hide_index=True)
        selected = st.selectbox("選擇主機查看即時圖表", hosts, key="selected_host")
    else:
        st.caption("目前尚無監控主機。")
        selected = None

    latest = s.latest.get(selected) if selected else None
    host_df = df[df["Target_IP"] == selected] if selected else df.iloc[0:0]

    if selected:
        status = latest.get("Status", "Waiting") if latest else "Waiting"
        v1, v2, v3 = st.columns(3)
        v1.metric("主機狀態", STATUS_ZH.get(status, status))
        v2.metric("異常分數（RMSE）",
                  format_number(latest.get("Score")) if latest and status != "Training" else "—")
        v3.metric("異常門檻", format_number(latest.get("Threshold")) if latest else "—")
        st.progress(progress_fraction(latest), text=f"訓練進度：{progress_text(latest)}")

    st.divider()

    chart_col, log_col = st.columns([1.7, 1])
    with chart_col:
        st.subheader("即時偵測分數")
        st.plotly_chart(
            create_chart(host_df, "Score", "RMSE", "#38BDF8",
                         height=320, score_chart=True),
            width="stretch", key="score_chart",
        )
        st.caption("RMSE 越高代表重建誤差越大；由後端依該主機的門檻判定異常。")

    with log_col:
        st.subheader("系統執行紀錄")
        with st.container(height=320, border=True):
            if s.logs:
                for entry in reversed(s.logs[-40:]):
                    message = entry["Message"]
                    line = f"[{entry['Timestamp']}] {message}"
                    if "[ALERT]" in message:
                        st.error(line.replace("[ALERT]", "[警報]"))
                    else:
                        st.caption(line)
            else:
                st.caption("[系統] 等待操作中…")

    st.divider()
    st.subheader("Vesper 特徵分析")

    f1, f2, f3 = st.columns(3)
    features = [
        (f1, "Impulse Response Energy", "Impulse_Energy", "Energy", "#38BDF8", 5, ""),
        (f2, "Mean RTT", "Mean_RTT_ms", "RTT (ms)", "#A78BFA", 3, " ms"),
        (f3, "Jitter Feature", "Jitter_Feature", "Jitter", "#F59E0B", 4, ""),
    ]
    for col, label, key, axis, color, digits, unit in features:
        with col:
            value = format_number(latest.get(key), digits) if latest else "—"
            col.metric(label, value + unit if value != "—" else value)
            st.plotly_chart(
                create_chart(host_df, key, axis, color),
                width="stretch", key=f"chart_{key}",
            )

    st.divider()
    st.subheader("實驗結果（所有主機）")
    r1, r2, r3, r4, r5 = st.columns(5)
    r1.metric("總探測筆數", len(df))
    r2.metric("訓練筆數", training)
    r3.metric("正常判定", normal)
    r4.metric("異常判定", abnormal)
    r5.metric("警報事件", s.alert_count)
    st.caption("異常比例僅計算偵測階段，不包含訓練資料；警報事件計算各主機進入異常狀態的次數。")

    d1, d2 = st.columns(2)
    with d1:
        st.download_button(
            "⬇ 匯出完整實驗結果 CSV",
            data=df.to_csv(index=False).encode("utf-8-sig"),
            file_name="vesper_live_results.csv", mime="text/csv",
            disabled=df.empty, width="stretch",
        )
    with d2:
        st.download_button(
            "⬇ 匯出系統紀錄 CSV",
            data=pd.DataFrame(s.logs, columns=["Timestamp", "Message"]).to_csv(index=False).encode("utf-8-sig"),
            file_name="vesper_live_logs.csv", mime="text/csv",
            disabled=not s.logs, width="stretch",
        )

    with st.expander("查看實驗資料（最近 200 筆，所有主機）"):
        if not df.empty:
            display_df = df.tail(200).copy()
            display_df["Status"] = display_df["Status"].map(STATUS_ZH)
            display_df = display_df.rename(columns={
                "Timestamp": "時間", "Target_IP": "目標 IP",
                "Probe": "後端序號", "Host_Probe": "主機探測序號",
                "Impulse_Energy": "脈衝響應能量",
                "Mean_RTT_ms": "平均 RTT (ms)", "Jitter_Feature": "Jitter 特徵",
                "Score": "RMSE", "Threshold": "異常門檻",
                "Mode": "模式", "Progress": "訓練進度",
                "Is_Anomaly": "是否異常", "Status": "狀態", "Source": "資料來源",
            })
            st.dataframe(display_df, width="stretch", hide_index=True)
        else:
            st.info("目前尚無實驗資料。")

    st.caption("圖表顯示選定主機最近 120 筆資料；CSV 保留本次所有主機的完整接收紀錄。")


dashboard()

st.caption("VESPER 網路安全偵測系統 v3.0｜第 5 組｜Vesper 後端模式")

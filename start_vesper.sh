#!/usr/bin/env bash
# Vesper 一鍵啟動：僅 Bridge 使用 sudo，Streamlit 使用一般使用者權限。
# 按 Ctrl+C 時，依序停止 GUI 及本次啟動的 Bridge。
# 本腳本不會自動開始探測或改變任何網路設定。

set -u

if [[ "${EUID}" -eq 0 ]]; then
    printf '請使用一般 kali 帳號執行：bash start_vesper.sh\n' >&2
    exit 1
fi

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)" || exit 1
PYTHON="$ROOT/.venv/bin/python"
BRIDGE="$ROOT/gui/backend_bridge.py"
APP="$ROOT/gui/app.py"
SOCKET_PATH="/run/vesper-gui-$(id -u)/bridge.sock"

cd -- "$ROOT" || exit 1

if [[ ! -x "$PYTHON" || ! -f "$BRIDGE" || ! -f "$APP" ]]; then
    printf '找不到虛擬環境或 GUI 檔案。請將腳本放在 Vesper_Detection 專案根目錄。\n' >&2
    exit 1
fi

if [[ -e "$SOCKET_PATH" || -L "$SOCKET_PATH" ]]; then
    printf '已存在 Bridge socket：%s\n' "$SOCKET_PATH" >&2
    printf '請先正常停止原本的 Bridge，再重新執行本腳本。\n' >&2
    exit 1
fi

bridge_pid=""
gui_pid=""
bridge_log="$(mktemp -t vesper-bridge.XXXXXXXX.log)" || exit 1

child_running() {
    local state
    [[ -n "$1" ]] || return 1
    state="$(ps -p "$1" -o stat= 2>/dev/null)" || return 1
    state="${state//[[:space:]]/}"
    [[ -n "$state" && "$state" != Z* ]]
}

stop_child() {
    local pid="$1" name="$2" seconds="$3"
    local i

    [[ -n "$pid" ]] || return 0
    if child_running "$pid"; then
        printf '正在停止 %s...\n' "$name"
        if ! kill -TERM "$pid" 2>/dev/null; then
            if child_running "$pid"; then
                printf '無法停止 %s，請檢查原程序及下方紀錄。\n' "$name" >&2
                return 1
            fi
        fi
    fi

    # 只等待本腳本啟動的子程序，不強制終止其他程序。
    for ((i = 0; i < seconds * 4; i++)); do
        if ! child_running "$pid"; then
            wait "$pid" 2>/dev/null || true
            return 0
        fi
        sleep 0.25
    done

    printf '%s 尚未結束，請查看後端紀錄。\n' "$name" >&2
    return 1
}

cleanup() {
    local exit_status=$?
    local stopped=1

    trap - EXIT INT TERM
    stop_child "$gui_pid" "Streamlit GUI" 5 || stopped=0
    stop_child "$bridge_pid" "Vesper Bridge" 20 || stopped=0

    if [[ "$stopped" -eq 1 && ! -e "$SOCKET_PATH" ]]; then
        printf 'Vesper 程序已結束。\n'
    else
        printf '請確認 Bridge 已停止；不會強制刪除 socket 或終止其他程序。\n' >&2
    fi
    printf 'Bridge 執行紀錄：%s\n' "$bridge_log"
    return "$exit_status"
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf '=== VESPER 一鍵啟動 ===\n'
printf '請確認實驗網段已隔離，Client NAT 已關閉。\n'

# 先取得一次 sudo 授權。只有既有 Bridge 會取得管理權限。
if ! sudo -v; then
    printf 'sudo 驗證失敗，已停止啟動。\n' >&2
    exit 1
fi

printf '啟動 Backend Bridge...\n'
sudo -n -- "$PYTHON" "$BRIDGE" --worker </dev/null >"$bridge_log" 2>&1 &
bridge_pid=$!

# Bridge 會在完成自己的網路與權限檢查後建立此 socket。
# 等到 socket 已由一般使用者持有，再啟動 GUI。
ready=0
for ((i = 0; i < 120; i++)); do
    if ! child_running "$bridge_pid"; then
        printf 'Bridge 啟動失敗，最近的紀錄如下：\n' >&2
        tail -n 25 "$bridge_log" >&2
        exit 1
    fi
    if [[ -S "$SOCKET_PATH" && -O "$SOCKET_PATH" ]]; then
        ready=1
        break
    fi
    sleep 0.25
done

if [[ "$ready" -ne 1 ]]; then
    printf 'Bridge 啟動等待逾時，最近的紀錄如下：\n' >&2
    tail -n 25 "$bridge_log" >&2
    exit 1
fi

printf 'Bridge 已就緒。啟動 GUI...\n'
printf '請在 Kali 瀏覽器開啟 http://127.0.0.1:8501\n'
printf '完成 Demo 後，先按 GUI 的停止監控，再在本 Terminal 按 Ctrl+C。\n'

# GUI 不使用 sudo，不對其他電腦開放網頁服務。
"$PYTHON" -m streamlit run "$APP" \
    --server.address 127.0.0.1 \
    --server.port 8501 \
    --server.headless true &
gui_pid=$!

wait "$gui_pid"
result=$?
exit "$result"

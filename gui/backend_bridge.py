# Prompt:
# 寫一個 Backend Bridge
# GUI 保持一般使用者權限，實際的 Vesper Adapter 在獨立後端程序執行。
# 沿用原有 backend_adapter.py，不新增封包探測演算法。
# 通訊只走本機 Unix socket，限制實驗網段與呼叫者身分。

import argparse
import ipaddress
import json
import math
import os
import secrets
import signal
import socket
import socketserver
import stat
import struct
import subprocess
import time
from datetime import datetime
from pathlib import Path


LAB_INTERFACE = "eth0"
LAB_SUBNET = ipaddress.ip_network("192.168.56.0/24")
MAX_REQUEST = 16 * 1024
MAX_RESPONSE = 16 * 1024 * 1024
HEARTBEAT_TIMEOUT = 30.0


class BridgeError(RuntimeError):
    pass


def socket_path(uid):
    return Path("/run") / f"vesper-gui-{uid}" / "bridge.sock"


def json_safe(value):
    """門檻尚未建立時可能有 inf；以 null 傳送非有限數值。"""
    if isinstance(value, dict):
        return {str(k): json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(v) for v in value]
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    # numpy scalar 等值先轉成一般 Python 型別。
    item = getattr(value, "item", None)
    if callable(item):
        return json_safe(item())
    return str(value)


# ==========================================
# GUI side: 原本 VesperBackendAdapter 的代理介面
# ==========================================

class VesperBackendAdapter:
    def __init__(
        self,
        interface="eth0",
        subnet="192.168.56.0/24",
        train_samples=50,
        threshold_factor=1.2,
        min_threshold=0.05,
        learning_rate=0.05,
        reuse_models=False,
    ):
        if os.geteuid() == 0:
            raise BridgeError("請使用一般 kali 帳號執行 GUI，不要 sudo Streamlit。")

        self.path = socket_path(os.getuid())
        self.session = None
        self.session = self._rpc(
            "init",
            config={
                "interface": interface,
                "subnet": subnet,
                "train_samples": train_samples,
                "threshold_factor": threshold_factor,
                "min_threshold": min_threshold,
                "learning_rate": learning_rate,
                "reuse_models": reuse_models,
            },
        )

    def _rpc(self, action, **kwargs):
        request = {"action": action, "session": self.session, **kwargs}
        payload = (json.dumps(request, ensure_ascii=False) + "\n").encode("utf-8")

        if len(payload) > MAX_REQUEST:
            raise BridgeError("後端請求資料過大。")

        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.settimeout(12.0)
                conn.connect(str(self.path))
                conn.sendall(payload)
                with conn.makefile("rb") as reader:
                    line = reader.readline(MAX_RESPONSE + 1)
        except (OSError, TimeoutError) as exc:
            raise BridgeError(
                "無法連接 Vesper 後端。請先在另一個 Terminal 啟動 backend_bridge.py --worker，"
                f"並確認後端仍在執行。({exc})"
            ) from exc

        if not line or len(line) > MAX_RESPONSE or not line.endswith(b"\n"):
            raise BridgeError("後端回應不完整。")

        try:
            reply = json.loads(line)
        except (ValueError, UnicodeError) as exc:
            raise BridgeError("無法解析後端回應。") from exc

        if not isinstance(reply, dict) or not reply.get("ok"):
            raise BridgeError(str(reply.get("error", "後端發生錯誤")) if isinstance(reply, dict)
                              else "後端回應格式錯誤。")
        return reply["result"]

    @property
    def running(self):
        try:
            return bool(self._rpc("running"))
        except BridgeError:
            # 不讓 GUI 在後端程序已關閉時因畫面更新而崩潰。
            return False

    def add_host(self, target_ip):
        return self._rpc("add_host", target_ip=target_ip)

    def get_hosts(self):
        return self._rpc("get_hosts")

    def set_auto_discovery(self, enabled):
        return self._rpc("set_auto_discovery", enabled=enabled)

    def start(self):
        return self._rpc("start")

    def stop(self):
        return self._rpc("stop")

    def get_results(self):
        return self._rpc("get_results")

    def get_logs(self):
        return self._rpc("get_logs")


# ==========================================
# Worker side: 權限與隔離網路檢查
# ==========================================

def read_ip_json(*args):
    ip_bin = next(
        (str(p) for p in (Path("/usr/sbin/ip"), Path("/usr/bin/ip")) if p.is_file()),
        None,
    )
    if ip_bin is None:
        raise BridgeError("找不到 ip 指令。")
    result = subprocess.run(
        [ip_bin, "-j", *args],
        capture_output=True,
        text=True,
        check=True,
        timeout=3,
    )
    return json.loads(result.stdout or "[]")


def verify_lab():
    """僅讀取介面與路由設定，確認沒有外部連線後才允許既有 Adapter 執行。"""
    try:
        defaults = (
            read_ip_json("-4", "route", "show", "default")
            + read_ip_json("-6", "route", "show", "default")
        )
        interfaces = read_ip_json("addr", "show")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise BridgeError(f"無法確認隔離實驗網路：{exc}") from exc

    if defaults:
        raise BridgeError("偵測到預設路由，請先關閉 NAT 或外部網路。")

    local_ips = set()
    for interface in interfaces:
        name = interface.get("ifname")
        if name == "lo" or "UP" not in interface.get("flags", []):
            continue

        addresses = interface.get("addr_info", [])
        if name != LAB_INTERFACE:
            if any(a.get("family") == "inet" or
                   (a.get("family") == "inet6" and a.get("scope") == "global")
                   for a in addresses):
                raise BridgeError(f"發現其他網路介面 {name}，請先隔離實驗環境。")
            continue

        for address in addresses:
            if (
                address.get("family") == "inet"
                and address.get("prefixlen") == LAB_SUBNET.prefixlen
                and ipaddress.ip_address(address["local"]) in LAB_SUBNET
            ):
                local_ips.add(address["local"])

    if not local_ips:
        raise BridgeError(f"{LAB_INTERFACE} 未設定 {LAB_SUBNET} 實驗 IP。")
    return local_ips


def validate_config(config):
    keys = {
        "interface", "subnet", "train_samples", "threshold_factor",
        "min_threshold", "learning_rate", "reuse_models",
    }
    if not isinstance(config, dict) or set(config) != keys:
        raise BridgeError("後端設定欄位不正確。")
    if config["interface"] != LAB_INTERFACE or config["subnet"] != str(LAB_SUBNET):
        raise BridgeError("只允許本專題的隔離實驗網段。")
    if type(config["train_samples"]) is not int or not 10 <= config["train_samples"] <= 1000:
        raise BridgeError("訓練樣本數必須是 10–1000。")

    if type(config["reuse_models"]) is not bool:
        raise BridgeError("載入模型設定必須是布林值。")

    for key, lower, upper in (
        ("threshold_factor", 1.0, 10.0),
        ("min_threshold", 0.000001, 1.0),
        ("learning_rate", 0.000001, 1.0),
    ):
        value = config[key]
        if type(value) not in (int, float) or not math.isfinite(value) or not lower <= value <= upper:
            raise BridgeError(f"不合法的設定：{key}")
    return config


class WorkerState:
    def __init__(self, factory, lab_check=verify_lab):
        self.factory = factory
        self.lab_check = lab_check
        self.adapter = None
        self.session = None
        self.last_seen = time.monotonic()
        self.last_check = 0.0
        self.stopping = False
        self.extra_logs = []

    def log(self, message):
        self.extra_logs.append({
            "Timestamp": datetime.now().isoformat(timespec="seconds"),
            "Message": message,
        })
        print(message, flush=True)

    def stop(self, reason):
        if self.adapter is not None and self.adapter.running and not self.stopping:
            self.stopping = True
            self.log(reason)
            self.adapter.stop()

    def tick(self):
        if self.adapter is None or not self.adapter.running or self.stopping:
            return
        now = time.monotonic()
        if now - self.last_seen > HEARTBEAT_TIMEOUT:
            self.stop("[Worker] GUI 連線逾時，自動停止監控。")
            return
        if now - self.last_check >= 2.0:
            self.last_check = now
            try:
                self.lab_check()
            except Exception as exc:
                self.stop(f"[Worker] 實驗網路設定改變，停止監控：{exc}")

    def dispatch(self, request):
        if not isinstance(request, dict):
            raise BridgeError("請求格式錯誤。")

        action = request.get("action")
        if action == "init":
            if self.adapter is not None and self.adapter.running:
                raise BridgeError("已有一輪監控正在執行，請先停止。")
            config = validate_config(request.get("config"))
            self.lab_check()
            new_adapter = self.factory(**config)
            self.adapter = new_adapter
            self.session = secrets.token_urlsafe(32)
            self.last_seen = time.monotonic()
            self.last_check = self.last_seen
            self.stopping = False
            self.extra_logs = []
            self.log("[Worker] 已建立 Vesper 監控工作階段。")
            return self.session

        # 除 init 外，僅允許目前 GUI 工作階段操作已有 Adapter。
        if self.adapter is None or request.get("session") != self.session:
            raise BridgeError("後端工作階段已失效，請重新啟動監控。")
        self.last_seen = time.monotonic()

        if action == "running":
            return self.adapter.running

        if action == "add_host":
            if self.adapter.running:
                raise BridgeError("請先停止監控，再新增主機。")
            raw = request.get("target_ip")
            if not isinstance(raw, str):
                raise BridgeError("目標 IP 格式錯誤。")
            try:
                target = ipaddress.ip_address(raw)
            except ValueError as exc:
                raise BridgeError("目標 IP 格式錯誤。") from exc
            local_ips = self.lab_check()
            if (
                not isinstance(target, ipaddress.IPv4Address)
                or target not in LAB_SUBNET
                or target in (LAB_SUBNET.network_address, LAB_SUBNET.broadcast_address)
                or str(target) in local_ips
            ):
                raise BridgeError("目標 IP 不在允許的實驗主機範圍。")
            return self.adapter.add_host(str(target))

        if action == "set_auto_discovery":
            enabled = request.get("enabled")
            if type(enabled) is not bool:
                raise BridgeError("自動探索設定必須是布林值。")
            if self.adapter.running:
                raise BridgeError("請先停止監控，再調整自動探索。")
            return self.adapter.set_auto_discovery(enabled)

        if action == "start":
            self.lab_check()
            # 防止同一 Adapter 在停止未完成時重新開始。
            if self.adapter.running or self.stopping:
                return False
            self.last_check = time.monotonic()
            return self.adapter.start()

        if action == "stop":
            self.stop("[Worker] GUI 要求停止監控。")
            return True

        if action == "get_hosts":
            return self.adapter.get_hosts()

        if action == "get_results":
            return self.adapter.get_results()

        if action == "get_logs":
            logs = self.extra_logs + self.adapter.get_logs()
            self.extra_logs = []
            return logs

        raise BridgeError("不支援的後端操作。")


# ==========================================
# Local IPC server（Linux Unix socket，非 HTTP）
# ==========================================

class BridgeHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(5.0)
        # Linux 核心提供的對端 UID，不信任請求自行宣告的使用者身分。
        try:
            _, uid, _ = struct.unpack(
                "3i",
                self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")),
            )
            if uid != self.server.allowed_uid:
                return

            line = self.rfile.readline(MAX_REQUEST + 1)
            if not line or len(line) > MAX_REQUEST or not line.endswith(b"\n"):
                raise BridgeError("請求超出大小限制或不完整。")
            request = json.loads(line)
            result = self.server.state.dispatch(request)
            response = {"ok": True, "result": json_safe(result)}

        except Exception as exc:
            response = {"ok": False, "error": str(exc)}

        try:
            payload = (json.dumps(response, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
            if len(payload) > MAX_RESPONSE:
                payload = b'{"ok":false,"error":"Response too large"}\n'
            self.wfile.write(payload)
        except (OSError, TypeError, ValueError):
            # GUI 可能已關閉；工作程序會由 heartbeat 機制停止。
            pass


class BridgeServer(socketserver.UnixStreamServer):
    def __init__(self, path, state, allowed_uid):
        self.state = state
        self.allowed_uid = allowed_uid
        super().__init__(str(path), BridgeHandler)
        self.timeout = 0.5


def prepare_socket_path(uid):
    path = socket_path(uid)
    directory = path.parent
    try:
        directory.mkdir(mode=0o711)
    except FileExistsError:
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise BridgeError("後端 socket 目錄權限不正確。")
    directory.chmod(0o711)

    # 避免刪除另一個正在執行的後端 socket。
    if os.path.lexists(path):
        raise BridgeError(
            f"已有後端 socket：{path}。請先在原本的 Terminal 正常結束後端；"
            "若之前異常關機，可正常重啟 Kali 後再試。"
        )
    return path


def run_worker():
    if os.geteuid() != 0:
        raise BridgeError("後端需使用 sudo 啟動；GUI 仍使用一般使用者。")
    try:
        uid = int(os.environ["SUDO_UID"])
        gid = int(os.environ["SUDO_GID"])
    except (KeyError, ValueError) as exc:
        raise BridgeError("請在一般 kali 帳號的 Terminal 使用 sudo 啟動後端。") from exc
    if uid <= 0 or gid < 0:
        raise BridgeError("不允許 root GUI 帳號。")

    verify_lab()
    # 僅具備 Raw Socket 權限的獨立工作程序才匯入原本的 Adapter。
    from model_store import PersistentVesperAdapter, prepare_model_directory

    model_directory = prepare_model_directory(uid)
    state = WorkerState(
        lambda **config: PersistentVesperAdapter(model_directory=model_directory, **config)
    )
    path = prepare_socket_path(uid)
    server = None
    signal_stop = False

    def handle_signal(signum, frame):
        nonlocal signal_stop
        signal_stop = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, handle_signal)

    previous_umask = os.umask(0o177)
    try:
        server = BridgeServer(path, state, uid)
    finally:
        os.umask(previous_umask)
    try:
        # 只有啟動 sudo 的一般使用者可對此 socket 連線。
        os.chmod(path, 0o600)
        os.chown(path, uid, gid)

        print("==============================================", flush=True)
        print(" Vesper Backend Worker", flush=True)
        print(f" 介面：{LAB_INTERFACE}  網段：{LAB_SUBNET}", flush=True)
        print(f" 模型保存位置：{model_directory}", flush=True)
        print(" 後端已就緒，等待一般權限的 GUI 連接。", flush=True)
        print(" 目前不會送出探測封包，等待 GUI 啟動監控。", flush=True)
        print("==============================================", flush=True)

        while not signal_stop:
            server.handle_request()
            state.tick()

    finally:
        server.server_close()
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        try:
            state.stop("[Worker] 正在關閉後端。")
            deadline = time.monotonic() + 15.0
            while state.adapter is not None and state.adapter.running and time.monotonic() < deadline:
                time.sleep(0.1)
            if state.adapter is not None and state.adapter.running:
                print("[Worker] 等待探測結束逾時，結束工作程序。", flush=True)
        finally:
            print("[Worker] 後端已結束。", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Vesper 本機後端橋接程序")
    parser.add_argument("--worker", action="store_true", help="啟動後端 IPC 服務")
    args = parser.parse_args()
    if not args.worker:
        parser.print_help()
    else:
        try:
            run_worker()
        except Exception as error:
            raise SystemExit(f"後端啟動失敗：{error}") from None

# Prompt：
# 建立一個 Backend Adapter，串街Streamlit GUI跟後端程式。

import sys
import time
import threading
import random
import ipaddress

from pathlib import Path
from datetime import datetime
from queue import Queue, Empty

# 將專案根目錄加入 Python 搜尋路徑
ROOT_DIR = Path(__file__).resolve().parent.parent

if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from vesper import (
    HostRegistry,
    LinkProber,
    FeatureExtractor,
    HostProfiler,
)


class VesperBackendAdapter:

    def __init__(
        self,
        interface="eth0",
        subnet="192.168.56.0/24",
        train_samples=50,
        threshold_factor=1.2,
        min_threshold=0.05,
        learning_rate=0.05,
    ):

        # 限制探測範圍為本專題的隔離實驗網路
        if interface != "eth0":
            raise ValueError("僅允許使用實驗網卡 eth0")

        if ipaddress.ip_network(subnet) != ipaddress.ip_network(
            "192.168.56.0/24"
        ):
            raise ValueError("僅允許使用 Vesper-Lab 實驗網段")

        self.interface = interface
        self.subnet = subnet
        self.train_samples = train_samples

        # 建立 Vesper 核心模組
        self.registry = HostRegistry(
            interface=interface,
            subnet_cidr=subnet,
        )

        self.prober = LinkProber(
            interface=interface,
            n_bits=10,
            warmup_samples=20,
            timeout_sec=2.0,
        )

        self.feature_extractor = FeatureExtractor(
            m=5,
            k=15,
        )

        self.profiler = HostProfiler(
            train_samples=train_samples,
            threshold_factor=threshold_factor,
            min_threshold=min_threshold,
            lr=learning_rate,
        )

        # 使用 Queue 傳遞背景執行緒的結果
        self.result_queue = Queue()
        self.log_queue = Queue()

        self._stop_event = threading.Event()
        self._thread = None
        self._lock = threading.Lock()

        self.auto_discovery = False
        self.probe_counts = {}

    @property
    def running(self):
        return (
            self._thread is not None
            and self._thread.is_alive()
        )

    # 建立事件紀錄
    def _log(self, message):

        timestamp = datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

        self.log_queue.put({
            "Timestamp": timestamp,
            "Message": message,
        })

    # 手動新增監控目標
    def add_host(self, target_ip):

        try:
            ip = ipaddress.ip_address(target_ip)
        except ValueError:
            self._log(f"Invalid IP: {target_ip}")
            return False

        if ip not in ipaddress.ip_network(self.subnet):
            self._log(f"IP outside lab network: {target_ip}")
            return False

        if target_ip in self.get_hosts():
            return True

        try:
            success = self.registry.add_host(
                target_ip,
                source="manual",
            )

            if success:
                self._log(f"Host added: {target_ip}")
            else:
                self._log(f"Host verification failed: {target_ip}")

            return success

        except Exception as error:
            self._log(f"Add host error: {error}")
            return False

    # 取得目前監控清單
    def get_hosts(self):

        return sorted(
            self.registry.get_gamma_snapshot()
        )

    # 設定自動探索功能
    def set_auto_discovery(self, enabled):

        # 第一版只允許在停止監控時調整
        if self.running:
            self._log("Stop monitoring before changing discovery")
            return False

        self.auto_discovery = bool(enabled)

        self._log(
            f"Automatic discovery: {self.auto_discovery}"
        )

        return True

    # 執行單次 Vesper 探測
    def _run_probe(self, target_ip):

        x, y, z = self.prober.probe(target_ip)

        features = self.feature_extractor.extract(
            target_ip, x, y, z
        )

        result = self.profiler.process(
            target_ip, features
        )

        # 各 IP 分別累計探測次數
        count = self.probe_counts.get(target_ip, 0) + 1
        self.probe_counts[target_ip] = count

        if result["mode"] == "TRAINING":
            status = "Training"
        elif result["is_anomaly"]:
            status = "Abnormal"
        else:
            status = "Normal"

        threshold = float(result["threshold"])

        # 訓練期間可能尚未建立有效門檻
        if threshold == float("inf"):
            threshold = None

        # 將後端資料轉換成 GUI 統一格式
        record = {
            "Timestamp": datetime.now().isoformat(
                timespec="milliseconds"
            ),
            "Target_IP": target_ip,
            "Probe": count,
            "Impulse_Energy": float(features[0]),
            "Mean_RTT_ms": float(features[1]) * 1000,
            "Jitter_Feature": float(features[2]),
            "Score": float(result["score"]),
            "Threshold": threshold,
            "Mode": result["mode"],
            "Progress": result["progress"],
            "Is_Anomaly": bool(result["is_anomaly"]),
            "Status": status,
            "Source": "Vesper",
        }

        self.result_queue.put(record)

    # 背景監控迴圈
    def _worker(self):

        try:

            if self.auto_discovery:
                self.registry.start_traffic_discovery()

            self._log("Vesper monitoring started")

            while not self._stop_event.is_set():

                targets = self.get_hosts()

                if not targets:
                    self._stop_event.wait(0.2)
                    continue

                # 保留原後端隨機排程的概念
                delay = random.uniform(0.0, 1.0)

                if self._stop_event.wait(delay):
                    break

                target_ip = random.choice(targets)

                try:
                    self._run_probe(target_ip)

                except Exception as error:

                    self._log(
                        f"Probe error ({target_ip}): {error}"
                    )

                    self._stop_event.wait(1.0)

        except Exception as error:

            self._log(f"Backend error: {error}")

        finally:

            self.registry.stop_traffic_discovery()
            self._log("Vesper monitoring stopped")

    # 啟動背景監控
    def start(self):

        with self._lock:

            if self.running:
                return False

            if not self.get_hosts() and not self.auto_discovery:
                self._log("No monitoring targets")
                return False

            self._stop_event.clear()

            self._thread = threading.Thread(
                target=self._worker,
                daemon=True,
            )

            self._thread.start()

            return True

    # 要求停止背景監控
    def stop(self):

        self._stop_event.set()
        self.registry.stop_traffic_discovery()

        self._log("Stop requested")

    # 取得尚未讀取的探測結果
    def get_results(self):

        results = []

        while True:

            try:
                results.append(
                    self.result_queue.get_nowait()
                )
            except Empty:
                break

        return results

    # 取得尚未讀取的事件紀錄
    def get_logs(self):

        logs = []

        while True:

            try:
                logs.append(
                    self.log_queue.get_nowait()
                )
            except Empty:
                break

        return logs

# 模型儲存與載入：沿用 Vesper 的原始 Autoencoder 和特徵擷取器。
# 訓練完成立即保存正常基準；偵測階段的線上更新不會覆蓋此基準。
# 使用純 JSON 數值資料，不使用 pickle，也不需要資料庫。

import hashlib
import ipaddress
import json
import math
import os
import stat
import tempfile
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from backend_adapter import VesperBackendAdapter as BaseAdapter


LAB_SUBNET = ipaddress.ip_network("192.168.56.0/24")
MAX_MODEL_BYTES = 2 * 1024 * 1024
SCHEMA_VERSION = 1
PROJECT_ROOT = Path(__file__).resolve().parent.parent
WEIGHT_SHAPES = {
    "W1": (3, 2),
    "b1": (2,),
    "W2": (2, 3),
    "b2": (3,),
    "feat_min": (3,),
    "feat_max": (3,),
}


def prepare_model_directory(uid):
    """僅後端使用；模型置於本機 root 專用資料夾，避免不安全的檔案路徑。"""
    if os.geteuid() != 0 or type(uid) is not int or uid <= 0:
        raise RuntimeError("模型資料夾必須由既有的 Vesper Worker 建立。")

    base = Path("/var/lib/vesper-gui")
    user_dir = base / str(uid)
    model_dir = user_dir / "models"

    for directory in (base, user_dir, model_dir):
        try:
            directory.mkdir(mode=0o700)
        except FileExistsError:
            pass
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise RuntimeError(f"模型資料夾權限不正確：{directory}")
    return model_dir


def source_fingerprint():
    """核心演算法或原 Adapter 改變後，不默默重用不同版本的模型。"""
    digest = hashlib.sha256()
    for path in (PROJECT_ROOT / "vesper.py", PROJECT_ROOT / "gui" / "backend_adapter.py"):
        digest.update(path.name.encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


def finite_array(value, shape=None):
    array = np.asarray(value, dtype=np.float64)
    if shape is not None and array.shape != shape:
        raise ValueError(f"模型陣列尺寸不相符：{array.shape}，預期 {shape}")
    if not np.all(np.isfinite(array)):
        raise ValueError("模型包含無效數值。")
    return array.copy()


class CheckpointStore:
    def __init__(self, directory, fingerprint):
        self.directory = Path(directory)
        self.fingerprint = fingerprint

    def path_for(self, target_ip):
        ip = ipaddress.IPv4Address(target_ip)
        if ip not in LAB_SUBNET or ip in (LAB_SUBNET.network_address, LAB_SUBNET.broadcast_address):
            raise ValueError("模型 IP 不在實驗網段。")
        return self.directory / f"{ip}.json"

    def metadata(self, adapter, target_ip):
        hp = adapter.profiler
        ks = adapter.feature_extractor.ks_tester
        return {
            "schema": SCHEMA_VERSION,
            "backend_sha256": self.fingerprint,
            "Target_IP": str(target_ip),
            "local_ip": str(adapter.registry.local_ip),
            "interface": adapter.interface,
            "subnet": adapter.subnet,
            "train_samples": int(hp.train_samples),
            "threshold_factor": float(hp.threshold_factor),
            "min_threshold": float(hp.min_threshold),
            "learning_rate": float(hp.lr),
            "ks_m": int(ks.m),
            "ks_k": int(ks.k),
            "ks_eps": float(ks.eps),
            "ks_update_threshold": float(ks.update_threshold),
            "ks_update_prob": float(ks.update_prob),
        }

    def validated_state(self, payload, expected):
        if not isinstance(payload, dict) or payload.get("metadata") != expected:
            raise ValueError("模型的主機、網路、程式版本或訓練設定不同。")

        weights = {
            key: finite_array(payload["weights"][key], shape)
            for key, shape in WEIGHT_SHAPES.items()
        }
        if np.any(weights["feat_max"] < weights["feat_min"]):
            raise ValueError("模型的特徵正規化區間錯誤。")

        scores = finite_array(payload["train_scores"], (expected["train_samples"],))
        if np.any(scores < 0):
            raise ValueError("訓練誤差不可為負數。")
        threshold = float(payload["threshold"])
        correct_threshold = max(
            float(np.max(scores)) * expected["threshold_factor"],
            expected["min_threshold"],
        )
        if (
            not math.isfinite(threshold)
            or threshold <= 0
            or not math.isclose(threshold, correct_threshold, rel_tol=1e-9, abs_tol=1e-12)
        ):
            raise ValueError("模型門檻與訓練資料不相符。")

        refs_raw = payload["ks_references"]
        if not isinstance(refs_raw, list) or len(refs_raw) != expected["ks_m"]:
            raise ValueError("KS jitter 基準樣本數錯誤。")
        refs = []
        for value in refs_raw:
            array = finite_array(value)
            if array.ndim != 1 or not 1 <= len(array) <= 8192:
                raise ValueError("KS jitter 基準陣列尺寸錯誤。")
            refs.append(array)

        history = finite_array(payload["ks_history"])
        if history.ndim != 1 or not 1 <= len(history) <= expected["ks_k"]:
            raise ValueError("KS 滑動視窗歷史資料錯誤。")

        return weights, scores.tolist(), threshold, refs, history.tolist()

    def save(self, adapter, target_ip):
        hp = adapter.profiler
        ks = adapter.feature_extractor.ks_tester
        if not hp._is_trained.get(target_ip, False):
            raise ValueError("模型尚未完成訓練。")
        model = hp._models[target_ip]

        payload = {
            "metadata": self.metadata(adapter, target_ip),
            "saved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "weights": {
                key: getattr(model, key).tolist()
                for key in WEIGHT_SHAPES
            },
            "train_scores": list(hp._train_scores[target_ip]),
            "threshold": float(hp._thresholds[target_ip]),
            "ks_references": [ref.tolist() for ref in ks._reference_db[target_ip]],
            "ks_history": list(ks._p_jit_history[target_ip]),
        }

        # 驗證完整資料後才寫檔，避免以壞資料覆蓋既有模型。
        self.validated_state(payload, payload["metadata"])
        encoded = json.dumps(
            payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"),
        ).encode("utf-8")
        if len(encoded) > MAX_MODEL_BYTES:
            raise ValueError("模型檔案超過大小限制。")

        target = self.path_for(target_ip)
        tmp_name = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb", prefix=".vesper-", dir=self.directory, delete=False,
            ) as temp:
                tmp_name = temp.name
                temp.write(encoded)
                temp.flush()
                os.fsync(temp.fileno())
            os.replace(tmp_name, target)
            tmp_name = None
            dir_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            if tmp_name is not None:
                Path(tmp_name).unlink(missing_ok=True)

        return target

    def load(self, adapter, target_ip):
        path = self.path_for(target_ip)
        # 只讀取一般檔案與固定 IP 檔名，不允許 symlink/FIFO 或任意路徑。
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as file:
            info = os.fstat(file.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_mode & 0o077
                or not 0 < info.st_size <= MAX_MODEL_BYTES
            ):
                raise ValueError("模型檔案權限、型別或大小不正確。")
            raw = file.read(MAX_MODEL_BYTES + 1)
        if len(raw) > MAX_MODEL_BYTES:
            raise ValueError("模型檔案超過大小限制。")
        payload = json.loads(raw)
        expected = self.metadata(adapter, target_ip)
        weights, scores, threshold, refs, history = self.validated_state(payload, expected)

        # 所有欄位通過驗證後，才恢復 HostProfiler 與 KS Tester 狀態。
        hp = adapter.profiler
        ks = adapter.feature_extractor.ks_tester
        hp._ensure_host(target_ip)
        model = hp._models[target_ip]
        for key, array in weights.items():
            setattr(model, key, array)
        hp._train_scores[target_ip] = scores
        hp._thresholds[target_ip] = threshold
        ks._reference_db[target_ip] = refs
        ks._p_jit_history[target_ip] = deque(history, maxlen=ks.k)
        hp._is_trained[target_ip] = True
        return path


class PersistentVesperAdapter(BaseAdapter):
    """只延伸既有 Adapter 的單次 probe；原 Vesper 演算法保持不變。"""

    def __init__(self, *, model_directory, reuse_models=False, **config):
        super().__init__(**config)
        self.reuse_models = bool(reuse_models)
        self.store = CheckpointStore(model_directory, source_fingerprint())
        self._checked_models = set()

    def _run_probe(self, target_ip):
        if target_ip not in self._checked_models:
            self._checked_models.add(target_ip)
            if self.reuse_models:
                try:
                    path = self.store.load(self, target_ip)
                    self._log(f"[模型] {target_ip} 已載入本機模型：{path.name}")
                except FileNotFoundError:
                    self._log(f"[模型] {target_ip} 尚未儲存模型，開始新訓練。")
                except Exception as error:
                    self._log(f"[模型] {target_ip} 無法載入，開始新訓練：{error}")
            else:
                self._log(f"[模型] {target_ip} 開始新模型訓練。")

        was_trained = self.profiler._is_trained.get(target_ip, False)
        super()._run_probe(target_ip)
        is_trained = self.profiler._is_trained.get(target_ip, False)

        # 完成第 N 筆正常訓練樣本時存檔；不在後續偵測階段覆蓋。
        if not was_trained and is_trained:
            try:
                path = self.store.save(self, target_ip)
                self._log(f"[模型] {target_ip} 訓練完成，已儲存本機模型：{path.name}")
            except Exception as error:
                self._log(f"[模型] {target_ip} 儲存失敗（監控繼續）：{error}")

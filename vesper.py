import ipaddress
import random
import secrets
import threading
import time
from collections import deque
from typing import Callable, Dict, List, Optional, Set, Tuple
import numpy as np
from scipy.stats import ks_2samp
from scapy.all import IP, ICMP, Raw, sr1, send, sniff, get_if_addr, conf


class HostRegistry:
    """
    對應論文 V-B Orchestrator (OR) 第一部分：目標清單 Γ 的建立與維護
    1. 包含所有同網段區網 IP，但排除本機自己
    2. 兩種觸發條件：
       - 在網路流量中觀察到同網段的新 IP（被動監聽）
       - 使用者手動新增
    3. 驗證條件：先 ping 該 IP，檢查回傳封包的 IPv4 標頭 TTL 欄位，
       確認沒有經過任何路由器，才將該 IP 加入 Γ
    """

    def __init__(self, interface: str, subnet_cidr: str):
        """
        :param interface: 監聽的網卡名稱，例如 'eth0'
        :param subnet_cidr: 本機所屬網段，例如 '192.168.1.0/24'
        """
        self.interface = interface
        self.network = ipaddress.ip_network(subnet_cidr, strict=False)
        self.local_ip = get_if_addr(interface)  # 取得本機 IP，用來排除自己

        # 保護清單 Γ（使用 set 避免重複，並用 Lock 確保多執行緒安全）
        self.gamma: Set[str] = set()
        self._lock = threading.Lock()

        # 記錄已經檢查過的 IP（包含未通過驗證的），避免對同一 IP 重複發送 ping 驗證
        self._seen_ips: Set[str] = set()

        # 常見作業系統的預設初始 TTL（論文未寫死數值，此為一般網路協定慣例）
        self.initial_ttls = {64, 128, 255}

        # 控制被動監聽執行緒的開關
        self._running = False
        self._sniff_thread: Optional[threading.Thread] = None

    def _is_valid_candidate(self, ip_str: str) -> bool:
        """初步過濾：是否為同網段、且不是本機自己、也不是網路位址/廣播位址"""
        if ip_str in {self.local_ip, "10.0.2.1", "10.0.2.2", "10.0.2.254"}:
            return False  # 排除本機自己與 VMware 虛擬閘道

        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return False

        # 確認屬於同一 IPv4 網段，且排除 network/broadcast address
        if ip_obj not in self.network:
            return False
        if ip_obj == self.network.network_address or ip_obj == self.network.broadcast_address:
            return False

        return True

    def _verify_no_router_via_ping(self, target_ip: str, timeout: float = 1.0) -> bool:
        """
        論文 V-B 驗證條件：
        對目標 IP 送出 ICMP Echo Request，檢查回傳封包的 IPv4 標頭 TTL 欄位，
        確認沒有經過任何路由器（TTL 未遞減）。
        """
        pkt = IP(dst=target_ip) / ICMP()
        reply = sr1(pkt, iface=self.interface, timeout=timeout, verbose=False)

        if reply is None or not reply.haslayer(IP):
            print(f"[OR][驗證失敗] {target_ip} 無回應")
            return False

        ttl = reply[IP].ttl
        # 若回傳的 TTL 等於常見預設初始值，代表沒有經過任何路由器轉發（未減 1）
        if ttl in self.initial_ttls:
            print(f"[OR][驗證通過] {target_ip} 回傳 TTL={ttl}（確認未經路由器）")
            return True
        else:
            print(f"[OR][驗證失敗] {target_ip} 回傳 TTL={ttl}（可能經過路由器）")
            return False

    def add_host(self, ip_str: str, source: str = "manual") -> bool:
        """
        觸發新增候選 IP（支援 'traffic' 被動流量發現 與 'manual' 使用者手動新增）
        """
        if not self._is_valid_candidate(ip_str):
            return False

        with self._lock:
            if ip_str in self.gamma:
                return False
            # 如果是流量監聽發現的，已經檢查過的就不再重複 ping
            if source == "traffic" and ip_str in self._seen_ips:
                return False
            self._seen_ips.add(ip_str)

        print(f"[OR][觸發:{source}] 發現同網段候選 IP: {ip_str}，開始執行 TTL 驗證...")

        # 執行 TTL 驗證
        if self._verify_no_router_via_ping(ip_str):
            with self._lock:
                self.gamma.add(ip_str)
            print(f"[OR][加入 Γ] {ip_str} 已加入保護清單 Γ（目前數量: {len(self.gamma)}）")
            return True
        return False

    def _packet_callback(self, pkt):
        """Scapy sniff 的回呼函式：從區網流量中觀察新出現的同網段 IP"""
        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            # 檢查來源與目的 IP 是否為同網段新主機
            if src_ip not in self._seen_ips and self._is_valid_candidate(src_ip):
                threading.Thread(target=self.add_host, args=(src_ip, "traffic"), daemon=True).start()
            if dst_ip not in self._seen_ips and self._is_valid_candidate(dst_ip):
                threading.Thread(target=self.add_host, args=(dst_ip, "traffic"), daemon=True).start()

    def start_traffic_discovery(self):
        """啟動背景執行緒，持續被動監聽網路流量以發現同網段新 IP"""
        if self._running:
            return
        self._running = True
        self._sniff_thread = threading.Thread(
            target=lambda: sniff(
                iface=self.interface,
                filter="ip",
                prn=self._packet_callback,
                store=False,
                stop_filter=lambda _: not self._running,
            ),
            daemon=True,
        )
        self._sniff_thread.start()
        print(f"[OR] 已啟動流量監聽（網卡: {self.interface}, 本機 IP: {self.local_ip}, 網段: {self.network}）")

    def stop_traffic_discovery(self):
        """停止背景流量監聽"""
        self._running = False

    def get_gamma_snapshot(self) -> list:
        """取得目前清單 Γ 的複製版本，供排程器隨機挑選"""
        with self._lock:
            return list(self.gamma)





class OrchestratorScheduler:
    """
    對應論文 V-B Orchestrator (OR) 第二部分：
    每次送出一次 probe 後，在接下來 1 秒內的隨機時間點，
    從清單 Γ 中隨機挑選一台主機 j ∈ Γ，交給 LP 啟動探測。
    """

    def __init__(self, registry: HostRegistry, lp_callback: Callable[[str], None]):
        """
        :param registry: 第一部分的 HostRegistry 實例（提供清單 Γ）
        :param lp_callback: 負責啟動 Link Prober (LP) 的函式，接收目標 IP 字串
        """
        self.registry = registry
        self.lp_callback = lp_callback
        self._running = False

    def start(self):
        """啟動 OR 主排程迴圈"""
        self._running = True
        print("[OR] 排程器已啟動，等待清單 Γ 中出現主機...")

        try:
            while self._running:
                targets = self.registry.get_gamma_snapshot()

                if not targets:
                    # Γ 還是空的，稍等一下再檢查，避免空轉吃滿 CPU
                    time.sleep(0.2)
                    continue

                # 1. 在接下來 1 秒內的隨機時間點觸發
                delay = random.uniform(0.0, 1.0)
                time.sleep(delay)

                # 醒來後重新取得最新 Γ（以防睡眠期間有新主機加入）
                targets = self.registry.get_gamma_snapshot()
                if not targets:
                    continue

                # 2. 從清單 Γ 中隨機挑選一台主機 j ∈ Γ
                selected_ip = random.choice(targets)

                # 3. 交給 Link Prober (LP) 啟動一次完整的探測（probe）
                #    註：這裡會等該次 LP probe 完成後，才進入下一輪的「接下來 1 秒內隨機等待」
                self.lp_callback(selected_ip)

        except KeyboardInterrupt:
            self.stop()

    def stop(self):
        """停止 OR 主排程迴圈"""
        self._running = False
        print("[OR] 排程器已停止。")





class MLSGenerator:
    """
    對應論文 V-C 與附錄 Fig. 29：MLS Generator
    透過 LFSR 產生長度 N = 2^m - 1 的偽隨機二元序列 s
    論文實驗參數：m = 10, N = 1023, Taps[10] = {7}
    """

    # 論文附錄 Fig. 29 提供的完整 Taps 表
    TAPS_TABLE = {
        2: [1], 3: [2], 4: [3], 5: [3], 6: [5], 7: [6],
        8: [7, 6, 1], 9: [5], 10: [7], 11: [9], 12: [11, 10, 4],
        13: [12, 11, 8], 14: [13, 12, 2], 15: [14], 16: [15, 13, 4],
    }

    def __init__(self, n_bits: int = 10):
        if n_bits not in self.TAPS_TABLE:
            raise ValueError(f"不支援的 n_bits={n_bits}，請使用 2~16")
        self.n_bits = n_bits
        self.taps = self.TAPS_TABLE[n_bits]
        self.length = (2 ** n_bits) - 1  # m=10 -> N=1023

    def get_seq(self) -> List[int]:
        """產生一次長度為 N 的二元序列 s (元素為 0 或 1)"""
        # 使用 CSPRNG 產生初始狀態，且避免全 0（全 0 在 XOR 下會永遠輸出 0）
        while True:
            random_num = secrets.randbits(self.n_bits)
            if random_num != 0:
                break

        state = [(random_num >> i) & 1 for i in range(self.n_bits)]
        seq = [0] * self.length
        idx = 0

        # 完全對應論文 Fig. 29 第 31~39 行的 LFSR 迴圈邏輯
        for i in range(self.length):
            feedback = state[idx]
            seq[i] = feedback
            for tap in self.taps:
                feedback ^= state[(tap + idx) % self.n_bits]
            state[idx] = feedback
            idx = (idx + 1) % self.n_bits

        return seq



class MLSModulator:
    """
    對應論文 IV-C2 與 V-C：MLS Modulator
    將二元序列 s 調變為乙太網路訊框長度序列 x
    1 -> 1542 bytes (42 bytes 標頭 + 1500 bytes payload)
    0 -> 42 bytes   (42 bytes 標頭 + 0 bytes payload)
    """

    HEADER_SIZE = 42       # Ethernet (14) + IPv4 (20) + ICMP (8)
    MIN_FRAME_SIZE = 42    # s[n] = 0 -> payload 0 bytes
    MAX_FRAME_SIZE = 1542  # s[n] = 1 -> payload 1500 bytes

    @classmethod
    def modulate(cls, s: List[int]) -> List[int]:
        """回傳乙太網路訊框大小序列 x"""
        return [cls.MAX_FRAME_SIZE if bit == 1 else cls.MIN_FRAME_SIZE for bit in s]

    @classmethod
    def get_payload_size(cls, frame_size: int) -> int:
        """從訊框總大小換算成 ICMP payload 的 byte 數"""
        return frame_size - cls.HEADER_SIZE






class LinkProber:
    """
    對應論文 V-C：Link Prober (LP)
    包含 Excitation Emitter 與 Echo Receiver 雙執行緒並發收發
    """

    def __init__(self, interface: str, n_bits: int = 10,
                 warmup_samples: int = 20, timeout_sec: float = 2.0):
        """
        :param interface: 發送/接收網卡名稱，例如 'eth0'
        :param n_bits: MLS 位元數（論文實驗為 10 -> N=1023）
        :param warmup_samples: 保守設定，預先量測 μ_RTT* 的 1542B 封包數量
        :param timeout_sec: 保守設定，發送完畢後等待收齊所有回覆的逾時秒數
        """
        self.interface = interface
        self.mls_gen = MLSGenerator(n_bits=n_bits)
        self.warmup_samples = warmup_samples
        self.timeout_sec = timeout_sec

        # 用來產生每回合不重複的 ICMP Identifier (0 ~ 65535)
        self._probe_id_counter = 0

        # 快取每個目標 IP 已量測到的 μ_RTT*（單位：奈秒）
        self._mu_rtt_star_ns: dict[str, float] = {}

    def _next_probe_id(self) -> int:
        self._probe_id_counter = (self._probe_id_counter + 1) % 65536
        if self._probe_id_counter == 0:
            self._probe_id_counter = 1
        return self._probe_id_counter

    def _measure_mu_rtt_star_ns(self, target_ip: str) -> float:
        """
        規則 1 前置：量測目標主機對最大封包（1542 bytes）的平均 RTT (μ_RTT*)
        回傳單位：奈秒 (ns)
        """
        if target_ip in self._mu_rtt_star_ns:
            return self._mu_rtt_star_ns[target_ip]

        payload = b"A" * MLSModulator.get_payload_size(MLSModulator.MAX_FRAME_SIZE)
        rtts_ns = []

        for seq in range(self.warmup_samples):
            pkt = IP(dst=target_ip) / ICMP(id=65535, seq=seq) / Raw(load=payload)
            t_tx = time.perf_counter_ns()
            reply = sr1(pkt, iface=self.interface, timeout=1.0, verbose=False)
            t_rx = time.perf_counter_ns()
            if reply is not None:
                rtts_ns.append(t_rx - t_tx)

        if not rtts_ns:
            # 保守預設值：若預熱全逾時，給 1ms (1,000,000 ns) 避免除以零
            mu_ns = 1_000_000.0
        else:
            mu_ns = sum(rtts_ns) / len(rtts_ns)

        self._mu_rtt_star_ns[target_ip] = mu_ns
        return mu_ns

    @staticmethod
    def _busy_wait_until(target_ns: int):
        """高精度等待直到指定奈秒時間戳，避免 time.sleep 在微秒級誤差過大"""
        while time.perf_counter_ns() < target_ns:
            pass

    def probe(self, target_ip: str) -> Tuple[List[int], List[float], List[float]]:
        """
        對目標主機 target_ip 執行一次完整的 MLS 探測
        回傳：(x, y, z)
          x: 訊框大小序列 (bytes)，長度 N
          y: RTT 序列 (sec)，長度 N
          z: Jitter 序列 (sec)，長度 N-1
        """
        # 1. 產生二元序列 s 與調變後的封包大小序列 x
        s = self.mls_gen.get_seq()
        x = MLSModulator.modulate(s)
        N = len(x)

        # 規則 1：計算發送間隔 1/f_s = (1/2) * μ_RTT*
        mu_rtt_star_ns = self._measure_mu_rtt_star_ns(target_ip)
        interval_ns = int(mu_rtt_star_ns / 2.0)

        # 規則 2：產生本回合專屬的 ICMP Identifier
        probe_id = self._next_probe_id()

        # 規則 3：用來記錄奈秒精度時間戳的陣列
        t_tx: List[Optional[int]] = [None] * N
        t_rx: List[Optional[int]] = [None] * N

        # 規則 4：收齊控制旗標
        received_count = 0
        recv_lock = threading.Lock()
        all_done = threading.Event()
        stop_sniff = threading.Event()

        # 先預先組好兩組固定大小的 Raw payload，減少發送迴圈內的記憶體配置開銷
        payload_min = b""
        payload_max = b"X" * MLSModulator.get_payload_size(MLSModulator.MAX_FRAME_SIZE)

        # ---------- Echo Receiver 執行緒 ----------
        def handle_reply(pkt):
            nonlocal received_count
            # 精準記錄接收時間戳（規則 3：奈秒精度）
            now_ns = time.perf_counter_ns()

            if not (pkt.haslayer(IP) and pkt.haslayer(ICMP)):
                return
            if pkt[IP].src != target_ip:
                return
            icmp_layer = pkt[ICMP]
            # Type 0 = Echo Reply；比對本回合的 Identifier（規則 2）
            if icmp_layer.type != 0 or icmp_layer.id != probe_id:
                return

            seq = icmp_layer.seq
            if 0 <= seq < N:
                with recv_lock:
                    if t_rx[seq] is None:
                        t_rx[seq] = now_ns
                        received_count += 1
                        if received_count == N:
                            all_done.set()

        def receiver_worker():
            sniff(
                iface=self.interface,
                filter=f"icmp and src host {target_ip}",
                prn=handle_reply,
                store=False,
                stop_filter=lambda _: stop_sniff.is_set() or all_done.is_set(),
            )

        # ---------- Excitation Emitter 執行緒 ----------
        def emitter_worker():
            # 建立單一 Raw L3 socket 重複使用，大幅降低 Scapy 每次 send() 的額外延遲
            sock = conf.L3socket(iface=self.interface)
            try:
                next_send_ns = time.perf_counter_ns()
                for n in range(N):
                    payload = payload_max if x[n] == MLSModulator.MAX_FRAME_SIZE else payload_min
                    # 規則 2：Sequence_Number = n，Identifier = probe_id
                    pkt = IP(dst=target_ip) / ICMP(id=probe_id, seq=n) / Raw(load=payload)

                    # 等待至發送間隔點（規則 1）
                    self._busy_wait_until(next_send_ns)
                    # 記錄發送時間戳（規則 3）
                    t_tx[n] = time.perf_counter_ns()
                    sock.send(pkt)

                    next_send_ns += interval_ns
            finally:
                sock.close()

        # 啟動接收執行緒，稍微等它 ready 後再開始發送
        recv_thread = threading.Thread(target=receiver_worker, daemon=True)
        recv_thread.start()
        time.sleep(0.05)

        emit_thread = threading.Thread(target=emitter_worker, daemon=True)
        emit_thread.start()

        # 規則 4：等發送執行緒結束，並等待所有 N 個 Echo_Reply 收齊（或逾時）
        emit_thread.join()
        all_done.wait(timeout=self.timeout_sec)
        stop_sniff.set()
        recv_thread.join(timeout=0.5)

        # 四、MLS Demodulator：計算 y (RTT) 與 z (Jitter)
        y, z = MLSDemodulator.demodulate(t_tx, t_rx, self.timeout_sec)
        return x, y, z



class MLSDemodulator:
    """
    對應論文 IV-C1 公式(4)、IV-C4 公式(6) 與 V-C：MLS Demodulator
    將奈秒時間戳 T_tx 與 T_rx 轉換為輸出訊號 y (RTT) 與 z (Jitter)
    """

    @staticmethod
    def demodulate(
        t_tx: List[Optional[int]],
        t_rx: List[Optional[int]],
        timeout_sec: float,
    ) -> Tuple[List[float], List[float]]:
        N = len(t_tx)
        y: List[float] = []
        z: List[float] = []

        # 1. 計算 RTT 訊號 y[n] = T_rx[n] - T_tx[n]（單位轉為秒）
        for n in range(N):
            if t_tx[n] is not None and t_rx[n] is not None:
                rtt_sec = (t_rx[n] - t_tx[n]) / 1e9
            else:
                # 若該封包逾時未收到（例如 DoS 掉包），以保守 timeout_sec 紀錄
                rtt_sec = timeout_sec
            y.append(rtt_sec)

        # 2. 計算 Jitter 訊號 z[t] = T_rx[t] - T_rx[t-1]（相鄰回覆抵達時間差，單位轉為秒）
        for t in range(1, N):
            if t_rx[t] is not None and t_rx[t - 1] is not None:
                jit_sec = (t_rx[t] - t_rx[t - 1]) / 1e9
            else:
                jit_sec = timeout_sec
            z.append(jit_sec)

        return y, z



class ImpulseExtractor:
    """
    對應論文 V-D1 公式(9)：Impulse Extractor
    利用 Parseval 定理，直接由 x 與 y 的離散傅立葉轉換 (DFT) 計算脈衝響應能量 v_E_h
    """

    @staticmethod
    def extract(x: List[int], y: List[float], eps: float = 1e-12) -> float:
        x_arr = np.asarray(x, dtype=np.float64)
        y_arr = np.asarray(y, dtype=np.float64)
        N = len(x_arr)

        if N == 0 or len(y_arr) != N:
            raise ValueError("輸入訊號 x 與輸出訊號 y 長度必須相同且不為 0")

        # 計算 DFT（FFT 加速）
        X = np.fft.fft(x_arr)
        Y = np.fft.fft(y_arr)

        # 避免 X[k] 過小導致除以零（保守保護）
        X_safe = np.where(np.abs(X) < eps, eps, X)

        # Parseval 定理：E_h = (1/N) * sum(|Y[k] / X[k]|^2)
        ratio = Y / X_safe
        v_eh = float(np.mean(np.abs(ratio) ** 2))
        return v_eh


class DCExtractor:
    """
    對應論文 V-D2 與 Fig. 10：DC Extractor
    只篩選最大乙太網路訊框 (1542 bytes) 對應的 RTT 取平均，
    用來放大 MitM 攻擊造成的額外跳數延遲 (2 * T_hop)
    """

    MAX_FRAME_SIZE = 1542

    @classmethod
    def extract(cls, x: List[int], y: List[float]) -> float:
        large_rtts = [rtt for size, rtt in zip(x, y) if size == cls.MAX_FRAME_SIZE]

        if not large_rtts:
            # 保守保護：若序列中完全沒有 1542 bytes 封包（理論上 MLS 不會發生），退回整體平均
            return float(np.mean(y)) if y else 0.0

        return float(np.mean(large_rtts))



class KSTester:
    """
    對應論文 V-D3 公式(10) 與 VI：KS Tester
    維護每台主機 j 的正常 jitter 參考集合 Z_j (m=5)
    透過雙樣本 KS 檢定取得最大 p-value 的對數似然 p_jit，
    再取最近 k=15 次探測的平均值作為特徵 v_jit
    """

    def __init__(
        self,
        m: int = 5,                  # 論文參數：Z_j 參考樣本數
        k: int = 15,                 # 論文參數：p_jit 滑動平均視窗
        update_threshold: float = -0.1,  # 保守設定：認定 v_jit ≈ 0 的門檻
        update_prob: float = 0.1,        # 保守設定：隨機更新 Z_j 的機率 (10%)
        eps: float = 1e-12,              # 保守設定：避免 log(0)
    ):
        self.m = m
        self.k = k
        self.update_threshold = update_threshold
        self.update_prob = update_prob
        self.eps = eps

        # 依目標主機 IP 各自維護：
        #   Z_j: list[np.ndarray]，最多存 m 筆參考 jitter 樣本
        #   p_jit_history: deque[float]，最多存最近 k 筆 p_jit
        self._reference_db: Dict[str, List[np.ndarray]] = {}
        self._p_jit_history: Dict[str, deque] = {}

    def extract(self, target_ip: str, z_0: List[float]) -> float:
        z_arr = np.asarray(z_0, dtype=np.float64)

        if target_ip not in self._reference_db:
            self._reference_db[target_ip] = []
            self._p_jit_history[target_ip] = deque(maxlen=self.k)

        z_refs = self._reference_db[target_ip]
        history = self._p_jit_history[target_ip]

        # 階段一：Z_j 尚未存滿 m 筆（冷啟動初始化）
        if len(z_refs) < self.m:
            z_refs.append(z_arr)
            p_jit = 0.0
            history.append(p_jit)
            return float(np.mean(history))

        # 階段二：與 Z_j 中所有 m 筆參考樣本進行雙樣本 KS 檢定，取最大 p-value
        p_values = [ks_2samp(z_arr, ref).pvalue for ref in z_refs]
        max_p = max(max(p_values), self.eps)  # eps 防止 log(0)
        p_jit = float(np.log(max_p))

        # 加入歷史紀錄並計算最近 k 次的平均值 v_jit
        history.append(p_jit)
        v_jit = float(np.mean(history))

        # 階段三：論文規則「若 v_jit ≈ 0，隨機決定是否以 z_0 更新 Z_j」
        if v_jit > self.update_threshold and random.random() < self.update_prob:
            replace_idx = random.randrange(self.m)
            z_refs[replace_idx] = z_arr

        return v_jit


class FeatureExtractor:
    """
    整合 FE 的三個子模組，將單次 probe 的 (x, y, z) 轉為三維特徵向量 v = (v_E_h, v_rtt*, v_jit)
    """

    def __init__(self, m: int = 5, k: int = 15):
        self.impulse_extractor = ImpulseExtractor()
        self.dc_extractor = DCExtractor()
        self.ks_tester = KSTester(m=m, k=k)

    def extract(self, target_ip: str, x: List[int], y: List[float], z: List[float]) -> Tuple[float, float, float]:
        v_eh = self.impulse_extractor.extract(x, y)
        v_rtt_star = self.dc_extractor.extract(x, y)
        v_jit = self.ks_tester.extract(target_ip, z)
        return (v_eh, v_rtt_star, v_jit)


class SimpleAutoencoder:
    """
    對應論文 V-E Host Profiler (HP) 核心模型：極簡型 3-2-3 Autoencoder
    使用純 numpy 實作，可在 CPU 上即時完成單筆線上訓練與推論
    內建動態 Min-Max 正規化，確保三個不同量級的特徵縮放到 [0, 1] 區間
    """

    def __init__(self, input_dim: int = 3, hidden_dim: int = 2, lr: float = 0.05, eps: float = 1e-12):
        self.input_dim = input_dim
        self.hidden_dim = hidden_dim
        self.lr = lr
        self.eps = eps

        # 初始化權重（Xavier-like 小隨機數）與偏差項
        rng = np.random.default_rng()
        self.W1 = rng.normal(0.0, 0.5, (input_dim, hidden_dim))
        self.b1 = np.zeros(hidden_dim)
        self.W2 = rng.normal(0.0, 0.5, (hidden_dim, input_dim))
        self.b2 = np.zeros(input_dim)

        # 動態 Min-Max 正規化統計量
        self.feat_min = np.full(input_dim, np.inf, dtype=np.float64)
        self.feat_max = np.full(input_dim, -np.inf, dtype=np.float64)

    @staticmethod
    def _sigmoid(x: np.ndarray) -> np.ndarray:
        x_clipped = np.clip(x, -50.0, 50.0)
        return 1.0 / (1.0 + np.exp(-x_clipped))

    def update_scaler(self, v: np.ndarray):
        """訓練階段更新每個特徵的動態 min / max"""
        self.feat_min = np.minimum(self.feat_min, v)
        self.feat_max = np.maximum(self.feat_max, v)

    def normalize(self, v: np.ndarray) -> np.ndarray:
        """將原始特徵向量 v 正規化到 [0, 1]（偵測期不更新 scaler，避免攻擊資料污染）"""
        denom = self.feat_max - self.feat_min
        denom_safe = np.where(denom < self.eps, 1.0, denom)
        norm = (v - self.feat_min) / denom_safe
        # 若特徵尚未出現變化（max == min），固定回傳 0.5；偵測期異常值允許超出 [0, 1]
        norm = np.where(denom < self.eps, 0.5, norm)
        return norm

    def forward(self, x_norm: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
        """前向傳播：輸入 x_norm -> 隱藏層 h -> 重建輸出 x_hat"""
        h = self._sigmoid(x_norm @ self.W1 + self.b1)
        x_hat = self._sigmoid(h @ self.W2 + self.b2)
        return h, x_hat

    def train_step(self, x_norm: np.ndarray) -> np.ndarray:
        """單筆樣本反向傳播（SGD），更新 W1, b1, W2, b2"""
        h, x_hat = self.forward(x_norm)

        # 輸出層梯度：d(MSE)/d(x_hat) * sigmoid'(x_hat)
        err = x_hat - x_norm
        d_out = err * x_hat * (1.0 - x_hat)

        # 隱藏層梯度
        d_hidden = (d_out @ self.W2.T) * h * (1.0 - h)

        # 更新權重與偏差
        self.W2 -= self.lr * np.outer(h, d_out)
        self.b2 -= self.lr * d_out
        self.W1 -= self.lr * np.outer(x_norm, d_hidden)
        self.b1 -= self.lr * d_hidden

        return x_hat


class AnomalyScorer:
    """
    對應論文 V-E：異常分數計算
    使用輸入與 Autoencoder 重建輸出之間的 RMSE 作為異常分數
    """

    @staticmethod
    def rmse(x_norm: np.ndarray, x_hat: np.ndarray) -> float:
        return float(np.sqrt(np.mean((x_norm - x_hat) ** 2)))


class HostProfiler:
    """
    對應論文 V-E：Host Profiler (HP)
    為清單 Γ 中的每台主機 j 獨立維護一個 Autoencoder 與兩階段狀態機：
      1. Training Mode：蒐集前 train_samples 筆資料，線上訓練並建立門檻 τ
      2. Execution Mode：計算重建誤差 RMSE，s > τ 發出警報且拒絕更新模型
    """

    def __init__(
        self,
        train_samples: int = 50,     # 保守設定：訓練期樣本數
        threshold_factor: float = 1.5,  # 保守設定：門檻 = 訓練最大誤差 * 1.5
        min_threshold: float = 0.05,    # 保守設定：最低保底門檻，避免誤報
        lr: float = 0.05,               # 保守設定：學習率
    ):
        self.train_samples = train_samples
        self.threshold_factor = threshold_factor
        self.min_threshold = min_threshold
        self.lr = lr

        # 依目標 IP 各自維護狀態
        self._models: Dict[str, SimpleAutoencoder] = {}
        self._train_scores: Dict[str, List[float]] = {}
        self._thresholds: Dict[str, float] = {}
        self._is_trained: Dict[str, bool] = {}

    def _ensure_host(self, target_ip: str):
        if target_ip not in self._models:
            self._models[target_ip] = SimpleAutoencoder(input_dim=3, hidden_dim=2, lr=self.lr)
            self._train_scores[target_ip] = []
            self._thresholds[target_ip] = np.inf
            self._is_trained[target_ip] = False

    def process(self, target_ip: str, feature_vec: Tuple[float, float, float]) -> Dict:
        """
        接收 FE 算出的 3 維特徵向量 (v_E_h, v_rtt*, v_jit)
        回傳狀態字典，方便終端機印出與後續接 GUI
        """
        self._ensure_host(target_ip)
        model = self._models[target_ip]
        v = np.asarray(feature_vec, dtype=np.float64)

        # ---------- 階段一：訓練階段 (Training Mode) ----------
        if not self._is_trained[target_ip]:
            model.update_scaler(v)
            x_norm = model.normalize(v)
            x_hat = model.train_step(x_norm)
            score = AnomalyScorer.rmse(x_norm, x_hat)

            scores_list = self._train_scores[target_ip]
            scores_list.append(score)

            count = len(scores_list)
            if count >= self.train_samples:
                max_train_score = max(scores_list)
                tau = max(max_train_score * self.threshold_factor, self.min_threshold)
                self._thresholds[target_ip] = tau
                self._is_trained[target_ip] = True

            return {
                "mode": "TRAINING",
                "progress": f"{count}/{self.train_samples}",
                "score": score,
                "threshold": self._thresholds[target_ip],
                "is_anomaly": False,
            }

        # ---------- 階段二：偵測階段 (Execution Mode) ----------
        x_norm = model.normalize(v)
        _, x_hat = model.forward(x_norm)
        score = AnomalyScorer.rmse(x_norm, x_hat)
        tau = self._thresholds[target_ip]
        is_anomaly = score > tau

        # 安全機制：只有在「正常 (is_anomaly=False)」時才進行微幅線上更新；
        # 一旦判定異常，絕對不把該筆資料拿去訓練，防止攻擊者毒化模型。
        if not is_anomaly:
            model.train_step(x_norm)

        return {
            "mode": "DETECTION",
            "progress": "READY",
            "score": score,
            "threshold": tau,
            "is_anomaly": is_anomaly,
        }



if __name__ == "__main__":
    # 請改成你 VM 的實際網卡名稱與網段
    INTERFACE = "eth0"
    SUBNET = "10.0.2.0/24"
    

    # 一、建立目標清單 Γ
    registry = HostRegistry(interface=INTERFACE, subnet_cidr=SUBNET)

    # 觸發條件 A：啟動背景流量監聽，自動發現同網段新 IP
    #registry.start_traffic_discovery()

    # 觸發條件 B：使用者手動新增（取消註解並填入你的測試目標 IP）
    registry.add_host("10.0.2.129", source="manual")

    fe = FeatureExtractor(m=5, k=15)

    # 二、建立 Link Prober (LP)
    prober = LinkProber(
        interface=INTERFACE,
        n_bits=10,           # 論文參數：m=10, N=1023
        warmup_samples=20,   # 保守設定
        timeout_sec=2.0      # 保守設定
    )


    # 建立 Host Profiler (HP)
    hp = HostProfiler(
        train_samples=50,
        threshold_factor=1.2,
        min_threshold=0.05,
        lr=0.05,
    )


    def run_lp_probe(target_ip: str):
        timestamp = time.strftime("%H:%M:%S", time.localtime())

        print(f"[{timestamp}] [OR -> LP] 隨機選中 {target_ip}，啟動 MLS 探測...")
        x, y, z = prober.probe(target_ip)
        v = fe.extract(target_ip, x, y, z)
        result = hp.process(target_ip, v)
        if result["mode"] == "TRAINING":
            print(
                f"[{timestamp}] [HP 訓練中 {result['progress']}] {target_ip} | "
                f"v=({v[0]:.3e}, {v[1]:.5f}, {v[2]:.3f}) | score={result['score']:.4f}"
            )
        else:
            status = "!!! [ALERT: 疑似 MitM 攻擊] !!!" if result["is_anomaly"] else "正常"
            print(
                f"[{timestamp}] [HP 偵測:{status}] {target_ip} | "
                f"score={result['score']:.4f} / tau={result['threshold']:.4f}"
            )


    # 三、啟動隨機排程器，每秒隨機挑時間與目標交給 LP
    scheduler = OrchestratorScheduler(registry=registry, lp_callback=run_lp_probe)
    try:
        scheduler.start()
    finally:
        registry.stop_traffic_discovery()

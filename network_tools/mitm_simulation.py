# Prompt:
# 幫我寫一個隔離式 MITM 模擬器。

import argparse
import csv
import math
import os
import subprocess
import time

from datetime import datetime
from pathlib import Path

BRIDGE = "br-vesper"
INTERFACE = "eth1"
HANDLE = "7421:"

LOG_DIR = (
    Path(__file__).resolve().parent.parent
    / "experiments"
    / "mitm_simulation"
)

LOG_FILE = LOG_DIR / "mitm_simulation_log.csv"

def run(*args):
    return subprocess.run(
        args,
        check=True,
        capture_output=True,
        text=True
    ).stdout.strip()

def verify_lab():
    if os.geteuid() != 0:
        raise RuntimeError("請使用 sudo 執行。")

    if run("ip", "route", "show", "default"):
        raise RuntimeError("請先關閉 NAT。")

    if run("ip", "-6", "route", "show", "default"):
        raise RuntimeError("請先移除 IPv6 預設路由。")

    ports = Path(f"/sys/class/net/{BRIDGE}/brif")

    if not ports.is_dir():
        raise RuntimeError("實驗 Bridge 尚未建立。")

    if {p.name for p in ports.iterdir()} != {"eth0", "eth1"}:
        raise RuntimeError("實驗 Bridge 網卡配置不正確。")

def log_event(event, args):
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    new_file = not LOG_FILE.exists()

    with LOG_FILE.open("a", newline="") as file:
        writer = csv.writer(file)

        if new_file:
            writer.writerow([
                "Timestamp", "Event",
                "Delay_ms", "Jitter_ms",
                "Packet_Loss_percent"
            ])

        writer.writerow([
            datetime.now().isoformat(timespec="seconds"),
            event,
            args.delay,
            args.jitter,
            args.loss
        ])

def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--delay", type=float, default=10)
    parser.add_argument("--jitter", type=float, default=0)
    parser.add_argument("--loss", type=float, default=0)
    parser.add_argument("--duration", type=int, default=120)

    args = parser.parse_args()

    if not (
        math.isfinite(args.delay)
        and math.isfinite(args.jitter)
        and math.isfinite(args.loss)
        and 0 <= args.delay <= 1000
        and 0 <= args.jitter <= args.delay
        and 0 <= args.loss <= 100
        and 1 <= args.duration <= 3600
    ):
        parser.error("實驗參數超出允許範圍")

    verify_lab()

    current = run("tc", "qdisc", "show", "dev", INTERFACE)
    roots = [line for line in current.splitlines()
             if " root " in line]

    if len(roots) != 1 or roots[0].split()[2] != "0:":
        raise RuntimeError("網卡已有自訂 qdisc，停止操作。")

    command = [
        "tc", "qdisc", "add",
        "dev", INTERFACE,
        "root", "handle", HANDLE,
        "netem", "delay", f"{args.delay}ms"
    ]

    if args.jitter:
        command.append(f"{args.jitter}ms")

    if args.loss:
        command.extend(["loss", f"{args.loss}%"])

    try:
        run(*command)

        print("中間轉送異常模擬已啟動")
        print(f"延遲：{args.delay} ms")
        print(f"Jitter：{args.jitter} ms")
        print(f"封包遺失率：{args.loss}%")
        print(f"持續時間：{args.duration} 秒")

        log_event("START", args)

        time.sleep(args.duration)

    except KeyboardInterrupt:
        print("使用者停止實驗")

    finally:
        current = run("tc", "qdisc", "show", "dev", INTERFACE)

        if f"netem {HANDLE} root" in current:
            run("tc", "qdisc", "del", "dev", INTERFACE, "root")
            log_event("STOP", args)
            print("網路設定已恢復")

if __name__ == "__main__":
    main()
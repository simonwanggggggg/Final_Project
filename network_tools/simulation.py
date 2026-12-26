# Prompt：
# 接下來幫我寫simulation.py，把這些操作自動化。
# 要可以設定delay、jitter跟packet loss，可以顯示網路狀態。
# 之後要能跟Streamlit GUI整合。

import argparse
import subprocess
import csv
import json
import os
import time
import signal
from datetime import datetime
from pathlib import Path

INTERFACE = "eth0"
SERVER_IP = "192.168.56.102"

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR.parent / "experiments" / "development_logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = LOG_DIR / "simulation_log.csv"

def run_command(command):
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True
    )
    return result.stdout.strip()


def check_environment():
    """確認程式只在指定的實驗環境執行。"""

    interfaces = json.loads(
        run_command(["ip", "-j", "addr", "show"])
    )

    active = [
        item for item in interfaces
        if item["ifname"] != "lo"
        and "UP" in item.get("flags", [])
    ]

    if len(active) != 1:
        raise RuntimeError("請先關閉其他網路介面及NAT")

    interface = active[0]

    if interface["ifname"] != INTERFACE:
        raise RuntimeError("網路介面不符合實驗設定")

    addresses = interface.get("addr_info", [])

    if not any(
        addr.get("local") == SERVER_IP
        and addr.get("prefixlen") == 24
        for addr in addresses
    ):
        raise RuntimeError("請在Kali-Server執行")

    for family in ["-4", "-6"]:
        routes = run_command(
            ["ip", family, "route", "show", "default"]
        )

        if routes:
            raise RuntimeError(
                "偵測到Default Route，請關閉NAT"
            )


def write_log(event, delay=0, jitter=0, loss=0):
    with open(
        LOG_FILE, "a", newline="", encoding="utf-8"
    ) as file:

        writer = csv.writer(file)

        if file.tell() == 0:
            writer.writerow([
                "Timestamp",
                "Event",
                "Delay_ms",
                "Jitter_ms",
                "Packet_Loss_percent"
            ])

        writer.writerow([
            datetime.now().isoformat(timespec="seconds"),
            event,
            delay,
            jitter,
            loss
        ])


def check_status():
    return run_command([
        "tc", "qdisc", "show", "dev", INTERFACE
    ])


def start_simulation(delay, jitter, loss):
    status = check_status()

    if "qdisc fq_codel 0: root" not in status:
        raise RuntimeError(
            "網路佇列不是預期的初始狀態"
        )

    command = [
        "tc", "qdisc", "replace",
        "dev", INTERFACE,
        "root", "netem",
        "delay", f"{delay}ms"
    ]

    if jitter > 0:
        command.append(f"{jitter}ms")

    if loss > 0:
        command.extend(["loss", f"{loss}%"])

    run_command(command)


def stop_simulation():
    status = check_status()

    if "qdisc netem" in status:
        run_command([
            "tc", "qdisc", "del",
            "dev", INTERFACE, "root"
        ])

    print("目前網路狀態：")
    print(check_status())


def handle_termination(signum, frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(
        description="Vesper 隔離網路異常模擬工具"
    )

    parser.add_argument(
        "action",
        choices=["start", "stop", "status"]
    )

    parser.add_argument("--delay", type=int, default=20)
    parser.add_argument("--jitter", type=int, default=0)
    parser.add_argument("--loss", type=float, default=0)
    parser.add_argument("--duration", type=int, default=60)

    args = parser.parse_args()

    try:
        check_environment()

        if args.action == "status":
            print(check_status())
            return

        if os.geteuid() != 0:
            raise RuntimeError("請使用sudo執行")

        if args.action == "stop":
            stop_simulation()
            write_log("STOP")
            return

        if not (
            0 <= args.delay <= 100
            and 0 <= args.jitter <= args.delay
            and 0 <= args.loss <= 5
            and 1 <= args.duration <= 120
        ):
            raise ValueError("參數超出實驗允許範圍")

        signal.signal(
            signal.SIGTERM,
            handle_termination
        )

        started = False

        try:
            start_simulation(
                args.delay,
                args.jitter,
                args.loss
            )

            started = True

            write_log(
                "START",
                args.delay,
                args.jitter,
                args.loss
            )

            print("網路異常模擬已啟動")
            print(check_status())
            print(f"模擬時間：{args.duration} 秒")
            print("按 Ctrl+C 可提前停止")

            time.sleep(args.duration)

        except KeyboardInterrupt:
            print("\n使用者停止模擬")

        finally:
            if started:
                stop_simulation()
                write_log("STOP")

    except (
        RuntimeError,
        ValueError,
        subprocess.CalledProcessError,
        OSError
    ) as error:
        print(f"執行失敗：{error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()

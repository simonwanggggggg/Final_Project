
# Prompt：
# Client跟Server已經可以透過HTTPS通訊，憑證驗證也成功，可以幫我寫client.py
# 每隔2秒向Server發送一次HTTPS請求，要驗證憑證，顯示連線結果、回應時間跟HTTP status code。
# 要用Python內建套件，之後要Vesper的偵測系統及GUI整合。

import ssl
import json
import time
import csv
import urllib.request
from datetime import datetime
from pathlib import Path

SERVER_IP = "192.168.56.102"
PORT = 8443
URL = f"https://{SERVER_IP}:{PORT}"

INTERVAL = 2
TIMEOUT = 5

BASE_DIR = Path(__file__).resolve().parent
CERT_FILE = BASE_DIR / "certs" / "cert.pem"
LOG_DIR = BASE_DIR.parent / "experiments" / "development_logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = LOG_DIR / "https_client_log.csv"

def main():

    context = ssl.create_default_context(
        cafile=str(CERT_FILE)
    )

    print("=" * 55)
    print("VESPER LAB - HTTPS CLIENT")
    print(f"Server   : {URL}")
    print(f"Interval : {INTERVAL} seconds")
    print("TLS Certificate Verification: Enabled")
    print("Press Ctrl+C to stop.")
    print("=" * 55)

    count = 0

    with open(LOG_FILE, "a", newline="", encoding="utf-8") as file:

        writer = csv.writer(file)

        if file.tell() == 0:
            writer.writerow([
                "Timestamp",
                "Request_ID",
                "Status",
                "HTTP_Code",
                "Response_Time_ms",
                "Message"
            ])

        try:
            while True:

                count += 1
                timestamp = datetime.now().isoformat()
                start = time.perf_counter()

                try:
                    with urllib.request.urlopen(
                        URL,
                        context=context,
                        timeout=TIMEOUT
                    ) as response:

                        data = json.loads(
                            response.read().decode("utf-8")
                        )

                        elapsed = (
                            time.perf_counter() - start
                        ) * 1000

                        code = response.status
                        message = data.get("message", "")

                        print(
                            f"[{count:04d}] "
                            f"SUCCESS | HTTP {code} | "
                            f"{elapsed:.2f} ms"
                        )

                        writer.writerow([
                            timestamp,
                            count,
                            "Success",
                            code,
                            round(elapsed, 2),
                            message
                        ])

                except Exception as error:

                    elapsed = (
                        time.perf_counter() - start
                    ) * 1000

                    print(
                        f"[{count:04d}] FAILED | {error}"
                    )

                    writer.writerow([
                        timestamp,
                        count,
                        "Failed",
                        "",
                        round(elapsed, 2),
                        str(error)
                    ])

                file.flush()
                time.sleep(INTERVAL)

        except KeyboardInterrupt:
            print("\nClient stopped.")
            print(f"Total requests: {count}")
            print(f"Log saved to: {LOG_FILE}")


if __name__ == "__main__":
    main()

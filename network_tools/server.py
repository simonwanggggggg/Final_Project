# Prompt：
# 我已經在 VirtualBox 建立好三台 Kali， IP 也設好了，三台可以互 ping。幫我寫一個HTTPS Server的.py
# Server 的 IP 是 192.168.56.102，port 用 8443，
# 希望可以用 Python 內建的套件完成，因為現在 Kali 沒辦法上網。
# 我需要讓 Client 可以透過 HTTPS 跟 Server 溝通，
# 並且回傳一些連線資訊，之後還要用 Wireshark 觀察
# TLS Handshake，以及整合到我們的 Vesper 偵測系統跟 GUI。
# 也請告訴我怎麼建立憑證、執行程式跟測試連線。

import ssl
import json
from pathlib import Path
from datetime import datetime
from http.server import HTTPServer, BaseHTTPRequestHandler


HOST = "192.168.56.102"
PORT = 8443

BASE_DIR = Path(__file__).resolve().parent
CERT_FILE = BASE_DIR / "certs" / "cert.pem"
KEY_FILE = BASE_DIR / "certs" / "key.pem"


class RequestHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        response = {
            "status": "success",
            "message": "Hello from Vesper HTTPS Server",
            "server": HOST,
            "client": self.client_address[0],
            "timestamp": datetime.now().isoformat()
        }

        data = json.dumps(response).encode("utf-8")

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    server = HTTPServer((HOST, PORT), RequestHandler)

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    context.load_cert_chain(
        certfile=CERT_FILE,
        keyfile=KEY_FILE
    )

    server.socket = context.wrap_socket(
        server.socket,
        server_side=True
    )

    print("=" * 50)
    print("VESPER LAB - HTTPS SERVER")
    print(f"Server IP : {HOST}")
    print(f"Port      : {PORT}")
    print(f"URL       : https://{HOST}:{PORT}")
    print("Status    : Running")
    print("=" * 50)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

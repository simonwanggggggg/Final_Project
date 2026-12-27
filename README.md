# Vesper 中間人攻擊偵測系統

## 環境安裝

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## 啟動 GUI

關閉 NAT，保留 Host-only 實驗網路。

```bash
bash start_vesper.sh
```

瀏覽器開啟：http://127.0.0.1:8501

## 關閉系統

先停止 GUI 監控，再於 Terminal 按下 Ctrl+C。

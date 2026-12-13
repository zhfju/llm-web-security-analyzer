# Google Cloud Run 正式部署映像（FastAPI + Playwright Chromium + 繁體中文字型）
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    PORT=8080

WORKDIR /app

# 安裝系統 CA 憑證、libatomic1（Playwright 內建 Node 執行期必要動態函式庫）與繁體中文字型
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libatomic1 \
    fonts-noto-cjk \
    && rm -rf /var/lib/apt/lists/*

# 安裝輕量正式環境 Python 相依套件與單一 Chromium（不含 Firefox / WebKit）
COPY requirements-prod.txt ./
RUN pip install --no-cache-dir -r requirements-prod.txt \
    && playwright install --with-deps chromium \
    && chmod -R a+rx /ms-playwright \
    && rm -rf /var/lib/apt/lists/*

# 僅複製執行期必要檔案（絕不包含 .env、tests、docs）
COPY app.py THIRD_PARTY_NOTICES.md ./
COPY analyzer ./analyzer
COPY web ./web

# 以非 root 使用者執行容器
RUN useradd --create-home --shell /usr/sbin/nologin appuser \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 8080

# Cloud Run 會透過 PORT 環境變數指定監聽埠號（預設 8080）
CMD ["sh", "-c", "uvicorn app:app --host 0.0.0.0 --port ${PORT:-8080} --no-server-header --proxy-headers --forwarded-allow-ips='*'"]

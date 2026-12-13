$ErrorActionPreference = "Stop"

# 1. 使用 uv 安裝並建立 Python 3.12 虛擬環境 (.venv)
uv python install 3.12
uv venv --python 3.12 .venv --seed

# 2. 安裝 requirements.txt 內的專案套件（不使用 pip freeze > requirements.txt，避免匯出全域套件或產生 UTF-16LE 編碼）
uv pip install -r requirements.txt

# 3. 確認安裝 Playwright 所需的 Chromium 瀏覽器核心
.\.venv\Scripts\python.exe -m playwright install chromium

# 4. 確保專案目錄與初始化檔案存在
if (!(Test-Path experiments)) { New-Item -ItemType Directory -Path experiments | Out-Null }
if (!(Test-Path analyzer)) { New-Item -ItemType Directory -Path analyzer | Out-Null }
if (!(Test-Path analyzer\__init__.py)) { New-Item -ItemType File -Path analyzer\__init__.py | Out-Null }

Write-Host "環境初始化完成！可使用 .\.venv\Scripts\Activate.ps1 啟動 Python 3.12 虛擬環境。" -ForegroundColor Green

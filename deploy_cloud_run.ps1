<#
.SYNOPSIS
    一鍵將「連結與訊息風險檢測」部署至 Google Cloud Run（台灣 asia-east1 區域）。
    不需在本機安裝 Docker，會直接使用 Cloud Build 建置容器並自動讀取 .env 金鑰。

.EXAMPLE
    .\deploy_cloud_run.ps1
    .\deploy_cloud_run.ps1 -ProjectId "my-gcp-project" -ServiceName "link-inspector"
#>
param(
    [string]$ProjectId = "",
    [string]$ServiceName = "link-inspector",
    [string]$Region = "asia-east1"
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command gcloud -ErrorAction SilentlyContinue)) {
    Write-Host "[錯誤] 尚未安裝 Google Cloud CLI (gcloud)。" -ForegroundColor Red
    Write-Host "請參考 DEPLOY_CLOUD_RUN.md，安裝 gcloud 或改用瀏覽器內的 Google Cloud Shell 直接部署。" -ForegroundColor Yellow
    exit 1
}

if (-not $ProjectId) {
    $ProjectId = (gcloud config get-value project 2>$null).Trim()
}
if (-not $ProjectId -or $ProjectId -eq "(unset)") {
    $ProjectId = Read-Host "請輸入您的 Google Cloud 專案 ID（例如 my-scam-checker-12345）"
}
if (-not $ProjectId) {
    Write-Host "[錯誤] 未提供 Project ID，已取消部署。" -ForegroundColor Red
    exit 1
}

Write-Host "==> 設定目標專案：$ProjectId（區域：$Region）" -ForegroundColor Cyan
gcloud config set project $ProjectId | Out-Null

Write-Host "==> 確認啟用 Cloud Run / Cloud Build / Artifact Registry API..." -ForegroundColor Cyan
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com

# 安全讀取 .env 中的 API 金鑰（僅挑選允許傳入雲端的變數，不列印金鑰內容）
$allowedKeys = @(
    "GEMINI_API_KEY",
    "GROQ_API_KEY",
    "GOOGLE_SAFE_BROWSING_API_KEY",
    "VIRUSTOTAL_API_KEY",
    "ACCESS_FILE_HASH",
    "ACCESS_PASS_HASH",
    "ACCESS_PASSPHRASE",
    "RATE_LIMIT_ANALYZE_PER_MIN",
    "RATE_LIMIT_REPORT_PER_MIN"
)
$envMap = @{}
if (Test-Path ".env") {
    Get-Content ".env" -Encoding UTF8 | ForEach-Object {
        $line = $_.Trim()
        if ($line -and -not $line.StartsWith("#") -and $line.Contains("=")) {
            $idx = $line.IndexOf("=")
            $k = $line.Substring(0, $idx).Trim()
            $v = $line.Substring($idx + 1).Trim().Trim('"').Trim("'")
            if ($allowedKeys -contains $k -and $v) {
                $envMap[$k] = $v
            }
        }
    }
}

if (-not $envMap.ContainsKey("RATE_LIMIT_ANALYZE_PER_MIN")) { $envMap["RATE_LIMIT_ANALYZE_PER_MIN"] = "12" }
if (-not $envMap.ContainsKey("RATE_LIMIT_REPORT_PER_MIN")) { $envMap["RATE_LIMIT_REPORT_PER_MIN"] = "18" }

Write-Host ("==> 偵測到將傳入的環境變數項目：{0}" -f (($envMap.Keys | Sort-Object) -join ", ")) -ForegroundColor Green

$tempEnvFile = Join-Path $env:TEMP ("cloudrun-env-{0}.yaml" -f [guid]::NewGuid().ToString("N"))
try {
    $yamlLines = foreach ($entry in $envMap.GetEnumerator()) {
        $escaped = $entry.Value.Replace("'", "''")
        "{0}: '{1}'" -f $entry.Key, $escaped
    }
    Set-Content -Path $tempEnvFile -Value $yamlLines -Encoding UTF8

    Write-Host "==> 開始建置映像並部署至 Google Cloud Run（首次約需 3~5 分鐘）..." -ForegroundColor Cyan
    gcloud run deploy $ServiceName `
        --source . `
        --region $Region `
        --allow-unauthenticated `
        --memory 2Gi `
        --cpu 2 `
        --concurrency 8 `
        --min-instances 0 `
        --max-instances 1 `
        --session-affinity `
        --timeout 120 `
        --env-vars-file $tempEnvFile

    $url = (gcloud run services describe $ServiceName --region $Region --format "value(status.url)").Trim()
    Write-Host ""
    Write-Host "部署完成！您的公開展示網址：" -ForegroundColor Green
    Write-Host "  $url" -ForegroundColor White
    Write-Host "（健康檢查：$url/healthz）" -ForegroundColor DarkGray
}
finally {
    if (Test-Path $tempEnvFile) {
        Remove-Item -Force $tempEnvFile
    }
}

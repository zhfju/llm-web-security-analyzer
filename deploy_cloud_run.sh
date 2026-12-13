#!/usr/bin/env bash
# 適用於 Google Cloud Shell 的一鍵部署腳本（免本機安裝 Docker 與 gcloud）
set -euo pipefail

SERVICE_NAME="${SERVICE_NAME:-link-inspector}"
REGION="${REGION:-asia-east1}"
PROJECT_ID="${1:-$(gcloud config get-value project 2>/dev/null || true)}"

if [[ -z "${PROJECT_ID}" || "${PROJECT_ID}" == "(unset)" ]]; then
  read -r -p "請輸入 Google Cloud 專案 ID: " PROJECT_ID
fi

echo "==> 目標專案: ${PROJECT_ID} / 服務: ${SERVICE_NAME} / 區域: ${REGION}"
gcloud config set project "${PROJECT_ID}" >/dev/null
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com

TMP_ENV="$(mktemp /tmp/cloudrun-env-XXXXXX.yaml)"
trap 'rm -f "${TMP_ENV}"' EXIT

if [[ -f ".env" ]]; then
  echo "==> 從 .env 讀取 API 金鑰（不顯示明文）..."
  python3 - <<'PY' > "${TMP_ENV}"
from pathlib import Path
allowed = {
    "GEMINI_API_KEY",
    "GROQ_API_KEY",
    "GOOGLE_SAFE_BROWSING_API_KEY",
    "VIRUSTOTAL_API_KEY",
    "ACCESS_FILE_HASH",
    "ACCESS_PASS_HASH",
    "ACCESS_PASSPHRASE",
    "RATE_LIMIT_ANALYZE_PER_MIN",
    "RATE_LIMIT_REPORT_PER_MIN",
}
vals = {"RATE_LIMIT_ANALYZE_PER_MIN": "12", "RATE_LIMIT_REPORT_PER_MIN": "18"}
for raw in Path(".env").read_text(encoding="utf-8").splitlines():
    line = raw.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    k, v = line.split("=", 1)
    k = k.strip()
    v = v.strip().strip('"').strip("'")
    if k in allowed and v:
        vals[k] = v
for k, v in sorted(vals.items()):
    print(f"{k}: '{v.replace(chr(39), chr(39)*2)}'")
PY
else
  echo "==> 未偵測到 .env，請輸入要啟用的 API 金鑰（留空則略過，輸入內容不會顯示）："
  read -r -s -p "GEMINI_API_KEY: " GEMINI_KEY; echo
  read -r -s -p "GROQ_API_KEY: " GROQ_KEY; echo
  read -r -s -p "GOOGLE_SAFE_BROWSING_API_KEY: " GSB_KEY; echo
  read -r -s -p "VIRUSTOTAL_API_KEY: " VT_KEY; echo
  {
    echo "RATE_LIMIT_ANALYZE_PER_MIN: '12'"
    echo "RATE_LIMIT_REPORT_PER_MIN: '18'"
    [[ -n "${GEMINI_KEY}" ]] && echo "GEMINI_API_KEY: '${GEMINI_KEY//\'/\'\'}'"
    [[ -n "${GROQ_KEY}" ]] && echo "GROQ_API_KEY: '${GROQ_KEY//\'/\'\'}'"
    [[ -n "${GSB_KEY}" ]] && echo "GOOGLE_SAFE_BROWSING_API_KEY: '${GSB_KEY//\'/\'\'}'"
    [[ -n "${VT_KEY}" ]] && echo "VIRUSTOTAL_API_KEY: '${VT_KEY//\'/\'\'}'"
  } > "${TMP_ENV}"
fi

echo "==> 開始於 Cloud Build 建置並部署至 Cloud Run（首次約需 3~5 分鐘）..."
gcloud run deploy "${SERVICE_NAME}" \
  --source . \
  --region "${REGION}" \
  --allow-unauthenticated \
  --memory 2Gi \
  --cpu 2 \
  --concurrency 8 \
  --min-instances 0 \
  --max-instances 1 \
  --session-affinity \
  --timeout 120 \
  --env-vars-file "${TMP_ENV}"

URL="$(gcloud run services describe "${SERVICE_NAME}" --region "${REGION}" --format 'value(status.url)')"
echo ""
echo "部署完成！公開展示網址："
echo "  ${URL}"

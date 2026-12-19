/* Link Inspector Service Worker
 * 策略：
 * - /api/*、/healthz 與非 GET 請求完全不快取，直接連線後端。
 * - 頁面導覽與靜態資源採用 Network-First，連線正常時保證取得最新版；
 *   離線時退回已快取之 App Shell，避免空白錯誤頁。
 */

const CACHE_NAME = "link-inspector-shell-v2";
const ASSET_VER = "20261219b";
const SHELL_ASSETS = [
  "/",
  `/static/app.css?v=${ASSET_VER}`,
  `/static/app.js?v=${ASSET_VER}`,
  "/static/icons/pulsoicons.js",
  "/static/icons/sprite.svg",
  "/manifest.webmanifest",
  "/static/icons/icon.svg",
  "/static/icons/icon-192.png",
  "/static/icons/icon-512.png",
  "/static/icons/icon-maskable-192.png",
  "/static/icons/icon-maskable-512.png",
  "/static/icons/apple-touch-icon.png",
];

const OFFLINE_HTML = `<!doctype html>
<html lang="zh-Hant">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <meta name="theme-color" content="#0b0c11">
  <title>目前離線 · Link Inspector</title>
  <style>
    :root { color-scheme: dark; }
    body {
      margin: 0;
      min-block-size: 100dvh;
      display: grid;
      place-items: center;
      padding: 1.5rem;
      background: #0b0c11;
      color: #f2f4fa;
      font-family: system-ui, -apple-system, "Noto Sans TC", sans-serif;
      line-height: 1.7;
    }
    main {
      max-inline-size: 26rem;
      padding: 1.5rem;
      background: #121521;
      border: 1px solid rgba(255, 255, 255, 0.12);
      border-radius: 6px;
    }
    h1 { margin: 0 0 0.5rem; font-size: 1.25rem; font-weight: 600; }
    p { margin: 0 0 1.2rem; font-size: 0.9rem; color: #b7bece; }
    a {
      display: inline-block;
      padding: 0.45rem 0.95rem;
      background: #9da4ff;
      color: #0b0c11;
      border-radius: 4px;
      font-size: 0.875rem;
      font-weight: 600;
      text-decoration: none;
    }
  </style>
</head>
<body>
  <main>
    <h1>目前為離線狀態</h1>
    <p>Link Inspector 需要網路連線才能透過無頭瀏覽器展開網址並查詢威脅情資。請確認連線後再重新載入。</p>
    <a href="/">重新載入</a>
  </main>
</body>
</html>`;

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(SHELL_ASSETS))
      .then(() => self.skipWaiting())
      .catch(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key)))
      )
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET") return;

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/") || url.pathname === "/healthz") return;

  if (request.mode === "navigate") {
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response.ok && url.pathname === "/" && !url.search) {
            const copy = response.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put("/", copy)).catch(() => {});
          }
          return response;
        })
        .catch(async () => {
          const cached = await caches.match("/");
          if (cached) return cached;
          return new Response(OFFLINE_HTML, {
            status: 503,
            headers: { "Content-Type": "text/html; charset=utf-8" },
          });
        })
    );
    return;
  }

  if (url.pathname.startsWith("/static/") || url.pathname === "/manifest.webmanifest") {
    event.respondWith(
      fetch(request)
        .then((response) => {
          if (response.ok) {
            const copy = response.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(request, copy)).catch(() => {});
          }
          return response;
        })
        .catch(() => caches.match(request))
    );
  }
});

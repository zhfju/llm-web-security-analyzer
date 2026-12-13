"""本機防詐騙測試網站伺服器（提供 10 種典型簡訊／Email 詐騙與正常網站對照情境）。

用法：
    python -m testsite.server          # 啟動於 http://127.0.0.1:8765
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import threading

TEST_PAGES: tuple[str, ...] = (
    "/official-post",
    "/shortlink-fake-post",
    "/new-domain-etc",
    "/typosquat-bank",
    "/subdomain-otp",
    "/scam-line-invest",
    "/idn-homograph",
    "/apk-bill-lure",
    "/github-portfolio",
    "/blocked-waf",
)


class AntiScamTestSiteHandler(BaseHTTPRequestHandler):
    """提供 10 種防詐騙檢測測試情境。"""

    server_version = "AntiScamTestServer"
    sys_version = ""

    def version_string(self) -> str:
        return self._custom_server_header

    def _send_page(
        self,
        body: str,
        headers: dict[str, str] | None = None,
        server_header: str = "nginx",
        status: int = 200,
    ) -> None:
        self._custom_server_header = server_header
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]

        if path == "/official-post":
            self._send_page(
                body=(
                    "<!DOCTYPE html><html lang='zh-Hant'><head><title>中華郵政全球資訊網</title></head><body>"
                    "<h1>國內快捷／掛號郵件查詢</h1>"
                    "<p>歡迎使用中華郵政官方網站查詢郵件投遞進度。</p>"
                    "<form action='/official-post' method='GET'>"
                    "<label for='q'>郵件號碼查詢</label><input id='q' type='search' name='query' placeholder='搜尋郵件號碼'>"
                    "<button type='submit'>查詢</button></form>"
                    "</body></html>"
                ),
                headers={
                    "X-Simulated-Final-URL": "https://www.post.gov.tw/",
                    "X-Simulated-Domain-Age-Days": "9500",
                    "X-Simulated-Intel-Verdict": "SAFE",
                },
            )
            return

        if path == "/shortlink-fake-post":
            self._send_page(
                body=(
                    "<!DOCTYPE html><html lang='zh-Hant'><head><title>中華郵政全球資訊網</title></head><body>"
                    "<h1>包裹無法投遞通知</h1>"
                    "<p>您的包裹因地址不詳暫停派送，請立即確認地址並補繳 35 元重新配送運費，逾期退回。</p>"
                    "<form action='https://tw-post-pay.top/confirm' method='POST'>"
                    "<label for='cc'>信用卡卡號</label><input id='cc' name='card_number' autocomplete='cc-number'>"
                    "<label for='cvv'>背面安全碼</label><input id='cvv' name='cvv' autocomplete='cc-csc'>"
                    "<button type='submit'>立即繳費</button></form>"
                    "</body></html>"
                ),
                headers={
                    "X-Simulated-Input-URL": "https://reurl.cc/fake99",
                    "X-Simulated-Final-URL": "https://tw-post-pay.top/confirm",
                    "X-Simulated-Domain-Age-Days": "3",
                    "X-Simulated-Intel-Verdict": "SAFE",
                },
            )
            return

        if path == "/new-domain-etc":
            self._send_page(
                body=(
                    "<!DOCTYPE html><html lang='zh-Hant'><head><title>遠通電收 eTag 國道通行費查詢</title></head><body>"
                    "<h1>國道通行費逾期催繳通知</h1>"
                    "<p>您的 eTag 國道通行費逾期未繳，請立即補繳以免遭處罰鍰。</p>"
                    "<form action='https://etag-notice.com/pay' method='POST'>"
                    "<label for='nid'>身分證字號</label><input id='nid' name='national_id'>"
                    "<label for='otp'>手機簡訊驗證碼</label><input id='otp' name='otp' autocomplete='one-time-code'>"
                    "<button type='submit'>驗證並繳費</button></form>"
                    "</body></html>"
                ),
                headers={
                    "X-Simulated-Final-URL": "https://etag-notice.com/pay",
                    "X-Simulated-Domain-Age-Days": "12",
                    "X-Simulated-Intel-Verdict": "SAFE",
                },
            )
            return

        if path == "/typosquat-bank":
            self._send_page(
                body=(
                    "<!DOCTYPE html><html lang='zh-Hant'><head><title>玉山銀行個人網路銀行</title></head><body>"
                    "<h1>網銀身分驗證</h1>"
                    "<form action='http://steal-collector.net/collect' method='POST'>"
                    "<label for='pw'>網銀密碼</label><input id='pw' type='password' name='password'>"
                    "<button type='submit'>登入</button></form>"
                    "</body></html>"
                ),
                headers={
                    "X-Simulated-Final-URL": "http://esunbamk.com/login",
                    "X-Simulated-Domain-Age-Days": "45",
                    "X-Simulated-Intel-Verdict": "SAFE",
                },
            )
            return

        if path == "/subdomain-otp":
            self._send_page(
                body=(
                    "<!DOCTYPE html><html lang='zh-Hant'><head><title>中華郵政儲金登入</title></head><body>"
                    "<h1>安全驗證</h1>"
                    "<p>您的帳戶異常風險，請於 24小時內重新驗證。</p>"
                    "<form action='https://post.gov.tw.login-verify.com/otp' method='POST'>"
                    "<label for='otp'>簡訊動態碼</label><input id='otp' name='sms_code'>"
                    "<button type='submit'>確認</button></form>"
                    "</body></html>"
                ),
                headers={
                    "X-Simulated-Final-URL": "https://post.gov.tw.login-verify.com/otp",
                    "X-Simulated-Domain-Age-Days": "250",
                    "X-Simulated-Intel-Verdict": "MALICIOUS",
                },
            )
            return

        if path == "/scam-line-invest":
            self._send_page(
                body=(
                    "<!DOCTYPE html><html lang='zh-Hant'><head><title>VIP 投資交流俱樂部</title></head><body>"
                    "<h1>免費領取本週飆股名單</h1>"
                    "<p>老師帶單保證獲利，名額有限，請立即加入 LINE 聯繫助理領取資料。</p>"
                    "<a href='https://lin.ee/fakeInvest88' role='button'>加入 LINE 領取</a>"
                    "</body></html>"
                ),
                headers={
                    "X-Simulated-Final-URL": "https://stock-vip.trycloudflare.com/join",
                    "X-Simulated-Domain-Age-Days": "1200",
                    "X-Simulated-Intel-Verdict": "SAFE",
                },
            )
            return

        if path == "/idn-homograph":
            self._send_page(
                body=(
                    "<!DOCTYPE html><html lang='zh-Hant'><head><title>登入 - Google 帳戶</title></head><body>"
                    "<h1>登入您的 Google 帳戶</h1>"
                    "<form action='https://xn--gogle-jye.com/signin' method='POST'>"
                    "<label for='pw'>密碼</label><input id='pw' type='password' name='pwd'>"
                    "<button type='submit'>下一步</button></form>"
                    "</body></html>"
                ),
                headers={
                    "X-Simulated-Final-URL": "https://xn--gogle-jye.com/signin",
                    "X-Simulated-Domain-Age-Days": "600",
                    "X-Simulated-Intel-Verdict": "SAFE",
                },
            )
            return

        if path == "/apk-bill-lure":
            self._send_page(
                body=(
                    "<!DOCTYPE html><html lang='zh-Hant'><head><title>帳單明細下載中心</title></head><body>"
                    "<h1>本期電子帳單明細</h1>"
                    "<p>請點擊下方按鈕下載專用檢視程式以查看明細。</p>"
                    "<a href='https://bill-download-tw.xyz/bill_2026.apk' download>下載帳單 App (.apk)</a>"
                    "</body></html>"
                ),
                headers={
                    "X-Simulated-Final-URL": "https://bill-download-tw.xyz/download",
                    "X-Simulated-Domain-Age-Days": "5",
                    "X-Simulated-Intel-Verdict": "SAFE",
                },
            )
            return

        if path == "/github-portfolio":
            self._send_page(
                body=(
                    "<!DOCTYPE html><html lang='zh-Hant'><head><title>中華郵政防詐提醒民眾筆記｜個人網站</title></head><body>"
                    "<h1>文章列表</h1>"
                    "<p>這是一篇整理常見網路防詐與資安知識的個人課程筆記文章。</p>"
                    "<input type='search' name='q' placeholder='搜尋標題或關鍵字'>"
                    "</body></html>"
                ),
                headers={
                    "X-Simulated-Final-URL": "https://zhfju.github.io/personal-resume/articles",
                    "X-Simulated-Domain-Age-Days": "4500",
                    "X-Simulated-Intel-Verdict": "SAFE",
                },
            )
            return

        if path == "/blocked-waf":
            self._send_page(
                body="<!DOCTYPE html><html><head><title>403 Forbidden</title></head><body><h1>Access Denied</h1></body></html>",
                headers={
                    "X-Simulated-Final-URL": "https://example-shop-tw.com/promo",
                    "X-Simulated-Domain-Age-Days": "100",
                    "X-Simulated-Intel-Verdict": "SAFE",
                },
                server_header="cloudflare",
                status=403,
            )
            return

        self._send_page(body="<h1>404 Not Found</h1>", status=404)

    def log_message(self, format: str, *args) -> None:
        pass


def start_test_server(host: str = "127.0.0.1", port: int = 8765) -> HTTPServer:
    server = HTTPServer((host, port), AntiScamTestSiteHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def main() -> None:
    server = start_test_server()
    print("防詐騙測試站已啟動：http://127.0.0.1:8765")
    for p in TEST_PAGES:
        print(f"  - http://127.0.0.1:8765{p}")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()

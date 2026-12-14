"""防詐騙與反釣魚規則引擎資料結構與固定說明模板（SCM-01 ~ SCM-14）。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Literal

Verdict = Literal["PASS", "FAIL", "UNKNOWN", "N/A"]
Severity = Literal["high", "medium", "low", "info"]

RULE_IDS: tuple[str, ...] = (
    "SCM-01",
    "SCM-02",
    "SCM-03",
    "SCM-04",
    "SCM-05",
    "SCM-06",
    "SCM-07",
    "SCM-08",
    "SCM-09",
    "SCM-10",
    "SCM-11",
    "SCM-12",
    "SCM-13",
    "SCM-14",
)

# D 組（固定說明對照組）：每條防詐規則預寫的固定白話說明
STATIC_EXPLANATIONS: dict[str, str] = {
    "SCM-01": "詐騙網站常使用剛註冊沒幾天的全新免洗網域（通常未滿 30 天），用完就換以免被封鎖；反觀正規政府、銀行與電商多已穩定註冊多年。遇見新註冊網域務必提高警覺。",
    "SCM-02": "此網域或跳轉路徑在國際即時防詐與安全情資（Cloudflare、Quad9、OpenPhish、Google Safe Browsing、VirusTotal）出現惡意或可疑紀錄，請立即停止互動。",
    "SCM-03": "此連結使用詐騙常見的低價免洗頂級網域（如 .top、.xyz、.icu）、臨時穿透通道（trycloudflare / ngrok），或在免費靜態託管子網域上放置敏感登入與付款表單。",
    "SCM-04": "網域名稱含有 Punycode（xn--）與混用外國相似字母（同形異字攻擊），企圖在視覺上偽裝成正規網站。請切勿在這類混淆網址輸入任何資料。",
    "SCM-05": "網域名稱刻意仿冒知名機構、銀行、電商或科技品牌拼字（例如以數字代替字母或附加官方字樣），但實際並不屬於該品牌官方網域。",
    "SCM-06": "網址結構利用 @ 符號、多層假冒官方開頭的子網域（例如將官方網域塞在前面當障眼法），或直接使用純數字 IP 與異常連接埠，意圖隱藏真實連線目標。",
    "SCM-07": "訊息透過短網址或多次跨網域跳轉隱藏真正目的地，且最終落點並非已知官方網站。切勿單憑簡訊上的第一段網址判斷安全。",
    "SCM-08": "點開後的網頁標題或頁首宣稱是政府機關、郵局、銀行或知名企業，但實際連到的主網域與該機構官方網址完全不符，屬於偽冒官網釣魚頁面。",
    "SCM-09": "非官方或無加密保障的網頁要求填寫信用卡卡號、有效期限、背面安全碼（CVV）或銀行帳號，極高機率為盜刷與金融詐騙頁面。",
    "SCM-10": "可疑或新註冊網站向使用者索取登入密碼、身分證字號或手機簡訊驗證碼（OTP），一旦填寫可能導致帳號被盜或金融帳戶遭未授權驗證。",
    "SCM-11": "訊息內容或網頁內文出現典型詐騙話術（例如包裹地址不詳補繳運費、水電／通行費逾期停用、帳號凍結驗證、免費領飆股保證獲利），故意製造急迫感誘導操作。",
    "SCM-12": "網頁或訊息引導點擊加入私人 LINE、Telegram 或 WhatsApp 帳號（或要求搜尋私人 ID 聯繫專員／老師／助理），這是投資、假客服與徵才詐騙最常見的導流手法。",
    "SCM-13": "此連結直接觸發或於網頁上誘導下載 .apk、.exe、.mobileconfig 等高風險安裝檔／執行檔，惡意手機 App 常藉由偽裝成帳單或客服軟體竊取簡訊驗證碼。",
    "SCM-14": "目標網頁連線加密憑證異常（過期／無效）、以未加密 HTTP 傳輸表單，或將敏感輸入資料送往與當前頁面不同網域的第三方伺服器收集。",
}


@dataclass
class Finding:
    """單條防詐規則的判定結果（全系統共用結構）。"""

    rule_id: str
    category: str
    title: str
    verdict: Verdict
    severity: Severity
    reason: str
    evidence: list[str] = field(default_factory=list)
    reference: str = ""
    static_explanation: str = ""

    def __post_init__(self) -> None:
        if not self.static_explanation and self.verdict in ("FAIL", "UNKNOWN"):
            self.static_explanation = STATIC_EXPLANATIONS.get(self.rule_id, "")

    def to_dict(self) -> dict:
        return asdict(self)

    def to_llm_dict(self) -> dict:
        """提供給 C 組 LLM 的結構（移除 D 組的 static_explanation，避免資料洩漏）。"""
        data = asdict(self)
        data.pop("static_explanation", None)
        return data

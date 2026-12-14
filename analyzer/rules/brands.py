"""台灣常見遭偽冒之政府機關、公用事業、物流、金融機構與科技品牌官方網域清單。

設計原則（遵循 scope_mvp 自足自動化原則）：
- 內建精簡且高確信度之常見受冒名品牌對照表，不需外部資料庫或人工逐筆標註。
- 同時供 SCM-05（網址拼字混淆／偽冒）、SCM-06（子網域開頭掩護）與 SCM-08（網頁宣稱品牌與實際網域不符）共用。
"""

from __future__ import annotations

from dataclasses import dataclass
import re

# 台灣與國際常見雙層公開網域結尾（用於正確切分主網域 registrable domain，例如 post.gov.tw 而非 gov.tw）
TWO_LEVEL_PUBLIC_SUFFIXES: set[str] = {
    "com.tw", "gov.tw", "org.tw", "edu.tw", "net.tw", "idv.tw", "mil.tw",
    "co.jp", "ne.jp", "or.jp", "go.jp",
    "co.uk", "gov.uk", "org.uk", "ac.uk",
    "com.hk", "gov.hk", "org.hk",
    "com.sg", "gov.sg", "com.au", "gov.au", "co.kr", "com.cn", "gov.cn",
}


@dataclass(frozen=True)
class BrandProfile:
    brand_id: str
    display_name: str
    official_domains: tuple[str, ...]
    # 網址中出現這些英文片段（或數字代字母變體）時，若非官方網域即高度疑似偽冒
    domain_tokens: tuple[str, ...]
    # 網頁 <title> / <h1> / 宣稱文字出現這些詞彙時，視為宣稱該品牌身分
    claim_keywords: tuple[str, ...]


BRAND_PROFILES: tuple[BrandProfile, ...] = (
    BrandProfile(
        brand_id="chunghwa_post",
        display_name="中華郵政（郵局）",
        official_domains=("post.gov.tw",),
        domain_tokens=("chunghwapost", "postgov", "twpost", "posttw", "ipost"),
        claim_keywords=("中華郵政", "中華郵政全球資訊網", "臺灣郵政", "郵局包裹查詢", "郵政儲金"),
    ),
    BrandProfile(
        brand_id="fetc_etc",
        display_name="遠通電收（ETC 國道通行費）",
        official_domains=("fetc.net.tw", "etag.fetc.net.tw"),
        domain_tokens=("fetc", "etagpay", "etcpay", "twetc"),
        claim_keywords=("遠通電收", "eTag", "國道通行費", "ETC通行費", "遠通電收ETC"),
    ),
    BrandProfile(
        brand_id="taiwan_water",
        display_name="台灣自來水公司／臺北自來水事業處",
        official_domains=("water.gov.tw", "water.taipei"),
        domain_tokens=("watergov", "twwater", "taiwanwater"),
        claim_keywords=("台灣自來水公司", "臺灣自來水公司", "臺北自來水事業處", "自來水費催繳", "水費補繳"),
    ),
    BrandProfile(
        brand_id="taipower",
        display_name="台灣電力公司（台電）",
        official_domains=("taipower.com.tw",),
        domain_tokens=("taipower", "twpower"),
        claim_keywords=("台灣電力公司", "臺灣電力公司", "台電繳費", "電費催繳"),
    ),
    BrandProfile(
        brand_id="mof_einvoice",
        display_name="財政部電子發票／稅務入口網",
        official_domains=("einvoice.nat.gov.tw", "etax.nat.gov.tw", "mof.gov.tw", "nat.gov.tw", "gov.tw"),
        domain_tokens=("einvoice", "etaxnat", "mofgov"),
        claim_keywords=("財政部電子發票", "電子發票整合服務平台", "財政部稅務入口網", "雲端發票中獎"),
    ),
    BrandProfile(
        brand_id="nhi_bli_gov",
        display_name="健保署／勞保局／政府機關",
        official_domains=("nhi.gov.tw", "bli.gov.tw", "gov.tw", "taiwan.gov.tw", "165.npa.gov.tw"),
        domain_tokens=("nhigov", "bligov", "govtw"),
        claim_keywords=("中央健康保險署", "全民健康保險", "勞動部勞工保險局", "衛生福利部", "內政部警政署"),
    ),
    BrandProfile(
        brand_id="telecom_tw",
        display_name="中華電信／台灣大哥大／遠傳電信",
        official_domains=("cht.com.tw", "hinet.net", "emome.net", "taiwanmobile.com", "fetnet.net"),
        domain_tokens=("chtcom", "emome", "taiwanmobile", "fetnet"),
        claim_keywords=("中華電信", "台灣大哥大", "遠傳電信", "電信費逾期", "門號點數到期"),
    ),
    BrandProfile(
        brand_id="cathay_bank",
        display_name="國泰世華銀行",
        official_domains=("cathaybk.com.tw", "cathayholdings.com", "cathaysec.com.tw"),
        domain_tokens=("cathaybk", "cathaybank", "cubbank"),
        claim_keywords=("國泰世華銀行", "國泰世華", "CUBE網銀", "CUBE App"),
    ),
    BrandProfile(
        brand_id="ctbc_bank",
        display_name="中國信託銀行",
        official_domains=("ctbcbank.com", "chinatrust.com.tw"),
        domain_tokens=("ctbcbank", "ctbclogin", "chinatrust"),
        claim_keywords=("中國信託商業銀行", "中國信託銀行", "中國信託網銀", "CTBC Bank"),
    ),
    BrandProfile(
        brand_id="esun_bank",
        display_name="玉山銀行",
        official_domains=("esunbank.com", "esunbank.com.tw", "esunsec.com.tw"),
        domain_tokens=("esunbank", "esunpay"),
        claim_keywords=("玉山銀行", "玉山商業銀行", "玉山個人網路銀行"),
    ),
    BrandProfile(
        brand_id="taishin_fubon_bot",
        display_name="台新／台北富邦／臺灣銀行",
        official_domains=("taishinbank.com.tw", "richart.tw", "fubon.com", "taipeifubon.com.tw", "bot.com.tw"),
        domain_tokens=("taishinbank", "taipeifubon", "fubonbank"),
        claim_keywords=("台新國際商業銀行", "台新銀行", "台北富邦銀行", "臺灣銀行網路銀行"),
    ),
    BrandProfile(
        brand_id="tcat_logistics",
        display_name="黑貓宅急便／順豐速運／新竹物流",
        official_domains=("t-cat.com.tw", "sf-express.com", "hct.com.tw", "kerrytj.com"),
        domain_tokens=("t-cat", "tcatpay", "sf-express", "sfexpress"),
        claim_keywords=("黑貓宅急便", "順豐速運", "新竹物流", "嘉里大榮物流"),
    ),
    BrandProfile(
        brand_id="line_corp",
        display_name="LINE 官方服務",
        official_domains=("line.me", "lin.ee", "naver.jp", "line-scdn.net", "lycorp.co.jp", "linecorp.com"),
        domain_tokens=("linelogin", "lineverify", "linesafe"),
        claim_keywords=("LINE 帳號安全驗證", "LINE 輔助認證", "LINE 官方帳號登入"),
    ),
    BrandProfile(
        brand_id="shopee_ec",
        display_name="蝦皮購物／momo 購物網／PChome",
        official_domains=("shopee.tw", "shopee.com", "momoshop.com.tw", "pchome.com.tw"),
        domain_tokens=("shopeetw", "shopeeverify", "shopeepay", "momoshop", "pchome24"),
        claim_keywords=("蝦皮購物", "蝦皮實名認證", "蝦皮賣家中心", "momo購物網", "PChome 24h購物"),
    ),
    BrandProfile(
        brand_id="google_apple_ms_meta",
        display_name="Google / Apple / Microsoft / Facebook / Netflix",
        official_domains=(
            "google.com", "google.com.tw", "gmail.com", "youtube.com", "googleapis.com",
            "apple.com", "icloud.com",
            "microsoft.com", "live.com", "outlook.com", "office.com",
            "facebook.com", "instagram.com", "meta.com",
            "netflix.com",
        ),
        domain_tokens=("googlelogin", "gmailverify", "appleid", "icloudlogin", "microsoftlogin", "netflixpay", "fbsecurity"),
        claim_keywords=(
            "Google 帳戶安全性", "登入 - Google 帳戶", "Gmail 安全中心",
            "Apple 帳號管理", "iCloud 登入",
            "Microsoft 帳戶驗證", "Facebook 帳號停權通知", "Netflix 付款資訊更新",
        ),
    ),
)

_LEET_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "8": "b",
    "@": "a",
    "$": "s",
})


def normalize_leetspeak(label: str) -> str:
    """將數字代字母與雙字元偽裝（如 rn -> m, vv -> w, p0st -> post, sh0pee -> shopee）還原以便比對。"""
    s = label.lower().translate(_LEET_MAP)
    s = s.replace("rn", "m").replace("vv", "w")
    return re.sub(r"[^a-z0-9]", "", s)


def extract_registrable_domain(hostname: str) -> str:
    """取得主網域（例如 www.post.gov.tw -> post.gov.tw；a.b.evil.top -> evil.top）。"""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return ""
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in TWO_LEVEL_PUBLIC_SUFFIXES:
        return ".".join(parts[-3:])
    return last_two


def domain_matches_official(hostname: str, official_domains: tuple[str, ...]) -> bool:
    """檢查 hostname 是否屬於指定的官方網域或其合法子網域。"""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return False
    for off in official_domains:
        off_norm = off.lower().rstrip(".")
        if host == off_norm or host.endswith("." + off_norm):
            return True
    return False


def is_any_official_domain(hostname: str) -> BrandProfile | None:
    """若 hostname 為任一內建受信任機構／品牌官方網域（或 .gov.tw / .edu.tw），回傳其 BrandProfile。"""
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return None
    for profile in BRAND_PROFILES:
        if domain_matches_official(host, profile.official_domains):
            return profile
    if host.endswith(".gov.tw") or host == "gov.tw" or host.endswith(".edu.tw"):
        return BrandProfile(
            brand_id="tw_gov_edu",
            display_name="台灣政府或教育機構官方網域",
            official_domains=("gov.tw", "edu.tw"),
            domain_tokens=(),
            claim_keywords=(),
        )
    return None

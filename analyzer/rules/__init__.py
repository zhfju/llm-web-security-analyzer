"""防詐騙與反釣魚規則引擎入口：依序執行 SCM-01 ~ SCM-14 共 14 條規則。"""

from __future__ import annotations

from typing import Callable

from analyzer.models import Finding
from analyzer.rules.content_intent import (
    check_scm_08_brand_impersonation,
    check_scm_09_credit_card_form,
    check_scm_10_credential_otp_form,
    check_scm_11_scam_copy_urgency,
    check_scm_12_social_funnel,
    check_scm_13_dangerous_download,
    check_scm_14_tls_and_exfiltration,
)
from analyzer.rules.domain_intel import (
    check_scm_01_domain_age,
    check_scm_02_threat_intel,
    check_scm_03_tld_and_hosting,
)
from analyzer.rules.url_structure import (
    check_scm_04_idn_homograph,
    check_scm_05_brand_typosquatting,
    check_scm_06_subdomain_ip_port,
    check_scm_07_shortener_and_redirects,
)

ALL_RULE_CHECKS: tuple[Callable[[dict], Finding], ...] = (
    check_scm_01_domain_age,
    check_scm_02_threat_intel,
    check_scm_03_tld_and_hosting,
    check_scm_04_idn_homograph,
    check_scm_05_brand_typosquatting,
    check_scm_06_subdomain_ip_port,
    check_scm_07_shortener_and_redirects,
    check_scm_08_brand_impersonation,
    check_scm_09_credit_card_form,
    check_scm_10_credential_otp_form,
    check_scm_11_scam_copy_urgency,
    check_scm_12_social_funnel,
    check_scm_13_dangerous_download,
    check_scm_14_tls_and_exfiltration,
)


def evaluate_all_rules(analysis_context: dict) -> list[Finding]:
    """對整合後的掃描資料、網域情資與訊息內文執行全部 14 條防詐規則。"""
    return [check_fn(analysis_context) for check_fn in ALL_RULE_CHECKS]

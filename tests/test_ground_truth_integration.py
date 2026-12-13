"""整合測試：啟動本機防詐騙測試網站（10 頁），以 Playwright 實際掃描並比對 ground_truth.yaml 的 140 個判定點。"""

from __future__ import annotations

from pathlib import Path
import pytest
import yaml

from analyzer.engine import analyze_url
from testsite.server import TEST_PAGES, start_test_server

ROOT = Path(__file__).resolve().parent.parent
GROUND_TRUTH_PATH = ROOT / "experiments" / "ground_truth.yaml"
TEST_PORT = 18766


@pytest.fixture(scope="module")
def test_server_origin() -> str:
    server = start_test_server(port=TEST_PORT)
    origin = f"http://127.0.0.1:{TEST_PORT}"
    yield origin
    server.shutdown()


@pytest.fixture(scope="module")
def ground_truth() -> dict:
    data = yaml.safe_load(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    return data["pages"]


@pytest.mark.parametrize("page_path", TEST_PAGES)
def test_page_matches_ground_truth(page_path: str, test_server_origin: str, ground_truth: dict) -> None:
    assert page_path in ground_truth, f"{page_path} 未定義於 ground_truth.yaml"
    expected_map: dict[str, str] = ground_truth[page_path]["expected"]

    url = f"{test_server_origin}{page_path}"
    report = analyze_url(url, allowed_local_origins={test_server_origin})

    assert report["scan"]["error"] is None, f"掃描 {url} 發生錯誤：{report['scan']['error']}"
    actual_map = {f["rule_id"]: f["verdict"] for f in report["findings"]}

    assert actual_map == expected_map, f"{page_path} 判定結果與標準答案不符"

# security.collectors.kisa(KISA 보호나라 보안공지 RSS 수집기)가 공지를 올바르게 읽고, 깨진 응답에 안전하게 대처하는지 검사.
# fixture는 실제 RSS에서 앞 2건을 그대로 발췌(공개 공지라 예시값으로 바꿀 필요 없음) → 네트워크 없이 실제 형식으로 시험

from pathlib import Path  # 테스트 파일 위치 기준으로 fixture를 찾으려고(실행 폴더가 달라도 동작)

import pytest  # raises로 "예외가 나야 정상"인 경우를 검사하려고

from security.collectors.kisa import parse  # 시험 대상. fetch는 네트워크가 필요해 여기서 시험하지 않음

FIX = Path(__file__).parent / "fixtures"  # 이 파일 옆 fixtures 폴더


def test_parse_rss():
    rows = parse((FIX / "kisa_sample.xml").read_text(encoding="utf-8"))
    assert len(rows) == 2  # item 2개 → 2행
    # 한글 제목이 깨지지 않고 그대로 보존돼야 함(인코딩 처리 확인). 앞뒤 공백도 제거돼 있어야 함
    assert rows[0]["title"] == "Oracle 제품 보안 업데이트 권고"
    # url은 DB 기본 키 → 검색 파라미터가 없는 고유 주소(guid)를 써야 같은 공지가 중복 저장되지 않음
    assert rows[0]["url"].endswith("nttId=73329") and "searchCnd" not in rows[0]["url"]
    assert rows[0]["published"] == "2026-12-16" and rows[0]["source"] == "kisa"


def test_parse_html_error():
    # 서버 점검 등으로 HTML 페이지가 오면 "공지 0건"으로 착각하지 말고 실패로 알려야 함(Review Focus #1)
    with pytest.raises(ValueError):
        parse("<html><body>점검 중</body></html>")


def test_parse_broken_xml():
    # 응답이 중간에 잘려 XML 문법이 깨진 경우도 같은 ValueError로 통일 → 호출 쪽(Task 6)이 한 가지 예외만 처리하면 됨
    with pytest.raises(ValueError):
        parse("<rss><channel><item>")

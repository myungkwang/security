# KISA 보호나라 보안공지 RSS 수집기.
# KISA를 쓰는 이유: KEV·ThreatFox를 대체하는 게 아니라 보완용. 해외 제품 취약점과 악성 서버는 KEV·ThreatFox가 맡고,
# 한국에서 주로 쓰는 프로그램(한글, 국내 보안·금융 프로그램 등)의 취약점은 KEV에 잘 안 나와서 KISA로 채움.
# 공격자의 위치(국내/해외)와는 무관: 한글 취약점도 해외 해킹 조직이 한국을 노릴 때 자주 악용함.

import xml.etree.ElementTree as ET  # RSS(XML) 해석. 표준 라이브러리라 새 의존성이 필요 없음
# ET 보안 메모: Python 3.13에 들어 있는 expat(2.6+)는 "billion laughs" 같은 XML 폭탄을 막고,
# ET는 외부 엔티티(XXE)를 아예 읽지 않음 → defusedxml 같은 추가 패키지 없이도 피드 해석에 안전

import requests  # HTTP 요청. 상태 코드 확인(raise_for_status)이 간단해서 사용

# 보호나라 > 알림마당 > 보안공지 RSS (2026-12-17 확인). 주소가 바뀌면 이 상수 하나만 고치면 됨
KISA_RSS_URL = "https://www.boho.or.kr/kr/rss.do?bbsId=B0000133"


def fetch() -> str:
    """보안공지 RSS를 받아 문자열로 돌려준다."""
    r = requests.get(KISA_RSS_URL, timeout=30)  # 응답이 없을 때 수집기 전체가 멈추지 않게 30초 제한
    r.raise_for_status()  # 4xx/5xx 오류 응답을 정상 데이터로 착각하지 않게
    # 인코딩을 직접 지정: 서버 헤더가 빠지거나 틀리면 requests가 다른 인코딩으로 추측해 한글이 깨질 수 있음(실제 바이트는 UTF-8 확인)
    return r.content.decode("utf-8")


def parse(xml_text: str) -> list[dict]:
    """RSS 문자열을 공지 행 목록으로 바꾼다. RSS가 아니거나 XML이 깨졌으면 ValueError."""
    try:
        # strip: 이 피드는 맨 앞에 빈 줄이 붙어 옴 → 혹시 모를 해석 오류를 미리 차단
        root = ET.fromstring(xml_text.strip())
    except ET.ParseError as e:  # 응답이 잘렸거나 XML이 아님 → 호출 쪽이 처리하기 쉽게 ValueError 하나로 통일
        raise ValueError(f"KISA RSS 해석 실패: {e}") from e  # from e: 원래 오류 위치를 함께 남겨 원인 추적이 쉽게
    if root.tag != "rss":  # HTML 오류 페이지도 XML처럼 해석될 수 있음 → 루트 태그로 RSS인지 확인
        raise ValueError(f"KISA 응답이 RSS가 아님: <{root.tag}>")
    rows = []
    for it in root.findall("./channel/item"):  # RSS 2.0 규칙: 공지 하나가 channel 아래 item 하나
        # guid 우선: link에는 검색 파라미터(searchCnd 등)가 붙어 있어 같은 공지라도 주소가 달라질 수 있음 → DB 기본 키로 부적합
        url = (it.findtext("guid") or it.findtext("link") or "").strip()
        if not url:  # 기본 키가 없으면 DB에 넣을 수 없으므로 그 항목만 건너뜀(나머지는 계속 수집)
            continue
        rows.append({
            "url": url,
            "source": "kisa",  # DB에서 어느 피드에서 왔는지 구분하려고
            "title": (it.findtext("title") or "").strip(),  # CDATA 안 앞뒤 공백 제거(" Oracle ... " 형태로 옴)
            "published": (it.findtext("pubDate") or "").strip() or None,  # 날짜가 비어 있으면 빈 문자열 대신 None(DB에서 NULL)
        })
    return rows

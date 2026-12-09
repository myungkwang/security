# security.collectors.threatfox(abuse.ch ThreatFox IOC 수집기)가 타입을 올바르게 바꾸고, 오류 응답에 안전하게 대처하는지 검사.
# fixture는 실제 API 응답 형식에서 타입별로 1건씩 뽑고, 지표 값만 예시용(example.com, 192.0.2.x)으로 바꾼 것 → 형식은 실제와 같고 실수로 접속해도 안전

import json  # fixture 파일(JSON)을 dict로 읽기 위해 필요
from pathlib import Path  # 테스트 파일 위치 기준으로 fixture를 찾으려고(실행 폴더가 달라도 동작)

import pytest  # raises로 "예외가 나야 정상"인 경우를 검사하려고

from security.collectors.threatfox import parse  # 시험 대상. fetch는 네트워크·키가 필요해 여기서 시험하지 않음

FIX = Path(__file__).parent / "fixtures"  # 이 파일 옆 fixtures 폴더


def test_parse_maps_types():
    rows = parse(json.loads((FIX / "threatfox_sample.json").read_text(encoding="utf-8")))
    by_type = {r["ioc_type"]: r for r in rows}  # 타입별로 찾아보기 쉽게 dict로 바꿈(순서에 의존하지 않으려고)
    # sha1_hash는 매핑에 없으므로 빠져야 함 → 모르는 타입이 섞여 다음 단계(차단 목록)를 망치지 않게
    assert set(by_type) == {"domain", "ip", "url", "md5", "sha256"}
    # ip:port는 포트를 떼고 IP만 남겨야 함 → 방화벽 규칙·hosts는 IP 단위로 다루기 때문
    assert by_type["ip"]["value"] == "192.0.2.10"
    assert all(r["source"] == "threatfox" for r in rows)  # DB에서 어느 피드에서 왔는지 구분할 수 있어야 함
    assert by_type["domain"]["first_seen"] == "2026-12-09 07:05:35 UTC"  # 최초 발견 시각이 그대로 전달되는지


def test_parse_ip_port():
    # 계획서의 대표 사례. fixture 값이 바뀌어도 포트 제거 규칙 자체는 계속 확인되게 직접 만든 데이터로 한 번 더 검사
    doc = {"query_status": "ok", "data": [{"ioc_type": "ip:port", "ioc": "1.2.3.4:443", "first_seen": None}]}
    assert parse(doc)[0] == {"ioc_type": "ip", "value": "1.2.3.4", "source": "threatfox", "first_seen": None}


def test_parse_query_status_error():
    # no_result는 "최근 IOC가 없음"이라는 정상 상황 → 빈 목록
    assert parse({"query_status": "no_result"}) == []
    # illegal_auth(키 오류) 같은 상태는 0건으로 착각하면 안 됨 → 예외로 실패를 알려야 함(Review Focus #1)
    with pytest.raises(ValueError):
        parse({"query_status": "illegal_auth"})

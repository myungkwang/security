# abuse.ch ThreatFox IOC(악성 도메인·IP·URL·파일 해시) 수집기.
# ThreatFox를 쓰는 이유: 여러 보안 연구자가 매일 올리는 최신 악성 지표를 무료 API 하나로 받을 수 있어서.
# 지표(문자열)만 저장하고 악성코드 파일 자체는 받지 않음(Global Constraints).

import requests  # HTTP POST 요청. 상태 코드 확인(raise_for_status)이 간단해서 사용

from security.config import secret  # API 키를 코드에 적지 않고 환경변수에서 읽으려고(GitHub 유출 방지)

API_URL = "https://threatfox-api.abuse.ch/api/v1/"  # ThreatFox 공식 API 주소

# ThreatFox 타입 이름 → 우리 타입 이름. 여기 없는 타입(sha1_hash 등)은 버림
# 우리 이름을 짧게 통일하는 이유: DB 컬럼(ioc_type ∈ domain|ip|url|md5|sha256)과 차단 목록 코드가 이 다섯 개만 알면 되게
TYPES = {
    "domain": "domain",
    "ip:port": "ip",
    "url": "url",
    "md5_hash": "md5",
    "sha256_hash": "sha256",
}


def fetch(days: int = 1) -> dict:
    """최근 days일 동안 올라온 IOC를 받아 dict로 돌려준다."""
    r = requests.post(
        API_URL,
        json={"query": "get_iocs", "days": days},  # ThreatFox API 규칙: 무엇을 원하는지 본문 JSON으로 보냄
        # 키는 호출할 때마다 읽음 → 키가 없으면 수집 시점에 변수 이름을 알려 주며 실패(import만 해도 터지지 않게)
        headers={"Auth-Key": secret("ABUSECH_AUTH_KEY")},
        timeout=30,  # 서버가 응답이 없을 때 수집기 전체가 멈추지 않게
    )
    r.raise_for_status()  # 4xx/5xx 오류 응답을 정상 데이터로 착각하지 않게
    return r.json()  # JSON이 아니면 여기서 예외 → 호출 쪽이 "이 소스만 실패"로 기록


def parse(doc: dict) -> list[dict]:
    """API 응답을 우리 형식의 행 목록으로 바꾼다. 오류 상태면 ValueError."""
    status = doc.get("query_status")  # ThreatFox는 HTTP 200이어도 이 값으로 성공/실패를 알려 줌
    if status == "no_result":  # 해당 기간에 IOC가 없음 → 오류가 아닌 정상 상황
        return []
    if status != "ok":  # illegal_auth(키 오류) 등: 0건으로 넘기면 키 문제를 모르고 지나감
        raise ValueError(f"ThreatFox 오류 응답: {status}")  # 상태 값만 넣음(키 같은 비밀값은 메시지에 넣지 않음)
    rows = []
    for x in doc.get("data") or []:  # data가 None이어도 터지지 않게 빈 목록으로 대체
        t = TYPES.get(x.get("ioc_type"))  # 모르는 타입이면 None
        if t is None:  # 매핑에 없는 타입은 다음 단계가 처리할 수 없으므로 건너뜀
            continue
        value = x.get("ioc", "")
        if t == "ip":
            # "1.2.3.4:443" → "1.2.3.4". rsplit(…, 1): 마지막 ':'만 기준으로 잘라 포트만 떼어 냄
            # ponytail: IPv4만 처리. IPv6("[::1]:443")는 현재 피드에 없어서 생략 — 나오면 대괄호 제거 추가
            value = value.rsplit(":", 1)[0]
        rows.append({"ioc_type": t, "value": value, "source": "threatfox", "first_seen": x.get("first_seen")})
    return rows

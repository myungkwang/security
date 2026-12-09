# CISA KEV(실제로 악용 중인 취약점 목록) 수집기.
# KEV를 쓰는 이유: 전체 CVE(수십만 건) 대신 "지금 공격에 쓰이는" 것만 모아 둔 목록이라 개인 PC 점검 우선순위로 적합.

import json  # 피드 응답과 스냅샷 파일이 JSON이라 필요
import os  # os.replace: 임시 파일을 한 번에 원래 이름으로 바꿔 끼우기 위해(중간에 꺼져도 반쪽 파일이 안 남음)
import tempfile  # 같은 폴더에 겹치지 않는 임시 파일 이름을 안전하게 만들기 위해
from pathlib import Path  # 경로를 문자열 대신 객체로 다뤄 역슬래시 실수를 막으려고

import requests  # HTTP 요청. 상태 코드 확인(raise_for_status)이 간단해서 사용

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"  # CISA 공식 배포 주소

# 원본 필드 이름 → 우리 키 이름. 표로 둔 이유: 매핑이 한눈에 보이고 parse에서 반복문 하나로 처리 가능
FIELDS = {
    "cve_id": "cveID",
    "vendor": "vendorProject",
    "product": "product",
    "name": "vulnerabilityName",
    "date_added": "dateAdded",
    "due_date": "dueDate",
}


def fetch() -> dict:
    """KEV 피드를 받아 dict로 돌려준다."""
    # timeout 30초: 없으면 서버가 응답을 안 줄 때 수집기가 영원히 멈춤 → 다른 소스 수집까지 막힘
    r = requests.get(KEV_URL, timeout=30)
    r.raise_for_status()  # 404/500 같은 오류 응답을 정상 데이터로 착각하지 않도록 바로 예외로 바꿈
    return r.json()  # JSON이 아니면(HTML 오류 페이지 등) 여기서 예외 → 호출 쪽이 "이 소스만 실패"로 기록


def parse(doc: dict) -> list[dict]:
    """피드 dict를 우리 형식의 행 목록으로 바꾼다. KEV 형식이 아니면 ValueError."""
    if "vulnerabilities" not in doc:  # 엉뚱한 응답을 "0건 수집"으로 넘기면 문제를 모르고 지나감 → 명확히 실패시킴
        raise ValueError("KEV 응답에 'vulnerabilities' 키가 없음")
    # .get: 일부 항목에 필드가 빠져 있어도 전체 수집이 멈추지 않게 None으로 채움(1건 때문에 수천 건을 버리지 않으려고)
    return [{ours: v.get(theirs) for ours, theirs in FIELDS.items()} for v in doc["vulnerabilities"]]


def write_snapshot(rows: list[dict], path: Path) -> None:
    """행 목록을 로컬 스냅샷 파일로 저장한다. 빈 목록이면 기존 파일을 지키려고 ValueError."""
    if not rows:  # KEV가 0건일 리는 없음 → 빈 값은 오류로 보고, 탐지·점검이 쓰는 기존 스냅샷을 보존
        raise ValueError("빈 KEV 목록으로 스냅샷을 덮어쓰지 않음")
    path = Path(path)  # 문자열 경로가 들어와도 동작하게 통일
    # 같은 폴더에 임시 파일을 만드는 이유: os.replace는 같은 드라이브 안에서만 한 번에(원자적으로) 교체됨
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:  # mkstemp가 연 파일을 그대로 써서 이름 경쟁 없이 기록
            json.dump(rows, f, ensure_ascii=False)  # ensure_ascii=False: 한글 등이 \uXXXX로 바뀌지 않고 읽기 쉽게
        os.replace(tmp, path)  # 다 쓴 뒤에만 교체 → 쓰는 도중 꺼져도 기존 스냅샷은 멀쩡함
    except BaseException:
        os.unlink(tmp)  # 실패하면 임시 파일을 지워 폴더에 찌꺼기를 남기지 않음
        raise  # 실패 사실은 그대로 호출 쪽에 알림(조용히 삼키면 수집 실패를 모름)

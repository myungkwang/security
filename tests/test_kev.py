# security.collectors.kev(CISA KEV 수집기)가 피드를 올바르게 읽고, 깨진 응답에 안전하게 대처하는지 검사.
# 네트워크 없이 돌리는 이유: 테스트가 CISA 서버 상태에 따라 성공/실패가 바뀌면 코드 문제인지 알 수 없음 → fixture(실제 피드 3건 발췌) 사용

import json  # fixture 파일(JSON)을 dict로 읽기 위해 필요
from pathlib import Path  # fixture 경로를 테스트 파일 위치 기준으로 만들기 위해(실행 폴더가 달라도 찾게)

import pytest  # raises로 "예외가 나야 정상"인 경우를 검사하려고

from security.collectors.kev import parse, write_snapshot  # 시험 대상 함수. fetch는 네트워크가 필요해 여기서 시험하지 않음

FIX = Path(__file__).parent / "fixtures"  # 이 파일 옆 fixtures 폴더 → pytest를 어디서 실행해도 같은 경로


def test_parse_sample():
    # 실제 피드 형식 그대로 넣었을 때 3건 모두 우리 키 이름(cve_id 등)으로 바뀌어야 함
    rows = parse(json.loads((FIX / "kev_sample.json").read_text(encoding="utf-8")))
    assert len(rows) == 3 and rows[0]["cve_id"].startswith("CVE-")  # 개수와 대표 키 하나로 매핑이 됐는지 확인
    # DB·매칭 단계가 기대하는 키가 빠짐없이 있는지 확인(하나라도 빠지면 다음 단계에서 KeyError)
    assert set(rows[0]) == {"cve_id", "vendor", "product", "name", "date_added", "due_date"}


def test_parse_rejects_non_kev():
    # 서버가 HTML 오류 페이지 등 엉뚱한 응답을 주면 "0건"으로 착각하지 말고 실패로 알려야 함(Review Focus #1)
    with pytest.raises(ValueError):
        parse({"html": "<error>"})


def test_snapshot_not_overwritten_with_empty(tmp_path):
    # 피드가 비어 오면 기존 스냅샷을 빈 값으로 덮어쓰면 안 됨 → 오프라인 매칭이 전부 사라지는 사고 방지
    p = tmp_path / "kev.json"
    p.write_text('[{"cve_id":"CVE-1"}]', encoding="utf-8")  # 이전 실행에서 저장된 스냅샷이 있는 상황
    with pytest.raises(ValueError):
        write_snapshot([], p)
    assert "CVE-1" in p.read_text(encoding="utf-8")  # 예외 후에도 기존 내용이 그대로 남아 있어야 함


def test_snapshot_written(tmp_path):
    # 정상 데이터는 실제로 파일에 저장되고, 다시 읽었을 때 같은 내용이어야 함(임시 파일 교체 방식이 제대로 동작하는지)
    p = tmp_path / "kev.json"
    write_snapshot([{"cve_id": "CVE-2"}], p)
    assert json.loads(p.read_text(encoding="utf-8")) == [{"cve_id": "CVE-2"}]
    assert list(tmp_path.iterdir()) == [p]  # 임시 파일이 남지 않아야 함(폴더에 찌꺼기 방지)

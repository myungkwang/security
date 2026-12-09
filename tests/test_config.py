# security.config 모듈이 경로와 비밀값을 올바르게 다루는지 검사하는 테스트.
# 테스트를 먼저 쓰는 이유: "무엇이 맞는 동작인가"를 코드보다 먼저 못박아 두면,
# 구현이 그 기준을 만족하는지 자동으로 확인할 수 있기 때문(TDD).
# BOAN_HOME은 conftest.py가 모든 테스트 전에 임시 폴더로 설정해 둠.

import importlib  # 환경변수를 바꾼 뒤 config 모듈을 다시 읽어 들이기(reload) 위해 필요

import pytest  # monkeypatch, raises 같은 테스트 도구를 쓰기 위해 가져옴

import security.config as c  # 시험 대상 모듈. conftest가 BOAN_HOME을 먼저 설정하므로 import가 성공함


def test_home_from_env(tmp_path):
    importlib.reload(c)  # 다른 테스트의 임시 폴더가 남아 있을 수 있으므로, 이번 테스트의 BOAN_HOME으로 다시 계산
    assert c.DATA == tmp_path / "data"  # DATA 경로가 BOAN_HOME 아래 data 폴더인지 확인(하드코딩 금지 원칙 검증)
    c.ensure_dirs()  # 필요한 폴더를 만들어 주는 함수 호출
    assert c.REPORTS.is_dir()  # 실제로 폴더가 생겼는지 확인(파일 쓰기 전에 폴더가 없어서 터지는 일 방지)


def test_home_missing(monkeypatch, tmp_path):
    # BOAN_HOME이 없으면 엉뚱한 드라이브에 쓰지 말고, 변수 이름을 알려 주며 바로 멈춰야 함
    monkeypatch.delenv("BOAN_HOME")  # 환경변수가 빠진 PC 상황을 일부러 만듦
    with pytest.raises(RuntimeError, match="BOAN_HOME"):  # 메시지에 변수 이름이 있어야 사용자가 바로 고칠 수 있음
        importlib.reload(c)  # import 시점에 검사하므로 reload가 곧 "프로그램 시작"과 같음
    monkeypatch.setenv("BOAN_HOME", str(tmp_path))  # 뒷정리: 실패한 reload로 모듈이 어중간하게 남지 않도록
    importlib.reload(c)  # 정상 값으로 다시 읽어서 다음 테스트에 영향이 없게 함


def test_secret_missing(monkeypatch):
    # 비밀값이 없을 때 조용히 None으로 넘어가면 나중에 엉뚱한 곳에서 터져 원인 찾기가 어려움
    # → 바로 그 자리에서 "어떤 환경변수가 없는지" 이름을 알려 주며 실패해야 함
    monkeypatch.delenv("NVD_API_KEY", raising=False)  # 키가 없는 상황을 일부러 만듦(원래 없어도 에러 안 나게 raising=False)
    with pytest.raises(RuntimeError, match="NVD_API_KEY"):  # RuntimeError가 나고, 메시지에 변수 이름이 있어야 통과
        c.secret("NVD_API_KEY")  # 없는 키를 요청


def test_secret_present(monkeypatch):
    # 값이 있을 때는 그 값을 그대로 돌려줘야 함(정상 경로도 반드시 확인)
    monkeypatch.setenv("NVD_API_KEY", "dummy-key")  # 진짜 키 대신 가짜 값 사용 → 테스트에 실제 비밀값이 섞이지 않게
    assert c.secret("NVD_API_KEY") == "dummy-key"  # 넣은 값이 그대로 나오는지 확인

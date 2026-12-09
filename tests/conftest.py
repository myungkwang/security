# pytest가 모든 테스트 전에 자동으로 읽는 공용 설정 파일.
# 여기 둔 이유: BOAN_HOME이 필수가 되어서, 테스트마다 따로 설정하면 반복되고 빠뜨리기 쉬움.

import pytest  # fixture(테스트 준비 코드)를 만들기 위해 필요


@pytest.fixture(autouse=True)  # autouse=True: 모든 테스트에 자동 적용 → 개별 테스트가 신경 쓰지 않아도 됨
def _boan_home(monkeypatch, tmp_path):
    # 테스트가 실제 F:\boan에 파일을 만들거나 지우지 않도록, 매번 새 임시 폴더를 BOAN_HOME으로 지정
    monkeypatch.setenv("BOAN_HOME", str(tmp_path))

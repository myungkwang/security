# 경로와 비밀값(API 키 등)을 한곳에서 관리하는 모듈.
# 한곳에 모으는 이유: 경로가 여러 파일에 흩어져 있으면 F 드라이브를 바꿀 때 전부 찾아 고쳐야 하고,
# 하나라도 빠지면 버그가 됨.

import os  # 환경변수(os.environ)를 읽기 위해 필요
from pathlib import Path  # 문자열 대신 Path 객체를 쓰면 "/" 연산자로 경로를
# 안전하게 이어 붙일 수 있음(역슬래시 실수 방지)


def secret(name: str) -> str:
    """환경변수에서 꼭 필요한 값을 읽는다. 없으면 즉시 실패시킨다.

    비밀값을 코드나 파일에 적지 않고 환경변수로만 받는 이유: 코드가 GitHub에 올라가도 
    키가 새지 않게 하려고.
    BOAN_HOME처럼 비밀은 아니지만 "없으면 안 되는 값"에도 같이 씀(같은 규칙을 함수 하나로 처리).
    """
    value = os.environ.get(name)  
    # 없으면 None이 나옴(os.environ[name]은 KeyError라 메시지가 불친절해서 get 사용)
    if not value:  # None뿐 아니라 빈 문자열("")도 잘못 설정된 것으로 봄
        # 어떤 변수가 없는지 이름을 메시지에 넣음 → 사용자가 바로 setx로 고칠 수 있게
        # 값 자체는 절대 메시지에 넣지 않음(로그에 비밀값이 찍히는 사고 방지)
        raise RuntimeError(f"환경변수 {name} 없어요. (setx {name} \"값\" 으로 등록 후 새 터미널에서 실행해주세요.)")
    return value  # 값이 정상이면 그대로 돌려줌


# 모든 데이터의 뿌리 폴더. BOAN_HOME 환경변수를 "필수"로 받음.
# 기본값(예: F:\boan)을 두지 않은 이유:
#  - F 드라이브가 없는 PC에서는 기본값이 엉뚱한 에러("경로를 찾을 수 없음")로 터져 원인을 알기 어려움
#  - 사용자 폴더(C:)를 기본값으로 하면, 환경변수가 빠졌을 때 용량 부족한 C에 몰래 쌓임
#  → 차라리 처음부터 "BOAN_HOME 없음"이라고 분명히 알려 주고 멈추는 편이 안전함
# secret()을 다시 쓰는 이유: "없으면 이름을 알려 주고 멈춘다"는 규칙이 같으므로 새로 만들 필요가 없음
# 이 줄은 "import security.config" 하는 순간 실행됨 → 설정이 빠졌으면 프로그램 시작 직후 바로 알 수 있음
HOME = Path(secret("BOAN_HOME"))

DATA = HOME / "data"  # 수집 스냅샷, 알림 기록, AI 대기열 등 프로그램이 읽고 쓰는 데이터
LOGS = HOME / "logs"  # 프로그램 실행 로그. 문제가 생겼을 때 원인 추적용
REPORTS = HOME / "reports"  # 차단 목록, 취약점 리포트, 날짜별 HTML 등 사람이 보는 결과물


def ensure_dirs() -> None:
    """필요한 폴더가 없으면 만든다. 파일을 쓰기 전에 한 번 호출해 '폴더 없음' 오류를 막으려는 목적."""
    for d in (DATA, LOGS, REPORTS):  # 세 폴더를 같은 방식으로 처리하므로 반복문 하나로 묶음
        # parents=True: 중간 폴더도 함께 생성, 
        # exist_ok=True: 이미 있으면 에러 없이 넘어감(여러 번 불러도 안전)
        d.mkdir(parents=True, exist_ok=True)

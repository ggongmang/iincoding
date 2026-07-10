"""
IDS 탐지 검증용: localhost(127.0.0.1)를 대상으로 포트스캔과 유사한 패턴을 생성.
!! 반드시 자기 자신의 컴퓨터에서만 실행할 것. 절대 다른 IP를 대상으로 하지 말 것 !!
(타인의 네트워크에 대한 포트스캔은 국내법상 정보통신망법 위반 소지가 있음)

capture_server.py를 먼저 실행해둔 상태에서, 별도 cmd 창에서 이 스크립트를 실행.
"""
import socket
import time

TARGET = "127.0.0.1"
PORTS = range(1, 200)  # 짧은 시간에 여러 포트로 연결 시도 -> PortScan과 유사한 flow 패턴

print(f"[포트스캔 패턴 생성] {TARGET}의 포트 1~199번으로 빠르게 연결 시도...")
for port in PORTS:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.05)
        s.connect_ex((TARGET, port))
        s.close()
    except Exception:
        pass
    time.sleep(0.01)  # 아주 짧은 간격으로 연속 연결 (포트스캔의 전형적 패턴)

print("완료. capture_server.py 대시보드에서 결과 확인.")

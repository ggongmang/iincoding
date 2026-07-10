"""
Nmap 프로젝트가 보안 도구 테스트용으로 공식 허용한 scanme.nmap.org를 대상으로
가벼운 포트스캔을 실행해, capture_server.py가 실제 인터넷 트래픽에서 공격 패턴을
탐지하고 대응(승인 대기 -> 차단) 파이프라인까지 실제로 작동하는지 검증한다.

!! 반드시 지킬 것 !!
- 이 서버 외에 다른 어떤 IP/도메인도 스캔하지 말 것 (법적 문제 소지)
- 커뮤니티 공용 자원이므로 여러 번 반복 실행하지 말 것 (한 번이면 충분)
- 포트 범위를 넓히거나 스캔 속도를 과도하게 높이지 말 것

capture_server.py를 먼저 실행해둔 상태에서, 별도 cmd 창에서 이 스크립트를 실행할 것.
"""
import socket
import time

TARGET_HOST = "scanme.nmap.org"
PORTS = range(1, 30)  # 진단 목적이므로 포트 수를 줄이고 속도를 늦춤 (더 매너있게)

target_ip = socket.gethostbyname(TARGET_HOST)
print(f"[스캔 시작] {TARGET_HOST} ({target_ip})의 포트 1~29번 확인 중... (이번엔 느리게, 0.5초 간격)")
print("(이 서버는 Nmap 프로젝트의 공식 테스트 대상입니다 - 매너를 지켜 가볍게 1회만 실행)")

open_ports = []
for port in PORTS:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.3)
        result = s.connect_ex((target_ip, port))
        if result == 0:
            open_ports.append(port)
        s.close()
    except Exception:
        pass
    time.sleep(0.5)  # 패킷 버스트로 인한 캡처 유실 가설 검증을 위해 대폭 느리게

print(f"완료. 열린 포트: {open_ports if open_ports else '없음 (또는 방화벽에 의해 필터링됨)'}")
print("capture_server.py의 '대응' 페이지에서 승인 대기 목록을 확인해보세요.")

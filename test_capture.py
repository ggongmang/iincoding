"""
패킷 캡처 테스트: Wi-Fi 인터페이스에서 10개 패킷만 잡아서 출력
관리자 권한 cmd에서 실행: python test_capture.py
"""
from scapy.all import sniff, IP, TCP, UDP

IFACE = "Wi-Fi"  # get_windows_if_list()에서 확인한 실제 인터페이스 이름

def handle_packet(pkt):
    if IP in pkt:
        proto = "TCP" if TCP in pkt else ("UDP" if UDP in pkt else "OTHER")
        sport = pkt[TCP].sport if TCP in pkt else (pkt[UDP].sport if UDP in pkt else "-")
        dport = pkt[TCP].dport if TCP in pkt else (pkt[UDP].dport if UDP in pkt else "-")
        print(f"[{proto}] {pkt[IP].src}:{sport} -> {pkt[IP].dst}:{dport}  len={len(pkt)}")

print(f"'{IFACE}' 인터페이스에서 패킷 10개 캡처 시도 중... (브라우저나 다른 프로그램으로 인터넷 사용 중이면 더 빨리 잡힘)")
sniff(iface=IFACE, prn=handle_packet, count=10, timeout=15)
print("캡처 종료.")

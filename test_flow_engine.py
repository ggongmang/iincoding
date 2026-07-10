from flow_engine import FlowManager

results = []

def on_complete(key, features):
    results.append((key, features))

fm = FlowManager(on_complete)

# 시나리오: A(1.1.1.1:1000) <-> B(2.2.2.2:80), TCP
# t=0.0: fwd SYN (win=64240)
# t=0.1: bwd SYN-ACK (win=65535)
# t=0.15: fwd ACK
# t=0.5: fwd data (len=500)
# t=0.6: bwd data (len=1200)
# t=2.0: fwd data (len=300)   <- IAT 1.4s > ACTIVE_TIMEOUT(1.0) 이므로 idle 구간 발생
# t=2.05: bwd data (len=800)
# t=2.1: fwd FIN

packets = [
    ("1.1.1.1", "2.2.2.2", 1000, 80, "TCP", 0.0, 60, 40, "S", 64240),
    ("2.2.2.2", "1.1.1.1", 80, 1000, "TCP", 0.1, 60, 40, "SA", 65535),
    ("1.1.1.1", "2.2.2.2", 1000, 80, "TCP", 0.15, 52, 40, "A", 64240),
    ("1.1.1.1", "2.2.2.2", 1000, 80, "TCP", 0.5, 500, 40, "PA", 64240),
    ("2.2.2.2", "1.1.1.1", 80, 1000, "TCP", 0.6, 1200, 40, "PA", 65535),
    ("1.1.1.1", "2.2.2.2", 1000, 80, "TCP", 2.0, 300, 40, "PA", 64240),
    ("2.2.2.2", "1.1.1.1", 80, 1000, "TCP", 2.05, 800, 40, "PA", 65535),
    ("1.1.1.1", "2.2.2.2", 1000, 80, "TCP", 2.1, 52, 40, "FA", 64240),
]

for p in packets:
    src, dst, sport, dport, proto, ts, length, hlen, flags, win = p
    fm.process_packet(src, dst, sport, dport, proto, ts, length, hlen, flags, win)

# flow timeout(5초) 지나야 자동 종료되므로, 테스트 위해 강제 flush
fm.flush_all(now=100.0)

assert len(results) == 1, f"flow가 1개여야 하는데 {len(results)}개 나옴"
key, feat = results[0]
print("Flow key:", key)
print("\n계산된 feature:")
for k, v in feat.items():
    print(f"  {k}: {v}")

# 검증
assert feat["Total Fwd Packets"] == 5, f"Fwd 패킷 5개여야 함 (SYN,ACK,data,data,FIN) got {feat['Total Fwd Packets']}"
assert feat["FIN Flag Count"] == 1, "FIN 1개여야 함"
assert feat["Init_Win_bytes_forward"] == 64240
assert feat["Init_Win_bytes_backward"] == 65535
assert feat["Idle Max"] > 1.0, "2.0-0.6=1.4초 idle이 감지되어야 함"
print("\n모든 검증 통과!")

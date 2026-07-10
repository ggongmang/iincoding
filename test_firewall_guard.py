from firewall_guard import FirewallGuard

fg = FirewallGuard()
fg.own_ip = "172.30.4.168"  # 테스트용으로 강제 지정
fg.gateway_ip = "172.30.4.1"

# 보호 대상 검증
assert fg.is_protected("172.30.4.168") is True, "내 IP는 보호되어야 함"
assert fg.is_protected("172.30.4.1") is True, "게이트웨이는 보호되어야 함"
assert fg.is_protected("127.0.0.1") is True, "루프백은 보호되어야 함"
assert fg.is_protected("224.0.0.251") is True, "멀티캐스트는 보호되어야 함"
assert fg.is_protected("8.8.8.8") is False, "외부 IP는 차단 가능해야 함"

# 공격자 IP 판별 검증
assert fg.pick_attacker_ip("172.30.4.168", "8.8.8.8") == "8.8.8.8"
assert fg.pick_attacker_ip("8.8.8.8", "172.30.4.168") == "8.8.8.8"
assert fg.pick_attacker_ip("1.2.3.4", "5.6.7.8") is None, "둘 다 내 IP가 아니면 None (안전하게 차단 안 함)"

# 보호 대상 차단 시도 -> netsh 호출 자체 없이 즉시 거부되어야 함 (실제 방화벽 안 건드림)
result2 = fg.block("172.30.4.168")
print("보호 대상 차단 시도 결과:", result2)
assert result2["ok"] is False and "보호" in result2["error"]

result3 = fg.block("172.30.4.1")  # 게이트웨이
print("게이트웨이 차단 시도 결과:", result3)
assert result3["ok"] is False

# 주의: 실제 외부 IP(8.8.8.8 등)에 대한 block()은 여기서 테스트하지 않음.
# is_protected()를 통과한 IP는 실제 netsh 명령이 실행되어 방화벽이 진짜로 바뀌기 때문.
# 실제 차단/해제 동작 확인은 웹 대시보드에서 직접 수행할 것.

print("\n모든 안전장치 검증 통과! (실제 방화벽은 건드리지 않았음)")

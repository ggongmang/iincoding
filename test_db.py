import os
if os.path.exists("ids_events_test.db"):
    os.remove("ids_events_test.db")

import db
db.DB_PATH = "ids_events_test.db"
db.init_db()

# 1. flow_event 기록
db.log_flow_event("12:00:00", "1.2.3.4:80", "5.6.7.8:443", "TCP", "benign", 0.02, 1.2, False, None)
db.log_flow_event("12:00:01", "203.0.113.5:1234", "172.30.4.168:443", "TCP", "attack", 0.95, 2.1, False, None)

# 2. alert upsert - 같은 IP 반복 -> 심각도 상향 확인
aid1, count1, sev1 = db.upsert_alert("203.0.113.5", 0.95)
print(f"1차: count={count1}, severity={sev1}")
assert count1 == 1

aid2, count2, sev2 = db.upsert_alert("203.0.113.5", 0.96)
print(f"2차(반복): count={count2}, severity={sev2}")
assert count2 == 2

for _ in range(5):
    aid, count, sev = db.upsert_alert("203.0.113.5", 0.90)
print(f"누적 7회 반복 후: count={count}, severity={sev}")
assert count == 7
assert sev == "HIGH", "6회 이상 반복되면 HIGH여야 함"

# 3. pending 목록 조회
pending = db.get_pending_alerts()
assert len(pending) == 1
assert pending[0]["attacker_ip"] == "203.0.113.5"
print("pending 목록:", pending)

# 4. 상태 변경 (차단 처리) 후 pending에서 사라지는지 확인
db.set_alert_status("203.0.113.5", "blocked")
pending_after = db.get_pending_alerts()
assert len(pending_after) == 0, "차단 처리 후 pending에서 빠져야 함"

# 5. action 로그
db.log_action("203.0.113.5", "block", "manual", True, "netsh 규칙 확인됨")

# 6. 포렌식 요약
summary = db.get_forensics_summary()
print("\n포렌식 요약:")
print(" total_events:", summary["total_events"])
print(" total_attacks:", summary["total_attacks"])
print(" top_offenders:", summary["top_offenders"])
print(" recent_actions:", summary["recent_actions"])

assert summary["total_events"] == 2
assert summary["total_attacks"] == 1
assert summary["top_offenders"][0]["attacker_ip"] == "203.0.113.5"
assert summary["top_offenders"][0]["occurrence_count"] == 7

os.remove("ids_events_test.db")
print("\n모든 DB 로직 검증 통과!")

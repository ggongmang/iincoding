import os
import threading

if os.path.exists("ids_events_stress_test.db"):
    os.remove("ids_events_stress_test.db")

import db
db.DB_PATH = "ids_events_stress_test.db"
db.init_db()

errors = []

def writer(thread_id):
    for i in range(50):
        try:
            db.log_flow_event(f"t{thread_id}", f"1.2.3.{thread_id}", "5.6.7.8", "TCP",
                               "benign", 0.1, 1.0, False, None)
            db.upsert_alert(f"9.9.9.{thread_id}", 0.95)
        except Exception as e:
            errors.append(str(e))

threads = [threading.Thread(target=writer, args=(i,)) for i in range(10)]
for t in threads:
    t.start()
for t in threads:
    t.join()

print(f"에러 발생 횟수: {len(errors)}")
if errors:
    print("에러 샘플:", errors[:3])

summary = db.get_forensics_summary()
print(f"기록된 총 이벤트: {summary['total_events']} (기대값: 500 = 10스레드 x 50회)")

assert len(errors) == 0, "락이 제대로 작동하면 동시쓰기 에러가 없어야 함"
assert summary["total_events"] == 500, "모든 이벤트가 유실 없이 기록되어야 함"

os.remove("ids_events_stress_test.db")
print("\nDB 동시쓰기 스트레스 테스트 통과!")

import threading
import time
from flow_engine import FlowManager

results = []
errors = []

def on_complete(key, features):
    results.append(key)

fm = FlowManager(on_complete)

# 여러 flow를 만들어서 거의 동시에 만료 시점이 되도록 설정
now = time.time()
for i in range(200):
    fm.process_packet(f"10.0.0.{i%50}", "8.8.8.8", 10000+i, 443, "TCP",
                       now - 10, 100, 40, "S", 1024)  # 이미 5초(FLOW_TIMEOUT) 지난 시각으로 생성

def worker():
    for _ in range(50):
        try:
            fm.expire_flows(time.time())
        except Exception as e:
            errors.append(str(e))

# 여러 스레드가 동시에 만료 처리를 시도하도록 경쟁 유발
threads = [threading.Thread(target=worker) for _ in range(8)]
for t in threads:
    t.start()
for t in threads:
    t.join()

print(f"처리된 flow 개수: {len(results)}")
print(f"중복 없이 처리됐는가: {len(results) == len(set(results))}")
print(f"에러 발생 횟수: {len(errors)}")
if errors:
    print("에러 샘플:", errors[:3])

assert len(errors) == 0, "락이 제대로 작동하면 KeyError 등 에러가 절대 발생하면 안 됨"
assert len(results) == len(set(results)), "같은 flow가 중복 처리되면 안 됨"
assert len(results) == 200, "생성한 200개 flow가 모두 정확히 한 번씩 처리되어야 함"

print("\n경쟁조건 방어 검증 통과! (스레드 8개가 동시에 만료 처리를 시도해도 에러/중복 없음)")

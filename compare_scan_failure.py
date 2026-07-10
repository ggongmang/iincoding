"""
DB에 저장된 scanme.nmap.org flow의 실제 feature 값을,
학습 데이터의 진짜 PortScan 샘플 통계(portscan_reference.json)와 비교.
"실패 원인이 뭐였는지"를 추측이 아니라 숫자로 보여주기 위한 스크립트.
"""
import sqlite3
import json
import db  # DB_PATH(LOCALAPPDATA 경로 포함)를 그대로 재사용하기 위해 import

conn = sqlite3.connect(db.DB_PATH)
conn.row_factory = sqlite3.Row

rows = conn.execute(
    "SELECT * FROM flow_events WHERE (src LIKE '%45.33.32.156%' OR dst LIKE '%45.33.32.156%') "
    "AND features_json IS NOT NULL ORDER BY ts DESC"
).fetchall()

if not rows:
    print("45.33.32.156 관련 feature 기록이 없습니다. capture_server.py를 새 모델로 재시작하고")
    print("scan_scanme.py를 다시 실행한 뒤 이 스크립트를 실행하세요.")
    exit()

with open("portscan_reference.json", encoding="utf-8") as f:
    reference = json.load(f)

print(f"scanme.nmap.org 관련 flow {len(rows)}건 발견\n")

# 가장 최근 flow 하나를 대표로 비교 (여러 개면 평균도 같이 보여줌)
sample = json.loads(rows[0]["features_json"])

print(f"{'Feature':<32} {'scanme 실측값':>15} {'학습된 PortScan 평균':>20} {'학습 PortScan 중앙값':>20} {'배율(실측/평균)':>15}")
print("-" * 105)
for feat, ref_stat in reference.items():
    actual = sample.get(feat, None)
    if actual is None:
        continue
    mean = ref_stat["mean"]
    median = ref_stat["median"]
    ratio = (actual / mean) if mean != 0 else float("inf")
    print(f"{feat:<32} {actual:>15.4f} {mean:>20.4f} {median:>20.4f} {ratio:>15.2f}")

print(f"\n예측 결과: {rows[0]['prediction']} (confidence={rows[0]['confidence']})")
conn.close()

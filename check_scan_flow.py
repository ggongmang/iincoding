import sqlite3
import db  # DB_PATH(LOCALAPPDATA 경로 포함)를 그대로 재사용하기 위해 import

conn = sqlite3.connect(db.DB_PATH)
conn.row_factory = sqlite3.Row

rows = conn.execute(
    "SELECT * FROM flow_events WHERE src LIKE '%45.33.32.156%' OR dst LIKE '%45.33.32.156%' "
    "ORDER BY ts DESC"
).fetchall()

print(f"45.33.32.156 관련 flow_events: {len(rows)}건\n")
for r in rows:
    print(dict(r))

if len(rows) == 0:
    print("\n관련 기록이 전혀 없음 -> flow 자체가 캡처/집계 단계에서 안 잡혔을 가능성")
    total = conn.execute("SELECT COUNT(*) c FROM flow_events").fetchone()["c"]
    print(f"(참고: DB 전체 flow_events 개수: {total})")

conn.close()

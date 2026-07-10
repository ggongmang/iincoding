"""
SQLite 기반 IDS 이벤트 저장소.
flow_events: 모든 flow 분류 결과 영구 기록 (사후 분석용)
alerts: 공격으로 판정된 것 중 실제 대응 대상 (심각도, 상태 관리)
actions: 차단/해제 등 실제 조치 이력 (실제 반영 여부 검증 결과 포함)
"""
import sqlite3
import threading
import time
from contextlib import contextmanager

import os

# OneDrive 등 클라우드 동기화 폴더 안에 프로젝트가 있으면, 동기화 프로그램이나 백신이
# SQLite의 임시 파일을 잠가 "attempt to write a readonly database" 오류가 발생할 수 있다.
# Windows의 LOCALAPPDATA는 클라우드 동기화 대상이 아닌 순수 로컬 폴더이므로,
# 가능하면 이곳에 DB를 두어 이 문제를 원천적으로 피한다.
_local_appdata = os.environ.get("LOCALAPPDATA")
if _local_appdata:
    _db_dir = os.path.join(_local_appdata, "ai_ids_project")
    os.makedirs(_db_dir, exist_ok=True)
    DB_PATH = os.path.join(_db_dir, "ids_events.db")
else:
    DB_PATH = "ids_events.db"  # Windows가 아니거나 LOCALAPPDATA가 없으면 기존 방식 사용
print(f"[db.py] DB 저장 위치: {os.path.abspath(DB_PATH)}")
_db_lock = threading.Lock()
# 이 프로그램은 최소 3개 스레드(패킷캡처, flow만료 타이머, Flask 요청 처리)가
# 동시에 DB에 접근할 수 있다. WAL 모드만으로는 특정 환경(OneDrive 동기화, 백신 등)에서
# 여전히 "attempt to write a readonly database" 오류가 발생하는 것을 확인했다.
# 원인을 정확히 특정하기보다, 모든 DB 접근을 이 락으로 완전히 직렬화하여
# 근본적으로 동시 접근 자체가 발생하지 않도록 방어한다.


@contextmanager
def get_conn():
    with _db_lock:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        conn.row_factory = sqlite3.Row
        # WAL 모드: 매 트랜잭션마다 -journal 임시파일을 만들었다 지우는 대신 -wal 파일에 이어쓰기.
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=10000;")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()


def init_db():
    with get_conn() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS flow_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL, time_str TEXT,
                src TEXT, dst TEXT, proto TEXT,
                prediction TEXT, confidence REAL, latency_ms REAL,
                synthetic INTEGER, true_label INTEGER,
                features_json TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                attacker_ip TEXT,
                first_seen REAL, last_seen REAL,
                occurrence_count INTEGER DEFAULT 1,
                max_confidence REAL,
                severity TEXT,
                status TEXT DEFAULT 'pending'
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL, time_str TEXT,
                ip TEXT, action_type TEXT,
                operator TEXT,
                verified INTEGER, verify_detail TEXT
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(attacker_ip)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON flow_events(ts)")


def compute_severity(confidence, occurrence_count):
    """위험도 평가.

    confidence 구간은 RFE_k20 모델을 45,000개 test set에 적용해 실측한 precision 기준으로 정함:
      - confidence >= 0.99: precision 1.0 (오탐 0건) -> HIGH
      - confidence >= 0.85: precision 0.999 이상 -> MEDIUM
      - 그 외: LOW
    반복 횟수(occurrence_count)에 의한 상향 조정은 "같은 출처가 반복 탐지되면 우선순위를 높인다"는
    일반적인 SOC triage 관행을 따른 것으로, 구체적 횟수(3회/6회) 자체는 데이터로 도출한 값이 아니라
    운영상의 휴리스틱임을 밝혀둔다.
    """
    if confidence >= 0.99 or occurrence_count >= 6:
        return "HIGH"
    if confidence >= 0.85 or occurrence_count >= 3:
        return "MEDIUM"
    return "LOW"


def log_flow_event(time_str, src, dst, proto, prediction, confidence, latency_ms, synthetic, true_label,
                    features_json=None):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO flow_events (ts, time_str, src, dst, proto, prediction, confidence, "
            "latency_ms, synthetic, true_label, features_json) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), time_str, src, dst, proto, prediction, confidence, latency_ms,
             int(synthetic), true_label, features_json),
        )


def upsert_alert(attacker_ip, confidence):
    """같은 IP의 alert가 이미 있으면 발생횟수·심각도 갱신(Triage), 없으면 새로 생성"""
    confidence = float(confidence)  # numpy 타입 방어적 캐스팅 (SQLite bytes 직렬화 오류 방지)
    now = time.time()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM alerts WHERE attacker_ip=? AND status='pending'", (attacker_ip,)
        ).fetchone()
        if row:
            new_count = row["occurrence_count"] + 1
            new_conf = max(row["max_confidence"], confidence)
            severity = compute_severity(new_conf, new_count)
            conn.execute(
                "UPDATE alerts SET last_seen=?, occurrence_count=?, max_confidence=?, severity=? WHERE id=?",
                (now, new_count, new_conf, severity, row["id"]),
            )
            return row["id"], new_count, severity
        else:
            severity = compute_severity(confidence, 1)
            cur = conn.execute(
                "INSERT INTO alerts (attacker_ip, first_seen, last_seen, occurrence_count, "
                "max_confidence, severity, status) VALUES (?,?,?,1,?,?, 'pending')",
                (attacker_ip, now, now, confidence, severity),
            )
            return cur.lastrowid, 1, severity


def set_alert_status(attacker_ip, status):
    with get_conn() as conn:
        conn.execute(
            "UPDATE alerts SET status=? WHERE attacker_ip=? AND status='pending'",
            (status, attacker_ip),
        )


def get_pending_alerts():
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM alerts WHERE status='pending' ORDER BY "
            "CASE severity WHEN 'HIGH' THEN 0 WHEN 'MEDIUM' THEN 1 ELSE 2 END, last_seen DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def log_action(ip, action_type, operator, verified, verify_detail=""):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO actions (ts, time_str, ip, action_type, operator, verified, verify_detail) "
            "VALUES (?,?,?,?,?,?,?)",
            (time.time(), time.strftime("%H:%M:%S"), ip, action_type, operator,
             int(verified), verify_detail),
        )


def get_forensics_summary():
    with get_conn() as conn:
        total_events = conn.execute(
            "SELECT COUNT(*) c FROM flow_events WHERE synthetic=0"
        ).fetchone()["c"]
        total_attacks = conn.execute(
            "SELECT COUNT(*) c FROM flow_events WHERE prediction='attack' AND synthetic=0"
        ).fetchone()["c"]
        test_events = conn.execute(
            "SELECT COUNT(*) c FROM flow_events WHERE synthetic=1"
        ).fetchone()["c"]
        top_offenders = conn.execute(
            "SELECT attacker_ip, occurrence_count, severity, status, "
            "datetime(first_seen,'unixepoch','localtime') as first_seen_str, "
            "datetime(last_seen,'unixepoch','localtime') as last_seen_str "
            "FROM alerts ORDER BY occurrence_count DESC LIMIT 20"
        ).fetchall()
        recent_actions = conn.execute(
            "SELECT * FROM actions ORDER BY ts DESC LIMIT 30"
        ).fetchall()
        return {
            "total_events": total_events,
            "total_attacks": total_attacks,
            "test_events": test_events,
            "top_offenders": [dict(r) for r in top_offenders],
            "recent_actions": [dict(r) for r in recent_actions],
        }


init_db()

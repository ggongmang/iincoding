"""
실시간 AI 기반 IDS 웹 서버.
scapy로 실제 네트워크 트래픽을 캡처 -> flow 단위로 집계 -> RFE k=20 feature 계산
-> XGBoost로 실시간 분류 -> 웹 대시보드에 표시.

실행 (관리자 권한 cmd 권장):
    python capture_server.py
브라우저에서 http://localhost:5000 접속
"""
import json
import os
import random
import sys
import threading
import time
from collections import deque

import pandas as pd
from flask import Flask, jsonify, render_template
from scapy.all import sniff, IP, TCP, UDP
from xgboost import XGBClassifier

from flow_engine import FlowManager
from firewall_guard import FirewallGuard
import db


def resource_path(relative_path):
    """일반 python 실행과 PyInstaller onefile exe 실행 모두에서 올바른 리소스 경로를 반환.
    onefile exe는 실행 시 번들된 파일을 sys._MEIPASS 임시폴더에 풀어놓으므로, 그 경로를 우선 사용."""
    base_path = getattr(sys, "_MEIPASS", os.path.abspath("."))
    return os.path.join(base_path, relative_path)

IFACE = ["Wi-Fi", "Loopback Pseudo-Interface 1"]  # 본인 환경의 실제 인터페이스 이름으로 변경 (get_windows_if_list()로 확인)
# localhost(127.0.0.1) 트래픽은 Wi-Fi가 아닌 Loopback 인터페이스를 지나가므로 함께 캡처
MODEL_KEY = "RFE_k20"  # 대시보드 연구에서 Pareto 추천된 설정

# ---------------------------------------------------------------------------
# 모델 로드
# ---------------------------------------------------------------------------
with open(resource_path("models/metadata.json"), encoding="utf-8") as f:
    metadata = json.load(f)

model_info = metadata[MODEL_KEY]
FEATURE_ORDER = model_info["features"]  # 학습 시 사용한 feature 순서 (반드시 동일해야 함)

model = XGBClassifier()
model.load_model(resource_path(model_info["file"]))

# ---------------------------------------------------------------------------
# 상태 저장 (스레드 간 공유 - 최근 결과 200개만 유지)
# ---------------------------------------------------------------------------
results_lock = threading.Lock()
recent_results = deque(maxlen=200)
stats = {"total_flows": 0, "benign": 0, "attack": 0, "packets_seen": 0}

# ---------------------------------------------------------------------------
# 대응(Response) 시스템: 기본값은 수동 승인 모드 (안전). 자동차단은 명시적으로 켜야 함.
# ---------------------------------------------------------------------------
guard = FirewallGuard()
AUTO_BLOCK_THRESHOLD = 0.99
AUTO_BLOCK_MIN_OCCURRENCE = 2
# 근거: RFE_k20 모델을 전체 test set(45,000개, 공격 15,000/정상 30,000)에 적용해 확인한 결과,
# confidence >= 0.99 지점에서 precision=1.0(오탐 0건), recall=0.984를 달성함.
# (참고: 기존에 쓰던 0.9는 같은 test set에서 오탐 8건이 발생하는 지점이었음)
#
# 단, confidence만으로 자동차단하지는 않는다. scanme.nmap.org 실증 테스트에서
# 실제 공격(포트스캔)을 confidence 100%로 "정상"이라 오판한 사례를 발견했다 —
# 즉 이 모델의 confidence는 특정 상황에서 근거 없이 극단적일 수 있다는 것을
# 실제로 확인했다. 따라서 confidence 하나만을 자동화된 조치의 근거로 삼는 것은
# 위험하다고 판단하여, 같은 IP가 최소 2회 이상 반복 탐지된 경우에만 자동차단이
# 작동하도록 설계했다(단발성 오판에 의한 자동차단을 방지).
response_state = {"auto_mode": False}


def on_flow_complete(flow_key, features, synthetic=False, true_label=None):
    src_ip, src_port, dst_ip, dst_port, proto = flow_key

    # 학습 때와 동일한 순서로 feature 벡터 구성
    x = [[features[name] for name in FEATURE_ORDER]]

    t0 = time.perf_counter()
    pred = model.predict(x)[0]
    proba = model.predict_proba(x)[0][1]  # 공격일 확률
    latency_ms = (time.perf_counter() - t0) * 1000

    attacker_ip = guard.pick_attacker_ip(src_ip, dst_ip)

    result = {
        "time": time.strftime("%H:%M:%S"),
        "src": f"{src_ip}:{src_port}",
        "dst": f"{dst_ip}:{dst_port}",
        "proto": proto,
        "prediction": "attack" if pred == 1 else "benign",
        "confidence": round(float(proba), 4),
        "latency_ms": round(latency_ms, 4),
        "packet_count": features.get("Total Fwd Packets", 0),
        "synthetic": synthetic,
        "true_label": true_label,
        "attacker_ip": attacker_ip,
        "blockable": attacker_ip is not None and not guard.is_protected(attacker_ip),
    }

    with results_lock:
        recent_results.appendleft(result)
        stats["total_flows"] += 1
        if pred == 1:
            stats["attack"] += 1
        else:
            stats["benign"] += 1

    # ⑫ 로그 영구 저장: 모든 flow를 DB에 기록 (사후 분석용)
    # feature 값 자체도 JSON으로 함께 저장 -> 오탐/미탐 사례를 학습 데이터와 직접 비교 가능하게
    db.log_flow_event(
        result["time"], result["src"], result["dst"], proto,
        result["prediction"], result["confidence"], result["latency_ms"],
        synthetic, true_label,
        features_json=json.dumps({k: float(v) for k, v in features.items()}),
    )

    # ⑤⑥⑦ 위험도 평가 + Alert 생성 + Triage(반복 공격자 심각도 상향)
    if pred == 1 and result["blockable"]:
        alert_id, occurrence_count, severity = db.upsert_alert(attacker_ip, float(proba))

        if (response_state["auto_mode"] and proba >= AUTO_BLOCK_THRESHOLD
                and occurrence_count >= AUTO_BLOCK_MIN_OCCURRENCE):
            block_result = guard.block(attacker_ip, reason=f"자동차단 (confidence={proba:.2f})")
            if block_result.get("ok"):
                verified, detail = guard.verify_block(attacker_ip)
                db.log_action(attacker_ip, "auto_block", "auto", verified, detail)
                db.set_alert_status(attacker_ip, "blocked")


# ---------------------------------------------------------------------------
# 테스트 주입용: CICIDS2017 test set의 실제 공격/정상 샘플 (파이프라인 검증용)
# ---------------------------------------------------------------------------
try:
    _stream_df = pd.read_csv(resource_path("stream_buffer.csv"))
    _attack_rows = _stream_df[_stream_df["true_label"] == 1]
    _benign_rows = _stream_df[_stream_df["true_label"] == 0]
except FileNotFoundError:
    _stream_df = None
    _attack_rows = None
    _benign_rows = None


def inject_test_sample(label):
    """label: 1=공격 샘플, 0=정상 샘플. 실제 CICIDS2017 test set에서 하나 뽑아 파이프라인에 직접 주입.

    공격 샘플(label=1)의 경우, IANA가 문서화/테스트 전용으로 예약해 실제 인터넷에는
    절대 라우팅되지 않는 203.0.113.0/24(RFC 5737, TEST-NET-3) 대역의 가짜 IP를 공격자로 사용해,
    실제 방화벽 차단까지 안전하게 end-to-end로 검증할 수 있게 한다."""
    pool = _attack_rows if label == 1 else _benign_rows
    if pool is None or len(pool) == 0:
        return None
    row = pool.sample(1).iloc[0]
    features = {name: row[name] for name in FEATURE_ORDER}

    if label == 1:
        fake_attacker_ip = f"203.0.113.{random.randint(1, 254)}"
        my_ip = guard.own_ip or "0.0.0.0"
        fake_key = (fake_attacker_ip, random.randint(1024, 65000), my_ip, 443, "TCP-TEST")
    else:
        fake_key = ("[TEST-INJECT]", 0, "[TEST-INJECT]", 0, "SYNTHETIC")

    on_flow_complete(fake_key, features, synthetic=True, true_label=int(row["true_label"]))
    return True


flow_manager = FlowManager(on_flow_complete)


# ---------------------------------------------------------------------------
# 패킷 캡처 콜백
# ---------------------------------------------------------------------------
def handle_packet(pkt):
    try:
        _handle_packet_inner(pkt)
    except Exception as e:
        # 패킷 하나 처리 중 예외가 나도 캡처 스레드 전체가 죽지 않도록 방어.
        # scapy의 sniff()는 콜백에서 예외가 나면 캡처 루프 자체가 조용히 중단될 수 있어서,
        # 반드시 여기서 잡아야 한다. 콘솔에 원인을 출력해 진단 가능하게 함.
        import traceback
        print(f"[handle_packet 오류] {e}")
        traceback.print_exc()


def _handle_packet_inner(pkt):
    if IP not in pkt:
        return

    ts = time.time()
    src_ip, dst_ip = pkt[IP].src, pkt[IP].dst

    if TCP in pkt:
        proto = "TCP"
        sport, dport = pkt[TCP].sport, pkt[TCP].dport
        flags = str(pkt[TCP].flags)
        win = int(pkt[TCP].window)
        header_len = pkt[TCP].dataofs * 4 if pkt[TCP].dataofs else 20
    elif UDP in pkt:
        proto = "UDP"
        sport, dport = pkt[UDP].sport, pkt[UDP].dport
        flags = ""
        win = None
        header_len = 8
    else:
        return

    length = len(pkt)

    with results_lock:
        stats["packets_seen"] += 1

    flow_manager.process_packet(src_ip, dst_ip, sport, dport, proto, ts, length, header_len, flags, win)


def capture_thread():
    print(f"[캡처 시작] 인터페이스: {IFACE}")
    while True:
        try:
            sniff(iface=IFACE, prn=handle_packet, store=False)
            print("[경고] sniff()가 예기치 않게 종료됨. 3초 후 재시작합니다.")
        except Exception as e:
            import traceback
            print(f"[캡처 스레드 오류] {e}")
            traceback.print_exc()
            print("3초 후 캡처를 재시작합니다.")
        time.sleep(3)


def expiry_thread():
    """트래픽이 없어도 주기적으로 flow 만료 체크 (1초마다)"""
    while True:
        time.sleep(1.0)
        try:
            flow_manager.expire_flows(time.time())
        except Exception as e:
            import traceback
            print(f"[expiry_thread 오류] {e}")
            traceback.print_exc()


# ---------------------------------------------------------------------------
# Flask 앱
# ---------------------------------------------------------------------------
app = Flask(__name__, template_folder=resource_path("templates"), static_folder=resource_path("static"))


@app.route("/")
def index():
    return render_template("home.html", active="home")


@app.route("/research")
def research():
    return render_template("research.html", active="research")


@app.route("/detect")
def detect():
    return render_template("detect.html", active="detect", model_key=MODEL_KEY,
                            n_features=len(FEATURE_ORDER), feature_order=FEATURE_ORDER)


@app.route("/respond")
def respond():
    return render_template("respond.html", active="respond")


@app.route("/forensics")
def forensics():
    return render_template("forensics.html", active="forensics")


@app.route("/api/results")
def api_results():
    with results_lock:
        return jsonify({
            "results": list(recent_results)[:50],
            "stats": dict(stats),
        })


@app.route("/api/inject/<int:label>")
def api_inject(label):
    """label=1: 실제 공격 샘플 주입 / label=0: 실제 정상 샘플 주입 (CICIDS2017 test set에서)"""
    ok = inject_test_sample(label)
    return jsonify({"ok": bool(ok)})


@app.route("/api/response_state")
def api_response_state():
    return jsonify({
        "auto_mode": response_state["auto_mode"],
        "pending": db.get_pending_alerts(),
        "blocked": guard.list_blocked(),
        "own_ip": guard.own_ip,
        "gateway_ip": guard.gateway_ip,
    })


@app.route("/api/toggle_auto/<int:on>")
def api_toggle_auto(on):
    response_state["auto_mode"] = bool(on)
    return jsonify({"ok": True, "auto_mode": response_state["auto_mode"]})


@app.route("/api/block/<ip>")
def api_block(ip):
    result = guard.block(ip, reason="수동 승인 차단")
    if result.get("ok"):
        verified, detail = guard.verify_block(ip)  # ⑪ 대응결과 확인
        db.log_action(ip, "block", "manual", verified, detail)
        db.set_alert_status(ip, "blocked")
        result["verified"] = verified
        result["verify_detail"] = detail
    return jsonify(result)


@app.route("/api/unblock/<ip>")
def api_unblock(ip):
    result = guard.unblock(ip)
    db.log_action(ip, "unblock", "manual", True, "수동 해제")
    db.set_alert_status(ip, "unblocked")
    return jsonify(result)


@app.route("/api/dismiss/<ip>")
def api_dismiss(ip):
    """대기 목록에서 무시(차단 안 함)하고 제거"""
    db.set_alert_status(ip, "dismissed")
    db.log_action(ip, "dismiss", "manual", True, "관리자가 무시함")
    return jsonify({"ok": True})


@app.route("/api/forensics")
def api_forensics():
    return jsonify(db.get_forensics_summary())


def _ensure_admin():
    """관리자 권한이 아니면 UAC 승격 요청 후 재실행. exe로 패키징했을 때 더블클릭만으로
    "관리자 권한으로 실행"을 누른 것과 동일한 효과를 내기 위함.

    ShellExecuteW의 반환값을 반드시 확인한다 (32 이하면 실패 - 예: 사용자가 UAC 팝업에서
    "아니오"를 누른 경우). 실패해도 조용히 죽지 않고, 화면에 메시지를 남기고 그대로 진행한다
    (관리자 권한 없이는 방화벽 차단이 안 될 뿐, 캡처/탐지 자체는 일부 기능이 될 수도 있으므로)."""
    import sys
    import ctypes

    if sys.platform != "win32":
        return
    try:
        is_admin = ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        is_admin = False

    if not is_admin:
        params = " ".join(f'"{a}"' for a in sys.argv[1:])
        try:
            result = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
            # ShellExecuteW는 32보다 큰 값을 반환해야 성공. 32 이하는 전부 실패(사용자 거부 포함).
            if result > 32:
                sys.exit(0)  # 승격된 새 프로세스가 뜨는 중이므로, 지금 프로세스는 정상 종료
            else:
                print("=" * 60)
                print("[경고] 관리자 권한 승격에 실패했습니다 (UAC 팝업에서 거부했거나 오류 발생).")
                print("방화벽 자동차단 기능은 작동하지 않을 수 있습니다.")
                print("관리자 권한으로 다시 실행하려면, 이 프로그램을 마우스 우클릭 후")
                print("'관리자 권한으로 실행'을 선택하세요.")
                print("=" * 60)
                print("그래도 나머지 기능(탐지, 대시보드)은 계속 실행합니다...")
        except Exception as e:
            print(f"[경고] 관리자 권한 승격 중 오류 발생: {e}")
            print("권한 없이 계속 실행합니다 (방화벽 차단 기능 제한될 수 있음).")


def _open_browser_delayed():
    import webbrowser
    time.sleep(1.5)  # Flask 서버가 완전히 뜰 때까지 잠깐 대기
    webbrowser.open("http://localhost:5000")


if __name__ == "__main__":
    _ensure_admin()  # 승격 성공 시 여기서 sys.exit(0)으로 빠져나감 (아래 try/finally 안 거침)
    try:
        threading.Thread(target=capture_thread, daemon=True).start()
        threading.Thread(target=expiry_thread, daemon=True).start()
        threading.Thread(target=_open_browser_delayed, daemon=True).start()
        app.run(debug=False, port=5000)
    except Exception as e:
        import traceback
        print("\n" + "=" * 60)
        print("[오류] 프로그램 실행 중 예외가 발생해 종료됩니다.")
        print(f"오류 내용: {e}")
        print("=" * 60)
        traceback.print_exc()
        print("\n(참고: 포트 5000이 이미 다른 프로그램에서 사용 중이거나,")
        print(" Npcap이 설치되어 있지 않으면 이런 오류가 날 수 있습니다.)")
    finally:
        # 더블클릭으로 실행한 경우, 이 줄이 없으면 콘솔 창이 순식간에 닫혀버려서
        # 위의 에러 메시지를 읽을 새도 없이 프로그램이 사라진다. 반드시 사용자 입력을 기다린다.
        input("\n종료하려면 Enter 키를 누르세요...")

"""
Windows 방화벽(netsh advfirewall)을 이용한 자동 IP 차단.
안전장치:
  - 게이트웨이 IP, 내 컴퓨터 IP, 루프백, 멀티캐스트/브로드캐스트는 절대 차단 안 함
  - whitelist.json에 등록된 IP도 차단 안 함
  - 모든 차단은 blocked_ips.json에 기록되어 즉시 조회/해제 가능
"""
import json
import os
import re
import socket
import subprocess

# db.py와 동일한 이유로 LOCALAPPDATA에 저장 (OneDrive 동기화/exe 번들 경로 문제 회피)
_local_appdata = os.environ.get("LOCALAPPDATA")
if _local_appdata:
    _state_dir = os.path.join(_local_appdata, "ai_ids_project")
    os.makedirs(_state_dir, exist_ok=True)
    STATE_FILE = os.path.join(_state_dir, "blocked_ips.json")
    WHITELIST_FILE = os.path.join(_state_dir, "whitelist.json")
else:
    STATE_FILE = "blocked_ips.json"
    WHITELIST_FILE = "whitelist.json"
RULE_PREFIX = "IDS_AUTOBLOCK_"


def get_own_ip():
    """이 컴퓨터가 외부와 통신할 때 쓰는 실제 IP (인터넷에 나가지 않고 로컬에서 알아냄)"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None


def get_gateway_ip():
    """기본 게이트웨이 IP를 ipconfig 출력에서 파싱 (한글/영문 Windows 모두 대응)"""
    try:
        output = subprocess.check_output("ipconfig", shell=True, encoding="cp949", errors="ignore")
        for line in output.splitlines():
            if ("Default Gateway" in line or "기본 게이트웨이" in line) and ":" in line:
                candidate = line.split(":", 1)[1].strip()
                if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", candidate):
                    return candidate
    except Exception:
        pass
    return None


def _load_json(path, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def _save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


class FirewallGuard:
    def __init__(self):
        self.own_ip = get_own_ip()
        self.gateway_ip = get_gateway_ip()
        self.manual_whitelist = set(_load_json(WHITELIST_FILE, []))
        self.blocked = _load_json(STATE_FILE, {})  # {ip: {"reason":..., "time":...}}
        print(f"[FirewallGuard] 내 IP: {self.own_ip}, 게이트웨이: {self.gateway_ip}")
        print(f"[FirewallGuard] 화이트리스트: {self.manual_whitelist}")

    def is_protected(self, ip):
        """이 IP는 절대 차단하면 안 되는가?"""
        if ip is None:
            return True
        if ip == self.own_ip or ip == self.gateway_ip:
            return True
        if ip in self.manual_whitelist:
            return True
        if ip.startswith("127.") or ip == "255.255.255.255":
            return True
        first_octet = int(ip.split(".")[0]) if ip.split(".")[0].isdigit() else 0
        if 224 <= first_octet <= 239:  # 멀티캐스트 대역
            return True
        return False

    def pick_attacker_ip(self, src_ip, dst_ip):
        """flow의 두 endpoint 중 '내가 아닌 쪽'을 공격자로 간주. 판단 불가 시 None."""
        if src_ip == self.own_ip:
            return dst_ip
        if dst_ip == self.own_ip:
            return src_ip
        return None  # 둘 다 내 IP가 아니거나 own_ip 탐지 실패 -> 안전하게 차단 안 함

    def block(self, ip, reason="AI IDS 자동 탐지"):
        if self.is_protected(ip):
            return {"ok": False, "error": "보호 대상 IP (게이트웨이/자기자신/화이트리스트)"}
        if ip in self.blocked:
            return {"ok": True, "already": True}

        rule_name = f"{RULE_PREFIX}{ip}"
        try:
            for direction in ("in", "out"):
                result = subprocess.run(
                    ["netsh", "advfirewall", "firewall", "add", "rule",
                     f"name={rule_name}_{direction}", f"dir={direction}",
                     "action=block", f"remoteip={ip}"],
                    capture_output=True, text=True, encoding="cp949", errors="ignore",
                )
                if result.returncode != 0:
                    detail = (result.stdout + result.stderr).strip()
                    return {"ok": False, "error": f"netsh 실패 (관리자 권한 확인 필요): {detail}"}
        except FileNotFoundError:
            return {"ok": False, "error": "netsh를 찾을 수 없음 (Windows 환경에서만 동작)"}

        import time
        self.blocked[ip] = {"reason": reason, "time": time.strftime("%Y-%m-%d %H:%M:%S")}
        _save_json(STATE_FILE, self.blocked)
        return {"ok": True}

    def verify_block(self, ip):
        """실제로 방화벽 규칙이 걸렸는지 재조회로 확인 (⑪ 대응결과 확인)"""
        rule_name = f"{RULE_PREFIX}{ip}_in"
        try:
            result = subprocess.run(
                ["netsh", "advfirewall", "firewall", "show", "rule", f"name={rule_name}"],
                capture_output=True, text=True, encoding="cp949", errors="ignore",
            )
            output = result.stdout
            if rule_name in output and ("Enabled" in output or "사용" in output):
                return True, "규칙이 실제로 등록되어 있음 확인"
            return False, f"규칙을 찾을 수 없음: {output[:200]}"
        except FileNotFoundError:
            return False, "netsh 없음 (Windows 환경 아님)"

    def unblock(self, ip):
        rule_name = f"{RULE_PREFIX}{ip}"
        try:
            for direction in ("in", "out"):
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule",
                     f"name={rule_name}_{direction}"],
                    check=False, capture_output=True,
                )
        except FileNotFoundError:
            pass
        self.blocked.pop(ip, None)
        _save_json(STATE_FILE, self.blocked)
        return {"ok": True}

    def list_blocked(self):
        return self.blocked

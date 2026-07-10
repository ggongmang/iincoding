"""
Flow 단위 feature 집계 엔진.
CICFlowMeter의 80개 feature 중, 우리 RFE 실험이 선택한 20개만 실시간 계산.

핵심 개념:
- Flow key = (src_ip, dst_ip, src_port, dst_port, protocol) - 5-tuple
  단, 양방향 패킷을 같은 flow로 묶기 위해 처음 본 방향을 forward로 고정
- Active/Idle: 연속 패킷 간격(IAT)이 ACTIVE_TIMEOUT(초) 이상 벌어지면
  하나의 "활동 구간(active burst)"이 끝나고 "휴지 구간(idle)"이 시작된 것으로 간주
- Flow 종료 판정: 마지막 패킷 이후 FLOW_TIMEOUT(초) 동안 새 패킷이 없으면 flow를 종료(finalize)하고
  feature를 계산해 모델에 넣음
"""
import threading

import numpy as np

ACTIVE_TIMEOUT = 1.0   # 이 이상 벌어지면 active burst 종료 (초)
FLOW_TIMEOUT = 5.0     # 이 이상 새 패킷이 없으면 flow 자체를 종료 (초, 실시간 데모용으로 짧게 설정)


class Flow:
    """하나의 flow(5-tuple)에 속한 패킷들을 누적하고 feature를 계산."""

    def __init__(self, key, first_pkt_time, is_tcp):
        self.key = key
        self.start_time = first_pkt_time
        self.last_time = first_pkt_time
        self.is_tcp = is_tcp

        # 방향별 패킷 정보 저장: (timestamp, length, header_len, flags, win)
        self.fwd_pkts = []
        self.bwd_pkts = []

        self.fin_count = 0
        self.init_win_fwd = None
        self.init_win_bwd = None

    def add_packet(self, direction, ts, length, header_len, flags, win):
        self.last_time = max(self.last_time, ts)
        record = (ts, length, header_len, flags)
        if direction == "fwd":
            self.fwd_pkts.append(record)
            if self.init_win_fwd is None and win is not None:
                self.init_win_fwd = win
        else:
            self.bwd_pkts.append(record)
            if self.init_win_bwd is None and win is not None:
                self.init_win_bwd = win

        if flags and "F" in flags:  # FIN flag
            self.fin_count += 1

    # ---- 통계 헬퍼 ----
    @staticmethod
    def _iat(timestamps):
        """연속된 타임스탬프 간 간격(IAT) 리스트"""
        ts = sorted(timestamps)
        return [ts[i+1] - ts[i] for i in range(len(ts) - 1)]

    @staticmethod
    def _active_idle_stats(all_timestamps):
        """전체(양방향) 타임스탬프를 시간순 정렬 후 ACTIVE_TIMEOUT 기준으로
        active burst / idle gap을 나누어 (active_durations, idle_durations) 반환"""
        ts = sorted(all_timestamps)
        if len(ts) < 2:
            return [0.0], []

        active_durations = []
        idle_durations = []
        burst_start = ts[0]
        prev = ts[0]

        for t in ts[1:]:
            gap = t - prev
            if gap >= ACTIVE_TIMEOUT:
                active_durations.append(prev - burst_start)
                idle_durations.append(gap)
                burst_start = t
            prev = t
        active_durations.append(prev - burst_start)

        return active_durations, idle_durations

    def compute_features(self):
        """RFE k=20이 선택한 20개 feature를 계산해 dict로 반환 (학습 시 feature 순서와 이름 일치)"""
        flow_duration = max(self.last_time - self.start_time, 1e-6)

        fwd_lengths = [p[1] for p in self.fwd_pkts]
        bwd_lengths = [p[1] for p in self.bwd_pkts]
        all_lengths = fwd_lengths + bwd_lengths

        fwd_ts = [p[0] for p in self.fwd_pkts]
        bwd_ts = [p[0] for p in self.bwd_pkts]
        all_ts = fwd_ts + bwd_ts

        fwd_iat = self._iat(fwd_ts)
        bwd_iat = self._iat(bwd_ts)

        active_durs, idle_durs = self._active_idle_stats(all_ts)

        fwd_header_total = sum(p[2] for p in self.fwd_pkts)
        bwd_header_total = sum(p[2] for p in self.bwd_pkts)

        all_flags = [p[3] for p in self.fwd_pkts] + [p[3] for p in self.bwd_pkts]
        psh_count = sum(1 for f in all_flags if f and "P" in f)
        urg_count = sum(1 for f in all_flags if f and "U" in f)
        ack_count = sum(1 for f in all_flags if f and "A" in f)

        total_bytes = sum(all_lengths)

        feat = {
            "Total Fwd Packets": len(self.fwd_pkts),
            "Bwd Packet Length Std": np.std(bwd_lengths) if len(bwd_lengths) > 1 else 0.0,
            "Fwd IAT Mean": np.mean(fwd_iat) if fwd_iat else 0.0,
            "Fwd IAT Total": sum(fwd_iat) if fwd_iat else 0.0,
            "Average Packet Size": np.mean(all_lengths) if all_lengths else 0.0,
            "FIN Flag Count": self.fin_count,
            "Bwd Packets/s": len(self.bwd_pkts) / flow_duration,
            "Bwd Header Length": bwd_header_total,
            "Active Std": np.std(active_durs) if len(active_durs) > 1 else 0.0,
            "Init_Win_bytes_forward": self.init_win_fwd if self.init_win_fwd is not None else -1,
            "Bwd Packet Length Mean": np.mean(bwd_lengths) if bwd_lengths else 0.0,
            "Flow Duration": flow_duration * 1_000_000,  # CICFlowMeter는 마이크로초 단위 사용
            "Idle Max": max(idle_durs) if idle_durs else 0.0,
            "Init_Win_bytes_backward": self.init_win_bwd if self.init_win_bwd is not None else -1,
            "Bwd Packet Length Max": max(bwd_lengths) if bwd_lengths else 0.0,
            "Fwd Header Length": fwd_header_total,
            "Idle Min": min(idle_durs) if idle_durs else 0.0,
            "Bwd IAT Std": np.std(bwd_iat) if len(bwd_iat) > 1 else 0.0,
            "Bwd IAT Mean": np.mean(bwd_iat) if bwd_iat else 0.0,
            "Fwd IAT Max": max(fwd_iat) if fwd_iat else 0.0,
            # PortScan 데이터 추가 후 RFE 랭킹이 바뀌면서 새로 필요해진 feature들
            "Flow Bytes/s": total_bytes / flow_duration,
            "PSH Flag Count": psh_count,
            "URG Flag Count": urg_count,
            "ACK Flag Count": ack_count,
            "Idle Mean": np.mean(idle_durs) if idle_durs else 0.0,
            "Total Length of Bwd Packets": sum(bwd_lengths),
            "Fwd Packets/s": len(self.fwd_pkts) / flow_duration,
            "Fwd Packet Length Std": np.std(fwd_lengths) if len(fwd_lengths) > 1 else 0.0,
        }
        return feat

    def is_expired(self, now):
        return (now - self.last_time) >= FLOW_TIMEOUT


class FlowManager:
    """활성 flow들을 관리하고, 종료된 flow를 감지해서 feature 계산 결과를 콜백으로 전달.

    process_packet()은 패킷 캡처 스레드에서, expire_flows()는 별도의 타이머 스레드(expiry_thread)에서
    동시에 호출될 수 있다. 둘 다 self.flows 딕셔너리를 건드리므로 반드시 락으로 보호해야 한다.
    (실제로 락 없이 운영하다가, 두 스레드가 동시에 같은 flow를 만료 처리하려다
    KeyError로 캡처 스레드 전체가 죽는 경쟁조건 버그가 발생한 적이 있음.)
    """

    def __init__(self, on_flow_complete):
        self.flows = {}  # key -> Flow
        self.on_flow_complete = on_flow_complete
        self.lock = threading.Lock()

    @staticmethod
    def make_key(src_ip, dst_ip, sport, dport, proto):
        """양방향을 같은 flow로 묶기 위해 정렬된 key 생성"""
        if (src_ip, sport) <= (dst_ip, dport):
            return (src_ip, sport, dst_ip, dport, proto)
        else:
            return (dst_ip, dport, src_ip, sport, proto)

    def process_packet(self, src_ip, dst_ip, sport, dport, proto, ts, length, header_len, flags, win):
        key = self.make_key(src_ip, dst_ip, sport, dport, proto)
        # 정방향(forward) 판정: key의 첫 IP,port와 현재 패킷의 src가 같으면 fwd
        direction = "fwd" if (src_ip, sport) == (key[0], key[1]) else "bwd"

        with self.lock:
            if key not in self.flows:
                self.flows[key] = Flow(key, ts, is_tcp=(proto == "TCP"))
            self.flows[key].add_packet(direction, ts, length, header_len, flags, win)

        self._expire_flows(ts)

    def expire_flows(self, now):
        """패킷 유입 여부와 무관하게 외부(타이머 스레드)에서 주기적으로 호출해 flow 만료를 체크"""
        self._expire_flows(now)

    def _expire_flows(self, now):
        to_process = []
        with self.lock:
            expired_keys = [k for k, f in self.flows.items() if f.is_expired(now)]
            for k in expired_keys:
                flow = self.flows.pop(k, None)  # pop(k, None): 다른 스레드가 먼저 지웠어도 안전
                if flow is not None:
                    to_process.append(flow)
        # 콜백(모델 추론 + DB 기록)은 락 밖에서 실행 -> 캡처 스레드가 오래 블로킹되지 않게
        for flow in to_process:
            features = flow.compute_features()
            self.on_flow_complete(flow.key, features)

    def flush_all(self, now):
        """프로그램 종료 시 남은 flow들을 강제로 finalize"""
        with self.lock:
            flows_to_process = list(self.flows.values())
            self.flows.clear()
        for flow in flows_to_process:
            features = flow.compute_features()
            self.on_flow_complete(flow.key, features)

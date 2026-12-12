import time
import numpy as np
import pandas as pd
import joblib
from packet_schema import ParsedPacket

FEATURE_COLS = [
    'flow_duration',
    'total_fwd_packets',
    'total_bwd_packets',
    'fwd_pkt_len_mean',
    'bwd_pkt_len_mean',
    'flow_bytes_per_sec',
    'flow_pkts_per_sec',
    'flow_iat_mean',
    'flow_iat_std'
]

class Flow:
    def __init__(self, start_time: float, src_ip: str, dst_ip: str, dst_port: int):
        self.start_time = start_time
        self.last_seen = start_time
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.dst_port = dst_port

        self.fwd_packets = 0
        self.bwd_packets = 0
        self.fwd_lengths = []
        self.bwd_lengths = []
        self.arrival_times = []
        self.fin_count = 0

    def add_packet(self, pkt: ParsedPacket, is_forward: bool):
        self.last_seen = pkt.timestamp
        self.arrival_times.append(pkt.timestamp)
        payload_len = len(pkt.payload)

        if is_forward:
            self.fwd_packets += 1
            self.fwd_lengths.append(payload_len)
        else:
            self.bwd_packets += 1
            self.bwd_lengths.append(payload_len)

        if pkt.tcp_flags.get("FIN", False):
            self.fin_count += 1

    def to_feature_df(self) -> pd.DataFrame:
        # Flow duration in microseconds
        duration = max((self.last_seen - self.start_time) * 1e6, 1.0)
        total_packets = self.fwd_packets + self.bwd_packets
        total_bytes = sum(self.fwd_lengths) + sum(self.bwd_lengths)

        fwd_mean = float(np.mean(self.fwd_lengths)) if self.fwd_lengths else 0.0
        bwd_mean = float(np.mean(self.bwd_lengths)) if self.bwd_lengths else 0.0

        if len(self.arrival_times) > 1:
            iats = np.diff(self.arrival_times) * 1e6
            iat_mean = float(np.mean(iats))
            iat_std = float(np.std(iats))
        else:
            iat_mean = 0.0
            iat_std = 0.0

        row = {
            'flow_duration': duration,
            'total_fwd_packets': self.fwd_packets,
            'total_bwd_packets': self.bwd_packets,
            'fwd_pkt_len_mean': fwd_mean,
            'bwd_pkt_len_mean': bwd_mean,
            'flow_bytes_per_sec': total_bytes / (duration / 1e6),
            'flow_pkts_per_sec': total_packets / (duration / 1e6),
            'flow_iat_mean': iat_mean,
            'flow_iat_std': iat_std
        }
        return pd.DataFrame([row], columns=FEATURE_COLS)


class MLFlowEngine:
    def __init__(self, model_path="ids_xgboost_model.pkl", scaler_path="ids_scaler.pkl", enforcer=None, alert_queue=None):
        self.model = joblib.load(model_path)
        self.scaler = joblib.load(scaler_path)
        self.enforcer = enforcer
        self.alert_queue = alert_queue

        self.active_flows = {}
        self.flow_timeout = 5.0
        self.eval_packet_limit = 200
        self._last_sweep = 0.0

    def _get_flow_key(self, pkt: ParsedPacket):
        ip_pair = tuple(sorted([pkt.src_ip, pkt.dst_ip]))
        port_pair = tuple(sorted([pkt.src_port or 0, pkt.dst_port or 0]))
        return (ip_pair, port_pair, pkt.protocol)

    def process_packet(self, pkt: ParsedPacket):
        # Score flows that went quiet (e.g. half-open connections)
        if pkt.timestamp - self._last_sweep >= 1.0:
            self._last_sweep = pkt.timestamp
            idle = [k for k, f in self.active_flows.items()
                    if pkt.timestamp - f.last_seen > self.flow_timeout]
            for k in idle:
                self.evaluate_and_flush(k)

        key = self._get_flow_key(pkt)

        if key not in self.active_flows:
            # A flow starts with the client's SYN, so late ACKs don't open new ones
            if not (pkt.tcp_flags.get("SYN") and not pkt.tcp_flags.get("ACK")):
                return
            self.active_flows[key] = Flow(pkt.timestamp, pkt.src_ip, pkt.dst_ip, pkt.dst_port or 0)

        flow = self.active_flows[key]
        # "Forward" means sent by whoever opened the connection, as in the dataset
        flow.add_packet(pkt, pkt.src_ip == flow.src_ip)

        total_packets = flow.fwd_packets + flow.bwd_packets
        is_teardown = flow.fin_count >= 2 or pkt.tcp_flags.get("RST", False)

        if total_packets >= self.eval_packet_limit or is_teardown:
            self.evaluate_and_flush(key)

    def evaluate_and_flush(self, key):
        flow = self.active_flows.pop(key, None)
        if not flow:
            return

        df_vec = flow.to_feature_df()
        scaled_vec = self.scaler.transform(df_vec)
        prediction = self.model.predict(scaled_vec)[0]
        prob = self.model.predict_proba(scaled_vec)[0]

        print(f"[*] Flow Evaluated: Prediction={prediction} (Benign: {prob[0]:.2f}, Attack: {prob[1]:.2f})")

        if prediction == 1:
            print(f"[ML-ALERT] attack-like flow {flow.src_ip} -> {flow.dst_ip}:{flow.dst_port}")
            if self.enforcer and hasattr(self.enforcer, "blacklist_ip"):
                self.enforcer.blacklist_ip(flow.src_ip, timeout=3600)

            if self.alert_queue:
                self.alert_queue.put({
                    "timestamp": time.time(),
                    "source_ip": flow.src_ip,
                    "destination_ip": flow.dst_ip,
                    "threat_type": "DDoS / Volumetric Anomaly",
                    "confidence": f"{prob[1]*100:.1f}%",
                    "engine": "XGBoost Classifier",
                    "action_taken": "BLACKLISTED_IPSET"
                })
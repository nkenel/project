import time
import queue
import pandas as pd
from packet_schema import ParsedPacket
from ml_engine import MLFlowEngine, FEATURE_COLS

class MockEnforcer:
    def blacklist_ip(self, ip: str, timeout: int = 3600):
        print(f"\n[!] >>> ENFORCER ACTION: Kernel blacklist added for {ip} (timeout={timeout}s) <<<")

def run_test():
    alert_q = queue.Queue()
    enforcer = MockEnforcer()

    print("[*] Initializing MLFlowEngine with trained model and scaler...")
    engine = MLFlowEngine(
        model_path="ids_xgboost_model.pkl",
        scaler_path="ids_scaler.pkl",
        enforcer=enforcer,
        alert_queue=alert_q
    )

    # 1. Read ground-truth attack row from dataset
    print("\n--- LOADING ATTACK PROFILE FROM DATASET ---")
    df_raw = pd.read_csv("dataset.csv")
    df_raw.columns = df_raw.columns.str.strip()
    attack_row = df_raw[df_raw['Label'].str.strip() != 'BENIGN'].iloc[0]

    rename_map = {
        'Flow Duration': 'flow_duration',
        'Total Fwd Packets': 'total_fwd_packets',
        'Total Backward Packets': 'total_bwd_packets',
        'Fwd Packet Length Mean': 'fwd_pkt_len_mean',
        'Bwd Packet Length Mean': 'bwd_pkt_len_mean',
        'Flow Bytes/s': 'flow_bytes_per_sec',
        'Flow Packets/s': 'flow_pkts_per_sec',
        'Flow IAT Mean': 'flow_iat_mean',
        'Flow IAT Std': 'flow_iat_std',
        'SYN Flag Count': 'syn_flag_count',
        'RST Flag Count': 'rst_flag_count'
    }

    # Verify direct static classification
    attack_features = pd.DataFrame([{rename_map[k]: attack_row[k] for k in rename_map}])
    scaled_attack = engine.scaler.transform(attack_features)
    pred = engine.model.predict(scaled_attack)[0]
    prob = engine.model.predict_proba(scaled_attack)[0]
    print(f"[+] Static Attack Verification: Pred={pred} (Confidence: {prob[1]*100:.1f}%)")

    # 2. Simulate Live Packets matching the real attack signature
    print("\n--- TEST 2: Live Flow Engine Simulation ---")
    fwd_pkts = int(attack_row['Total Fwd Packets'])
    bwd_pkts = int(attack_row['Total Backward Packets'])
    fwd_len = int(attack_row['Fwd Packet Length Mean'])
    duration_sec = max(float(attack_row['Flow Duration']) / 1e6, 0.001)

    # Temporarily set limit to match the actual flow packet count so it doesn't prematurely slice
    engine.eval_packet_limit = fwd_pkts + bwd_pkts

    base_time = time.time()
    interval = duration_sec / max(fwd_pkts, 1)

    # Stream forward attack packets
    for i in range(fwd_pkts):
        pkt = ParsedPacket(
            timestamp=base_time + (i * interval),
            src_ip="192.168.1.105",
            dst_ip="192.168.1.1",
            src_port=52341,
            dst_port=80,
            protocol="TCP",
            tcp_flags={"SYN": (i == 0), "ACK": True, "FIN": False, "RST": False},
            payload=b"A" * fwd_len
        )
        engine.process_packet(pkt)

    # Check alert queue
    if not alert_q.empty():
        print("\n[+] SUCCESS: Real-Time Flow Successfully Detected & Alerted!")
        alert = alert_q.get()
        for k, v in alert.items():
            print(f"    • {k}: {v}")
    else:
        print("\n[-] Alert not triggered.")

    # 3. Latency benchmark
    print("\n[*] Running inference latency benchmark (100 iterations)...")
    start = time.perf_counter()
    for _ in range(100):
        _ = engine.model.predict(scaled_attack)
    end = time.perf_counter()

    avg_ms = ((end - start) / 100) * 1000
    print(f"[+] Average Inference Latency: {avg_ms:.3f} ms per flow")

if __name__ == "__main__":
    run_test()
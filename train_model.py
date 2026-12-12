import pandas as pd
import numpy as np
import joblib
from xgboost import XGBClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix

# Explicit features we match in the online flow aggregator
FEATURE_COLS = [
    'flow_duration',
    'total_fwd_packets',
    'total_bwd_packets',
    'fwd_pkt_len_mean',
    'bwd_pkt_len_mean',
    'flow_bytes_per_sec',
    'flow_pkts_per_sec',
    'flow_iat_mean',
    'flow_iat_std',
    'syn_flag_count',
    'rst_flag_count'
]

def train_ids_model(csv_path: str = "dataset.csv"):
    print(f"[*] Reading {csv_path}...")
    df = pd.read_csv(csv_path)

    # Strip whitespaces from column headers (crucial for CIC-IDS2017)
    df.columns = df.columns.str.strip()

    # Rename original CIC-IDS headers to standard snake_case
    column_mapping = {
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
    df.rename(columns=column_mapping, inplace=True)

    print("[*] Cleaning infinities and missing values...")
    # Clean division-by-zero infinities in Flow Bytes/s and Flow Packets/s
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(subset=FEATURE_COLS + ['Label'], inplace=True)

    # Binary classification: 0 = BENIGN, 1 = Attack (DDoS)
    print("[*] Encoding labels...")
    y = (df['Label'].str.strip() != 'BENIGN').astype(int)
    X = df[FEATURE_COLS]

    print(f"[*] Class distribution:\n{y.value_counts()}")

    # 80/20 train-test split with stratification
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    # Standardize numerical features
    print("[*] Fitting StandardScaler...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Train XGBoost
    print("[*] Training XGBoost Classifier...")
    clf = XGBClassifier(
        n_estimators=100,
        max_depth=5,
        learning_rate=0.1,
        n_jobs=-1,
        eval_metric='logloss',
        random_state=42
    )
    clf.fit(X_train_scaled, y_train)

    # Validation
    print("\n[*] Evaluating model on test set...")
    y_pred = clf.predict(X_test_scaled)
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=["BENIGN", "ATTACK"]))
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred))

    # Serialize artifacts
    print("\n[*] Saving model artifacts...")
    joblib.dump(clf, "ids_xgboost_model.pkl")
    joblib.dump(scaler, "ids_scaler.pkl")
    print("[+] Saved 'ids_xgboost_model.pkl' and 'ids_scaler.pkl' successfully.")

if __name__ == "__main__":
    train_ids_model("dataset.csv")
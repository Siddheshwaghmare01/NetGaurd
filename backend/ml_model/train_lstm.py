"""
train_lstm.py
─────────────
Training entry-point for the LSTM anomaly detector.

Usage
─────
  # 1. Train on synthetic data (quick bootstrap / smoke-test):
  python backend/ml_model/train_lstm.py

  # 2. Train on a labeled CSV:
  python backend/ml_model/train_lstm.py --csv path/to/data.csv

  # 3. Train on a raw pcap  (labels inferred as 0; combine with CSV after):
  python backend/ml_model/train_lstm.py --pcap path/to/capture.pcap

CSV format (one row per packet / flow record):
  duration, protocol_type, src_bytes, dst_bytes, src_port, dst_port,
  packet_count, flag_syn, flag_fin, label
  where label = 0 (normal) or 1 (anomaly).
"""

import argparse
import sys
from pathlib import Path

import numpy as np
import pandas as pd

# Make sure backend/ is importable
sys.path.append(str(Path(__file__).parent.parent))

from ml_model.lstm_model import (
    FEATURE_NAMES,
    SEQUENCE_LENGTH,
    train_model,
)


# ─── Synthetic data generator ────────────────────────────────────────────────

def generate_synthetic_data(n_samples: int = 20_000,
                             anomaly_ratio: float = 0.15,
                             seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """
    Generates a plausible synthetic network-traffic dataset so the model
    can be trained even before real labeled data is available.

    Normal traffic:
      • Duration:      1–300 s (log-normal)
      • Protocol:      mostly TCP (0), some UDP (1), rare ICMP (2)
      • src/dst bytes: moderate, correlated
      • src/dst port:  common service ports vs ephemeral ports
      • packet_count:  small–medium
      • SYN/FIN:       proper handshake behaviour

    Anomaly patterns injected:
      • Port scans     – many SYN, tiny src_bytes, many distinct dst_ports
      • DoS bursts     – enormous src_bytes, high packet_count, short duration
      • Data exfil     – large dst_bytes, unusual dst_port, long duration
      • ICMP floods    – protocol=2, high packet_count
    """
    rng = np.random.default_rng(seed)
    n_normal  = int(n_samples * (1 - anomaly_ratio))
    n_anomaly = n_samples - n_normal

    def normal_traffic(n):
        duration      = np.clip(rng.lognormal(3, 1.5, n), 0.001, 3600)
        protocol_type = rng.choice([0, 1, 2], size=n, p=[0.70, 0.25, 0.05])
        src_bytes     = np.clip(rng.lognormal(6, 1.5, n), 0, 1e7).astype(int)
        dst_bytes     = np.clip(src_bytes * rng.lognormal(0, 0.5, n), 0, 1e7).astype(int)
        src_port      = rng.integers(1024, 65535, n)
        dst_port      = rng.choice([80, 443, 22, 53, 8080, 3306, 25, 110],
                                   size=n, p=[0.3, 0.25, 0.15, 0.1,
                                              0.07, 0.05, 0.05, 0.03])
        packet_count  = np.clip(rng.lognormal(3, 1, n), 1, 5000).astype(int)
        flag_syn      = (rng.random(n) < 0.4).astype(int)
        flag_fin      = (rng.random(n) < 0.35).astype(int)
        return np.column_stack([duration, protocol_type, src_bytes, dst_bytes,
                                src_port,  dst_port, packet_count,
                                flag_syn,  flag_fin])

    def anomaly_traffic(n):
        pattern = rng.choice(["scan", "dos", "exfil", "icmp_flood"], size=n,
                             p=[0.35, 0.30, 0.20, 0.15])
        rows = []
        for p in pattern:
            if p == "scan":
                rows.append([
                    rng.uniform(0.001, 2),                  # very short duration
                    0,                                       # TCP
                    rng.integers(20, 200),                   # tiny src_bytes
                    0,                                       # no reply
                    rng.integers(32768, 65535),              # ephemeral src_port
                    rng.integers(1, 1024),                   # low dst_port (scan)
                    rng.integers(1, 5),                      # few packets
                    1,                                       # SYN only
                    0,
                ])
            elif p == "dos":
                rows.append([
                    rng.uniform(0.001, 5),
                    rng.choice([0, 2]),
                    rng.integers(int(1e6), int(1e8)),        # huge src_bytes
                    rng.integers(0, 1000),
                    rng.integers(1024, 65535),
                    rng.choice([80, 443]),
                    rng.integers(5000, 100000),              # enormous packet_count
                    1, 0,
                ])
            elif p == "exfil":
                rows.append([
                    rng.uniform(300, 3600),                  # long duration
                    0,
                    rng.integers(1000, 50000),
                    rng.integers(int(5e6), int(5e7)),        # huge dst_bytes
                    rng.integers(1024, 65535),
                    rng.choice([4444, 6666, 9999, 31337]),   # unusual ports
                    rng.integers(500, 10000),
                    0, 0,
                ])
            else:  # icmp_flood
                rows.append([
                    rng.uniform(0.1, 10),
                    2,                                       # ICMP
                    rng.integers(int(1e5), int(1e7)),
                    rng.integers(0, 1000),
                    0, 0,
                    rng.integers(1000, 50000),
                    0, 0,
                ])
        return np.array(rows, dtype=np.float32)

    X_normal  = normal_traffic(n_normal).astype(np.float32)
    X_anomaly = anomaly_traffic(n_anomaly).astype(np.float32)

    X = np.vstack([X_normal, X_anomaly])
    y = np.concatenate([np.zeros(n_normal), np.ones(n_anomaly)])

    # Shuffle
    idx = rng.permutation(len(X))
    return X[idx], y[idx]


# ─── CSV loader ───────────────────────────────────────────────────────────────

def load_csv(path: str) -> tuple[np.ndarray, np.ndarray]:
    df = pd.read_csv(path)
    missing = [c for c in FEATURE_NAMES if c not in df.columns]
    if missing:
        raise ValueError(f"CSV is missing columns: {missing}")
    if "label" not in df.columns:
        raise ValueError("CSV must have a 'label' column (0=normal, 1=anomaly).")
    X = df[FEATURE_NAMES].values.astype(np.float32)
    y = df["label"].values.astype(np.float32)
    return X, y


# ─── CIC-IDS2017 / CIC-IDS2018 loader ───────────────────────────────────────

# Covers ALL known column-name variants across CIC-IDS2017 and CIC-IDS2018.
# Keys are stripped of whitespace before matching.
CIC_COLUMN_MAP = {
    # ── duration ──────────────────────────────────────────────────────────────
    "Flow Duration":            "duration",
    "flow_duration":            "duration",

    # ── protocol ──────────────────────────────────────────────────────────────
    "Protocol":                 "protocol_type",
    "protocol":                 "protocol_type",

    # ── packet count ──────────────────────────────────────────────────────────
    "Total Fwd Packets":        "packet_count",
    "Fwd Packets":              "packet_count",
    "TotalFwdPackets":          "packet_count",
    "total_fwd_packets":        "packet_count",

    # ── src_bytes (forward / upload bytes) ────────────────────────────────────
    "Total Length of Fwd Packets":  "src_bytes",
    "TotLen Fwd Pkts":              "src_bytes",
    "Fwd Packets Length Total":     "src_bytes",
    "Subflow Fwd Bytes":            "src_bytes",   # ← present in your file
    "subflow_fwd_bytes":            "src_bytes",

    # ── dst_bytes (backward / download bytes) ─────────────────────────────────
    "Total Length of Bwd Packets":  "dst_bytes",
    "TotLen Bwd Pkts":              "dst_bytes",
    "Bwd Packets Length Total":     "dst_bytes",
    "Subflow Bwd Bytes":            "dst_bytes",   # ← present in your file
    "subflow_bwd_bytes":            "dst_bytes",

    # ── ports ─────────────────────────────────────────────────────────────────
    "Source Port":              "src_port",
    "Src Port":                 "src_port",
    "src_port":                 "src_port",
    "Destination Port":         "dst_port",
    "Dst Port":                 "dst_port",
    "dst_port":                 "dst_port",

    # ── TCP flags ─────────────────────────────────────────────────────────────
    "SYN Flag Count":           "flag_syn",
    "SYN Flags":                "flag_syn",
    "syn_flag_count":           "flag_syn",
    "FIN Flag Count":           "flag_fin",
    "FIN Flags":                "flag_fin",
    "fin_flag_count":           "flag_fin",
}

# Fallback derivation rules: if a feature is still missing after the rename,
# try to compute it from other columns that ARE present.
# Each entry: target_feature -> (list_of_source_cols, lambda df: computed_series)
CIC_DERIVED = {
    "duration": (
        ["Flow Duration", "Active Mean", "Active Max"],
        lambda df: (
            df["Flow Duration"] if "Flow Duration" in df.columns
            else df["Active Mean"] if "Active Mean" in df.columns
            else df["Active Max"] if "Active Max" in df.columns
            else pd.Series(0.0, index=df.index)
        ),
    ),
    "protocol_type": (
        ["Protocol"],
        lambda df: pd.Series(0.0, index=df.index),   # default TCP=0
    ),
    "packet_count": (
        ["Total Fwd Packets", "Subflow Fwd Packets", "Fwd Packets/s"],
        lambda df: (
            df["Total Fwd Packets"]   if "Total Fwd Packets"   in df.columns
            else df["Subflow Fwd Packets"] if "Subflow Fwd Packets" in df.columns
            else pd.Series(1.0, index=df.index)
        ),
    ),
    "src_bytes": (
        ["Total Length of Fwd Packets", "Subflow Fwd Bytes", "Avg Fwd Segment Size"],
        lambda df: (
            df["Total Length of Fwd Packets"] if "Total Length of Fwd Packets" in df.columns
            else df["Subflow Fwd Bytes"]       if "Subflow Fwd Bytes"           in df.columns
            else df["Avg Fwd Segment Size"]    if "Avg Fwd Segment Size"        in df.columns
            else pd.Series(0.0, index=df.index)
        ),
    ),
    "dst_bytes": (
        ["Total Length of Bwd Packets", "Subflow Bwd Bytes", "Avg Bwd Segment Size"],
        lambda df: (
            df["Total Length of Bwd Packets"] if "Total Length of Bwd Packets" in df.columns
            else df["Subflow Bwd Bytes"]       if "Subflow Bwd Bytes"           in df.columns
            else df["Avg Bwd Segment Size"]    if "Avg Bwd Segment Size"        in df.columns
            else pd.Series(0.0, index=df.index)
        ),
    ),
    "src_port": (
        ["Source Port", "Src Port"],
        lambda df: (
            df["Source Port"] if "Source Port" in df.columns
            else df["Src Port"] if "Src Port" in df.columns
            else pd.Series(0.0, index=df.index)
        ),
    ),
    "dst_port": (
        ["Destination Port", "Dst Port"],
        lambda df: (
            df["Destination Port"] if "Destination Port" in df.columns
            else df["Dst Port"]    if "Dst Port"         in df.columns
            else pd.Series(0.0, index=df.index)
        ),
    ),
    "flag_syn": (
        ["SYN Flag Count"],
        lambda df: df["SYN Flag Count"] if "SYN Flag Count" in df.columns
                   else pd.Series(0.0, index=df.index),
    ),
    "flag_fin": (
        ["FIN Flag Count"],
        lambda df: df["FIN Flag Count"] if "FIN Flag Count" in df.columns
                   else pd.Series(0.0, index=df.index),
    ),
}


def load_cic_ids(path: str) -> tuple[np.ndarray, np.ndarray]:
    """
    Load one or more CIC-IDS2017 / CIC-IDS2018 CSV files.

    `path` can be:
      - a single CSV file  : "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
      - a directory        : "cicids2017/"  → all *.csv files inside are merged

    Handles ALL known CIC column-name variants automatically.
    The Label column ("BENIGN" vs attack names) is converted to 0 / 1.
    """
    p = Path(path)
    if p.is_dir():
        files = list(p.glob("*.csv"))
        if not files:
            raise FileNotFoundError(f"No CSV files found in directory: {path}")
        print(f"[load_cic_ids] Found {len(files)} CSV file(s) in '{path}', merging…")
        df = pd.concat([pd.read_csv(f, low_memory=False) for f in files],
                       ignore_index=True)
    else:
        df = pd.read_csv(path, low_memory=False)

    # ── Step 1: strip whitespace from ALL column names ────────────────────────
    df.columns = df.columns.str.strip()
    print(f"[load_cic_ids] Raw shape: {df.shape}")

    # ── Step 2: rename known columns ─────────────────────────────────────────
    df = df.rename(columns=CIC_COLUMN_MAP)

    # ── Step 3: derive any still-missing features from available columns ──────
    for feat, (_, derive_fn) in CIC_DERIVED.items():
        if feat not in df.columns:
            print(f"[load_cic_ids]   Deriving '{feat}' from available columns…")
            df[feat] = derive_fn(df)

    # ── Step 4: verify label column ───────────────────────────────────────────
    # Support both "Label" and "label" (some versions use lowercase)
    if "Label" in df.columns:
        df["label"] = (df["Label"].astype(str).str.strip() != "BENIGN").astype(int)
    elif "label" not in df.columns:
        raise ValueError(
            "No 'Label' or 'label' column found.\n"
            f"Available columns: {list(df.columns)}"
        )

    # ── Step 5: clean up ──────────────────────────────────────────────────────
    df = df[FEATURE_NAMES + ["label"]]
    df = df.replace([float("inf"), float("-inf")], 0).fillna(0)

    X = df[FEATURE_NAMES].values.astype(np.float32)
    y = df["label"].values.astype(np.float32)

    print(f"[load_cic_ids] ✓ Ready — {len(X):,} records  "
          f"normal={int((y==0).sum()):,}  anomaly={int((y==1).sum()):,}  "
          f"anomaly_ratio={y.mean():.3f}")
    return X, y


# ─── PCAP loader ─────────────────────────────────────────────────────────────

def load_pcap(path: str) -> tuple[np.ndarray, np.ndarray]:
    try:
        from ml_model.feature_extractor import FeatureExtractor
    except ImportError:
        from feature_extractor import FeatureExtractor

    fe      = FeatureExtractor()
    records = []

    def collect(feat):
        records.append([feat.get(k, 0.0) for k in FEATURE_NAMES])

    fe.load_pcap(path, collect)

    if not records:
        raise RuntimeError("No IP packets found in pcap.")

    X = np.array(records, dtype=np.float32)
    y = np.zeros(len(X), dtype=np.float32)   # pcap is assumed normal; label externally
    print(f"[load_pcap] Loaded {len(X)} records (all labelled normal=0).")
    print("  → Supply a labeled CSV alongside to include anomaly examples.")
    return X, y


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Train the LSTM anomaly detector")
    parser.add_argument("--csv",         help="Path to labeled CSV file")
    parser.add_argument("--cic",         help="Path to CIC-IDS2017/2018 CSV file or folder")
    parser.add_argument("--pcap",        help="Path to .pcap / .pcapng file")
    parser.add_argument("--epochs",      type=int, default=50)
    parser.add_argument("--batch-size",  type=int, default=32)
    parser.add_argument("--n-synthetic", type=int, default=20_000,
                        help="Synthetic samples to use when no real data provided")
    args = parser.parse_args()

    if args.cic:
        print(f"[train] Loading CIC-IDS dataset: {args.cic}")
        X, y = load_cic_ids(args.cic)
    elif args.csv:
        print(f"[train] Loading CSV: {args.csv}")
        X, y = load_csv(args.csv)
    elif args.pcap:
        print(f"[train] Loading PCAP: {args.pcap}")
        X, y = load_pcap(args.pcap)
    else:
        print(f"[train] No data source provided – generating {args.n_synthetic:,} "
              "synthetic samples for bootstrapping.")
        X, y = generate_synthetic_data(args.n_synthetic)

    print(f"[train] Dataset: {X.shape}  anomaly_ratio={y.mean():.3f}")
    history = train_model(X, y, epochs=args.epochs, batch_size=args.batch_size)
    print("\n[train] ✓ Training complete.")
    print(f"        Final val_accuracy = "
          f"{history.get('val_accuracy', [0])[-1]:.4f}")
    print(f"        Final val_auc      = "
          f"{history.get('val_auc',      [0])[-1]:.4f}")


if __name__ == "__main__":
    main()
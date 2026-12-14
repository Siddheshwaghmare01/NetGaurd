# backend/ml_model/diagnose_lstm.py
import numpy as np
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent))
from ml_model.lstm_model import LSTMAnomalyDetector, FEATURE_NAMES

det = LSTMAnomalyDetector()
print(f"Current threshold : {det.threshold}")
print(f"Window size       : {det.sequence_length}")
print()

# ── Test 1: Warm buffer with normal HTTP traffic ──────────────────────────────
print("=" * 55)
print("TEST 1: Normal HTTP traffic (should NOT be anomaly)")
print("=" * 55)

normal = {
    "duration": 30.0,      "protocol_type": 0,
    "src_bytes": 1500,     "dst_bytes": 3000,
    "src_port": 54321,     "dst_port": 80,
    "packet_count": 20,    "flag_syn": 1,    "flag_fin": 1,
}

for i in range(99):
    det.predict(normal)

# Peek at raw probability before threshold is applied
vec           = det._to_feature_vector(normal)
det._buffer.append(vec)
window        = np.array(det._buffer, dtype=np.float32)
window_scaled = det.scaler.transform(window)
X             = window_scaled.reshape(1, det.sequence_length, len(det.feature_names))
raw_prob      = float(det.model.predict(X, verbose=0)[0][0])

result = det.predict(normal)
print(f"  Raw probability  : {raw_prob:.4f}")
print(f"  Threshold        : {det.threshold}")
print(f"  is_anomaly       : {result['is_anomaly']}")
print(f"  Verdict          : {'❌ FALSE POSITIVE' if result['is_anomaly'] else '✅ Correct'}")

# ── Test 2: Obvious port scan ─────────────────────────────────────────────────
det.reset_buffer()
print()
print("=" * 55)
print("TEST 2: Port scan (SHOULD be anomaly)")
print("=" * 55)

scan = {
    "duration": 0.5,    "protocol_type": 0,
    "src_bytes": 60,    "dst_bytes": 0,
    "src_port": 55000,  "dst_port": 22,
    "packet_count": 1,  "flag_syn": 1,   "flag_fin": 0,
}

for i in range(99):
    det.predict(scan)

vec           = det._to_feature_vector(scan)
det._buffer.append(vec)
window        = np.array(det._buffer, dtype=np.float32)
window_scaled = det.scaler.transform(window)
X             = window_scaled.reshape(1, det.sequence_length, len(det.feature_names))
raw_prob_scan = float(det.model.predict(X, verbose=0)[0][0])

result = det.predict(scan)
print(f"  Raw probability  : {raw_prob_scan:.4f}")
print(f"  Threshold        : {det.threshold}")
print(f"  is_anomaly       : {result['is_anomaly']}")
print(f"  Verdict          : {'✅ Correct' if result['is_anomaly'] else '❌ MISSED'}")

# ── Test 3: DoS pattern ───────────────────────────────────────────────────────
det.reset_buffer()
print()
print("=" * 55)
print("TEST 3: DoS attack (SHOULD be anomaly)")
print("=" * 55)

dos = {
    "duration": 2.0,          "protocol_type": 0,
    "src_bytes": 5_000_000,   "dst_bytes": 100,
    "src_port": 45000,        "dst_port": 80,
    "packet_count": 50000,    "flag_syn": 1,   "flag_fin": 0,
}

for i in range(99):
    det.predict(dos)
result = det.predict(dos)
print(f"  Raw probability  : {result['probability']:.4f}")
print(f"  is_anomaly       : {result['is_anomaly']}")
print(f"  Verdict          : {'✅ Correct' if result['is_anomaly'] else '❌ MISSED'}")

# ── Summary and recommendation ────────────────────────────────────────────────
print()
print("=" * 55)
print("SUMMARY & RECOMMENDATION")
print("=" * 55)
print(f"  Normal traffic probability : {raw_prob:.4f}")
print(f"  Port scan probability      : {raw_prob_scan:.4f}")
print()

if raw_prob > 0.5:
    suggested = round(raw_prob + 0.08, 2)
    print(f"  ⚠️  Normal traffic scores {raw_prob:.4f} — above threshold of 0.5")
    print(f"  Recommended new threshold : {suggested}")
    print()
    print(f"  Run this to apply the fix:")
    print(f"    python backend/ml_model/recalibrate.py --threshold {suggested}")
else:
    print("  ✅ Model looks well calibrated.")
    print("  The false positive may be caused by a different input pattern.")
    print("  Try entering it manually in the Gradio UI and check the buffer fill.")
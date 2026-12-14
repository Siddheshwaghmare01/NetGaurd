# test_full_pipeline.py
# Run from project root: python test_full_pipeline.py
# Tests the complete chain: feature extraction → LSTM → blockchain logging

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent / "backend"))
sys.path.append(str(Path(__file__).parent / "backend" / "ml_model"))

print("=" * 55)
print("STEP 1: Testing LSTM detector")
print("=" * 55)

try:
    from ml_model.lstm_model import LSTMAnomalyDetector
    det = LSTMAnomalyDetector()
    print(f"✅ Model loaded — threshold: {det.threshold}")
except Exception as e:
    print(f"❌ LSTM load failed: {e}")
    sys.exit(1)

# Force a detection by using obvious attack features
attack = {
    "duration": 0.5,    "protocol_type": 0,
    "src_bytes": 60,    "dst_bytes": 0,
    "src_port": 55000,  "dst_port": 22,
    "packet_count": 1,  "flag_syn": 1,   "flag_fin": 0,
}

# Fill the buffer (needs 100 packets for full window)
print("Filling LSTM buffer with 99 attack packets...")
for i in range(99):
    det.predict(attack)

result = det.predict(attack)
print(f"Result: is_anomaly={result['is_anomaly']}  "
      f"probability={result['probability']:.4f}  "
      f"severity={result['severity']}")

if not result["is_anomaly"]:
    print("⚠️  LSTM not detecting obvious attack — threshold may be too high")
    print(f"   Raw probability: {result['probability']:.4f}")
    print(f"   Current threshold: {det.threshold}")
    print("   Try: python backend/ml_model/recalibrate.py --threshold "
          f"{result['probability'] - 0.05:.2f}")
else:
    print("✅ LSTM correctly flagged attack")

print()
print("=" * 55)
print("STEP 2: Testing blockchain logging directly")
print("=" * 55)

try:
    from blockchain.web3_utils import BlockchainUtils
    bc = BlockchainUtils()
    print(f"✅ Blockchain connected")
    print(f"   Session start index : {bc._session_start_index}")
    print(f"   Total on-chain      : {bc.get_anomaly_count()}")

    # Force-log a test anomaly
    print("\nLogging test anomaly to blockchain...")
    receipt = bc.log_anomaly(
        "1.2.3.4", "5.6.7.8",
        "Port_Scan", 3,
        "pipeline_test prob=0.95"
    )
    print(f"✅ TX status : {'SUCCESS' if receipt.status == 1 else 'REVERTED'}")
    print(f"   TX hash   : {receipt.transactionHash.hex()}")
    print(f"   Total now : {bc.get_anomaly_count()}")

    # Fetch back session anomalies
    print("\nFetching session anomalies...")
    anomalies = bc.get_all_anomalies(session_only=True)
    print(f"   Session anomalies returned: {len(anomalies)}")
    if anomalies:
        print(f"   Latest: {anomalies[0]}")
    else:
        print("   ⚠️  session_only=True returned 0 — check session_start_index")
        print("   Trying session_only=False...")
        all_a = bc.get_all_anomalies(session_only=False)
        print(f"   All-time anomalies: {len(all_a)}")

except Exception as e:
    print(f"❌ Blockchain error: {e}")
    import traceback; traceback.print_exc()
    sys.exit(1)

print()
print("=" * 55)
print("STEP 3: Testing full _run_pipeline() via Flask HTTP")
print("=" * 55)

import requests, time

try:
    r = requests.get("http://localhost:5000/api/health", timeout=3)
    print(f"✅ Flask is running — {r.json()}")
except Exception:
    print("❌ Flask not running — start app.py first, then re-run this script")
    sys.exit(1)

# Send an obvious attack record through the API
attack_payload = {
    "duration": 0.5,    "protocol_type": 0,
    "src_bytes": 60,    "dst_bytes": 0,
    "src_port": 55000,  "dst_port": 22,
    "packet_count": 1,  "flag_syn": 1,   "flag_fin": 0,
    "src_ip": "192.168.1.50",
    "dst_ip": "10.0.0.1",
}

print("Sending 100 attack packets through /api/detect to fill LSTM buffer...")
last_result = None
for i in range(100):
    r = requests.post("http://localhost:5000/api/detect",
                      json=attack_payload, timeout=10)
    last_result = r.json()

print(f"\nFinal /api/detect result:")
print(f"  status      : {last_result.get('status')}")
print(f"  probability : {last_result.get('probability', 'N/A')}")
print(f"  anomaly_type: {last_result.get('anomaly_type', 'N/A')}")
print(f"  severity    : {last_result.get('severity', 'N/A')}")
print(f"  blockchain_tx: {last_result.get('blockchain_tx', 'N/A')}")

if last_result.get("status") == "anomaly_detected":
    tx = last_result.get("blockchain_tx", "")
    if tx.startswith("error") or tx == "blockchain_disabled":
        print(f"\n⚠️  Anomaly detected but blockchain logging FAILED: {tx}")
        print("   This is why Anomaly History shows 0 entries!")
        print("   Check Flask terminal for the specific error.")
    else:
        print(f"\n✅ Full pipeline working!")
        print(f"   Check Ganache → Transactions tab for TX: {tx[:20]}...")
        print(f"   Check Gradio  → Anomaly History → 'This Session Only'")
elif last_result.get("status") == "normal":
    print(f"\n⚠️  All 100 packets classified as NORMAL")
    print(f"   probability={last_result.get('probability'):.4f} < threshold={det.threshold}")
    print("   The LSTM threshold is too high — recalibrate it:")
    print("   python backend/ml_model/recalibrate.py --threshold 0.45")

print("\n✅ Pipeline test complete.")
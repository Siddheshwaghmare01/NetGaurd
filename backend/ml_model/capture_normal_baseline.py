# backend/ml_model/capture_normal_baseline.py
import csv
import time
import asyncio
import threading
from pathlib import Path
from feature_extractor import FeatureExtractor
from lstm_model import FEATURE_NAMES

OUTPUT = Path(__file__).parent / "saved_model" / "normal_baseline.csv"
CAPTURE_SECONDS = 300   # 5 minutes

extractor = FeatureExtractor()
rows = []
stop = threading.Event()

def on_features(feat):
    feat.pop("src_ip", None)
    feat.pop("dst_ip", None)
    rows.append([feat.get(k, 0.0) for k in FEATURE_NAMES])

def capture_thread_fn():
    # ← This is the fix: create a new event loop for this thread
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        extractor.start_live_capture(
            interface="\\Device\\NPF_{0D60CCB5-C7B7-4026-956E-109360D66A13}",   # e.g. "Wi-Fi" or "5"
            callback=on_features,
            stop_event=stop,
        )
    except Exception as e:
        print(f"[capture] Error: {e}")
    finally:
        loop.close()

print(f"Capturing {CAPTURE_SECONDS}s of normal traffic → {OUTPUT}")
print("Browse normally, stream video, etc. during this window.\n")

t = threading.Thread(target=capture_thread_fn, daemon=True)
t.start()

# Progress counter
for remaining in range(CAPTURE_SECONDS, 0, -10):
    time.sleep(10)
    print(f"  {remaining}s remaining — samples so far: {len(rows)}")

stop.set()
t.join(timeout=10)

if not rows:
    print("\n❌ No packets captured. Check your interface name.")
    print("   Run:  tshark -D   to list valid interfaces.")
else:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(FEATURE_NAMES)
        writer.writerows(rows)
    print(f"\n✅ Saved {len(rows)} normal samples to {OUTPUT}")
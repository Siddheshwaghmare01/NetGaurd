# backend/ml_model/recalibrate.py
import json, argparse
from pathlib import Path

META_PATH = Path(__file__).parent / "saved_model" / "meta.json"

parser = argparse.ArgumentParser()
parser.add_argument("--threshold", type=float, required=True,
                    help="New threshold value, e.g. 0.72")
args = parser.parse_args()

with open(META_PATH) as f:
    meta = json.load(f)

old = meta["threshold"]
meta["threshold"] = args.threshold

with open(META_PATH, "w") as f:
    json.dump(meta, f, indent=2)

print(f"✅ Threshold updated: {old} → {args.threshold}")
print("   Restart Flask (app.py) for the change to take effect.")

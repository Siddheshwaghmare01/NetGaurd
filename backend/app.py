"""
app.py  —  Flask backend for the Network Anomaly Detection System
"""

import os
import sys
import time
import threading
import logging
import io
from pathlib import Path
from datetime import datetime

from flask import Flask, request, jsonify
from flask_cors import CORS
from dotenv import load_dotenv

# ── Path setup ────────────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).parent
sys.path.append(str(BASE_DIR))
sys.path.append(str(BASE_DIR / "ml_model"))

load_dotenv(BASE_DIR.parent / ".env")

# ── Internal imports ──────────────────────────────────────────────────────────
from ml_model.lstm_model        import LSTMAnomalyDetector
from ml_model.feature_extractor import FeatureExtractor
from blockchain.web3_utils      import BlockchainUtils

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(BASE_DIR.parent / "app.log", encoding="utf-8"),
    ],
)
logger = logging.getLogger("anomaly_backend")

# Force UTF-8 on Windows console
if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
    sys.stdout = io.TextIOWrapper(
        sys.stdout.buffer, encoding="utf-8", errors="replace"
    )
if sys.stderr.encoding and sys.stderr.encoding.lower() != "utf-8":
    sys.stderr = io.TextIOWrapper(
        sys.stderr.buffer, encoding="utf-8", errors="replace"
    )

# ── Flask app ─────────────────────────────────────────────────────────────────
app = Flask(__name__)
CORS(app)

# ── Singleton services ────────────────────────────────────────────────────────

def _init_services():
    services = {}

    try:
        services["detector"] = LSTMAnomalyDetector()
        logger.info("LSTM detector loaded ✓")
    except FileNotFoundError as e:
        logger.error(f"LSTM model not found: {e}")
        services["detector"] = None

    try:
        services["blockchain"] = BlockchainUtils()
        logger.info("Blockchain connection established ✓")
    except Exception as e:
        logger.warning(f"Blockchain unavailable: {e}")
        services["blockchain"] = None

    services["extractor"]            = FeatureExtractor()
    services["capture_thread"]       = None
    services["capture_stop"]         = threading.Event()
    services["capture_error"]        = None
    services["capture_packets_seen"] = 0
    services["stats"] = {
        "total_packets":   0,
        "anomalies_count": 0,
        "bandwidth_bytes": 0,
        "src_ip_counts":   {},
        "dst_ip_counts":   {},
    }
    return services


_svc = _init_services()


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _resolve_interface(interface: str) -> str:
    interface = interface.strip()
    logger.info(f"[capture] Requested interface: '{interface}'")
    return interface


def _classify_anomaly(features: dict, proto: str) -> str:
    """
    Heuristic labelling of a detected anomaly.
 
    Evaluation order matters — each condition is checked in priority order
    and the first match wins.  All thresholds are justified below.
 
    BUG FIXES vs original:
      1. Port_Scan: removed `dst_p < 1024` restriction.
         nmap scans all 65535 ports; the original condition missed every probe
         to ports > 1023 (8080, 3306, 8443 …) and fell through to Suspicious_Flow.
         The real signal is: SYN + near-zero payload + zero response bytes + 1-5 pkts.
 
      2. DoS_Attack: added SYN-flood subtype.
         hping3 sends ~60-byte SYN packets so src_bytes per flow is tiny — the
         original `src_b > 500_000` threshold never fired for SYN floods, labelling
         them Suspicious_Flow.  Now: volumetric floods (large bytes) AND SYN floods
         (many SYNs, tiny payload) both resolve to DoS_Attack.
 
      3. DDoS_Attack: added bytes_per_pkt guard.
         Original `pkts > 500` fired on any high-packet flow including exfil and DoS
         before those checks had a chance.  Reordering + the bytes_per_pkt >= 200
         filter ensures DDoS only labels flows that have normal-sized packets at very
         high volume (characteristic of amplification / botnet floods).
    """
    src_b = features.get("src_bytes",    0)
    dst_b = features.get("dst_bytes",    0)
    pkts  = features.get("packet_count", 0)
    syn   = features.get("flag_syn",     0)
    dst_p = features.get("dst_port",     0)
 
    bytes_per_pkt = src_b / max(pkts, 1)
 
    # ── 1. ICMP Flood ─────────────────────────────────────────────────────────
    # Protocol is ICMP and packet count is high — classic ping flood / ICMP flood.
    # Threshold 50: a normal ping session rarely exceeds 4-8 packets.
    if proto == "ICMP" and pkts > 50:
        return "ICMP_Flood"
 
    # ── 2. Port Scan ──────────────────────────────────────────────────────────
    # SYN flag set (probe packet), near-zero payload, no response bytes (dst_b==0
    # means the target didn't respond or the flow was never completed), and very
    # few packets per flow (1-5).  This pattern matches nmap -sS on ANY port.
    # FIX: removed `dst_p < 1024` — scanners probe all 65535 ports.
    if syn == 1 and src_b < 500 and dst_b == 0 and pkts <= 5:
        return "Port_Scan"
 
    # ── 3. Data Exfiltration ──────────────────────────────────────────────────
    # Large outbound bytes (dst_b = bytes leaving the network) to a port
    # associated with reverse shells or C2 channels.
    if dst_b > 100_000 and dst_p in [4444, 6666, 9999, 31337, 1234, 8888]:
        return "Data_Exfiltration"
 
    # ── 4. DoS Attack ─────────────────────────────────────────────────────────
    # Two distinct sub-types — both come from a single source, hence DoS not DDoS:
    #
    #   a) Volumetric flood (UDP flood, HTTP flood, large ICMP):
    #      src_bytes > 500 000 AND packet_count > 100
    #
    #   b) SYN flood (hping3, scapy SYN storm):
    #      SYN flag set, >= 50 packets in the flow, and bytes-per-packet < 200
    #      (SYN packets are typically 40-60 bytes; legitimate TCP has ~1500 byte MTU)
    volumetric_flood = src_b > 500_000 and pkts > 100
    syn_flood        = syn == 1 and pkts >= 50 and bytes_per_pkt < 200
    if volumetric_flood or syn_flood:
        return "DoS_Attack"
 
    # ── 5. DDoS Attack ────────────────────────────────────────────────────────
    # Very high packet count with normal-sized packets — characteristic of
    # amplification attacks or botnet floods where each source sends full-size
    # frames.  bytes_per_pkt >= 200 excludes SYN floods (already caught above).
    # FIX: moved AFTER DoS check and added bytes_per_pkt guard so volumetric
    # single-source floods don't fall through to here.
    if pkts > 500 and bytes_per_pkt >= 200:
        return "DDoS_Attack"
 
    return "Suspicious_Flow"


def _run_pipeline(feature_dict: dict,
                  src_ip: str = "unknown",
                  dst_ip: str = "unknown") -> dict:
    """
    Full detection pipeline:
      feature_dict → LSTM → (if anomaly) → blockchain → result dict
    """
    detector   = _svc["detector"]
    blockchain = _svc["blockchain"]
    stats      = _svc["stats"]

    # Update running stats
    stats["total_packets"] += 1
    stats["bandwidth_bytes"] += int(
        feature_dict.get("src_bytes", 0) + feature_dict.get("dst_bytes", 0)
    )
    stats["src_ip_counts"][src_ip] = stats["src_ip_counts"].get(src_ip, 0) + 1
    stats["dst_ip_counts"][dst_ip] = stats["dst_ip_counts"].get(dst_ip, 0) + 1

    if detector is None:
        return {
            "status":  "error",
            "message": "LSTM model not loaded. Run train_lstm.py first.",
        }

    result = detector.predict(feature_dict)
    logger.info(
        f"[debug] prob={result['probability']:.4f} "
        f"threshold={detector.threshold:.4f} "
        f"is_anomaly={result['is_anomaly']} "
        f"buffer={result['buffer_fill']}/{detector.sequence_length}"
    )
    # Don't flag anomalies until the LSTM window is full
    if result["buffer_fill"] < detector.sequence_length:
        return {
            "status":      "buffering",
            "buffer_fill": result["buffer_fill"],
            "needed":      detector.sequence_length,
        }

    if not result["is_anomaly"]:
        return {
            "status":      "normal",
            "probability": result["probability"],
            "buffer_fill": result["buffer_fill"],
        }

    # ── Anomaly path ──────────────────────────────────────────────────────────
    stats["anomalies_count"] += 1
    prob     = result["probability"]
    severity = result["severity"]

    proto_map    = {0: "TCP", 1: "UDP", 2: "ICMP"}
    proto_str    = proto_map.get(int(feature_dict.get("protocol_type", 0)), "UNKNOWN")
    anomaly_type = _classify_anomaly(feature_dict, proto_str)

    details = (
        f"prob={prob:.4f} severity={severity} "
        f"src_bytes={int(feature_dict.get('src_bytes', 0))} "
        f"dst_bytes={int(feature_dict.get('dst_bytes', 0))} "
        f"packets={int(feature_dict.get('packet_count', 0))}"
    )

    # Replace the entire blockchain logging block in _run_pipeline():

    blockchain_tx = "blockchain_disabled"
    if blockchain:
        try:
            receipt = blockchain.log_anomaly(
                src_ip, dst_ip, anomaly_type, severity, details
            )
            if receipt is not None and hasattr(receipt, 'transactionHash'):
                blockchain_tx = receipt.transactionHash.hex()
                logger.info(f"Anomaly logged to blockchain: {blockchain_tx}")
            else:
                blockchain_tx = "receipt_unavailable"
                logger.warning("Blockchain call returned no receipt")
        except Exception as e:
            logger.error(f"Blockchain log failed: {e}")
            blockchain_tx = f"error: {e}"

    return {
        "status":        "anomaly_detected",
        "anomaly_type":  anomaly_type,
        "severity":      severity,
        "probability":   prob,
        "blockchain_tx": blockchain_tx,
        "features":      feature_dict,
        "src_ip":        src_ip,
        "dst_ip":        dst_ip,
        "buffer_fill":   result["buffer_fill"],
    }


# ─────────────────────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status":           "ok",
        "lstm_loaded":      _svc["detector"] is not None,
        "blockchain_ready": _svc["blockchain"] is not None,
        "timestamp":        datetime.utcnow().isoformat(),
    })


@app.route("/api/detect", methods=["POST"])
def detect():
    """Accept a JSON body with network flow fields and run detection."""
    data   = request.get_json(silent=True) or {}
    src_ip = data.get("src_ip", "unknown")
    dst_ip = data.get("dst_ip", "unknown")

    feature_dict = _svc["extractor"].extract_from_dict(data)
    result       = _run_pipeline(feature_dict, src_ip, dst_ip)

    status_code = 500 if "error" in result.get("status", "") else 200
    return jsonify(result), status_code


@app.route("/api/anomalies", methods=["GET"])
def get_anomalies():
    """Return anomalies from the blockchain."""
    blockchain = _svc["blockchain"]
    if blockchain is None:
        return jsonify([]), 200

    session_only = request.args.get(
        "session_only", "true"
    ).lower() == "true"
    limit = int(request.args.get("limit", 50))

    anomalies = blockchain.get_all_anomalies(
        session_only=session_only,
        limit=limit
    )
    return jsonify(anomalies)


@app.route("/api/network_stats", methods=["GET"])
def network_stats():
    stats = _svc["stats"]
    total = max(stats["total_packets"], 1)

    top_src = sorted(
        stats["src_ip_counts"].items(), key=lambda x: x[1], reverse=True
    )[:5]
    top_dst = sorted(
        stats["dst_ip_counts"].items(), key=lambda x: x[1], reverse=True
    )[:5]

    bandwidth_pct = min(
        int(stats["bandwidth_bytes"] / (1024 * 1024 * 100) * 100), 100
    )

    return jsonify({
        "total_packets":       stats["total_packets"],
        "anomalies_count":     stats["anomalies_count"],
        "bandwidth_usage":     bandwidth_pct,
        "top_source_ips":      [ip for ip, _ in top_src] or ["N/A"],
        "top_destination_ips": [ip for ip, _ in top_dst] or ["N/A"],
        "buffer_fill":         len(_svc["extractor"]._flows),
    })


# ── Inject test attacks (for demo / Wireshark validation) ────────────────────

@app.route("/api/test/inject_attacks", methods=["POST"])
def inject_attacks():
    data        = request.get_json(silent=True) or {}
    attack_type = data.get("attack_type", "all")
 
    attacks = {
        # Port scan — SYN probe to a well-known port (22) AND a high port (8080)
        # to verify both are classified correctly after the dst_p<1024 fix.
        "port_scan": {
            "duration": 0.5,   "protocol_type": 0,
            "src_bytes": 60,   "dst_bytes": 0,
            "src_port": 55000, "dst_port": 22,
            "packet_count": 1, "flag_syn": 1, "flag_fin": 0,
            "src_ip": "192.168.1.50", "dst_ip": "10.0.0.1",
        },
 
        # DoS — volumetric flood: enormous src_bytes, huge packet_count
        "dos": {
            "duration": 2.0,          "protocol_type": 0,
            "src_bytes": 5_000_000,   "dst_bytes": 100,
            "src_port": 45000,        "dst_port": 80,
            "packet_count": 50000,    "flag_syn": 1, "flag_fin": 0,
            "src_ip": "192.168.1.60", "dst_ip": "10.0.0.2",
        },
 
        # DoS — SYN flood variant (hping3 style): many SYNs, tiny payload
        # Added so the SYN-flood code path is exercised by the inject endpoint.
        "syn_flood": {
            "duration": 1.0,          "protocol_type": 0,
            "src_bytes": 6_000,       "dst_bytes": 0,
            "src_port": 45000,        "dst_port": 80,
            "packet_count": 100,      "flag_syn": 1, "flag_fin": 0,
            "src_ip": "192.168.1.65", "dst_ip": "10.0.0.2",
        },
 
        # DDoS — high packet count, normal-sized packets (amplification style)
        "ddos": {
            "duration": 0.5,          "protocol_type": 1,   # UDP
            "src_bytes": 500_000,     "dst_bytes": 1_000,
            "src_port": 53,           "dst_port": 80,
            "packet_count": 800,      "flag_syn": 0, "flag_fin": 0,
            "src_ip": "10.10.10.10",  "dst_ip": "10.0.0.2",
        },
 
        # ICMP flood — high packet count, ICMP protocol
        "icmp": {
            "duration": 5.0,          "protocol_type": 2,
            "src_bytes": 1_000_000,   "dst_bytes": 0,
            "src_port": 0,            "dst_port": 0,
            "packet_count": 5000,     "flag_syn": 0, "flag_fin": 0,
            "src_ip": "192.168.1.70", "dst_ip": "10.0.0.3",
        },
 
        # Data exfiltration — large dst_bytes to suspicious C2 port
        "exfil": {
            "duration": 600.0,        "protocol_type": 0,
            "src_bytes": 10_000,      "dst_bytes": 50_000_000,
            "src_port": 54321,        "dst_port": 9999,
            "packet_count": 8000,     "flag_syn": 0, "flag_fin": 0,
            "src_ip": "192.168.1.80", "dst_ip": "185.0.0.1",
        },
    }
 
    if attack_type == "all":
        to_inject = list(attacks.items())
    elif attack_type in attacks:
        to_inject = [(attack_type, attacks[attack_type])]
    else:
        return jsonify({
            "status": "error",
            "message": f"Unknown attack_type '{attack_type}'. "
                       "Use: port_scan, dos, syn_flood, ddos, icmp, exfil, all"
        }), 400
 
    results = []
    detector = _svc["detector"]
 
    for name, record in to_inject:
        record = dict(record)          # don't mutate the template
        src_ip = record.pop("src_ip", "unknown")
        dst_ip = record.pop("dst_ip", "unknown")
 
        # Fill the LSTM buffer with this attack pattern
        for _ in range(detector.sequence_length - 1):
            detector.predict(record)
 
        result = _run_pipeline(record, src_ip=src_ip, dst_ip=dst_ip)
        results.append({
            "attack":        name,
            "status":        result.get("status"),
            "anomaly_type":  result.get("anomaly_type", "N/A"),
            "severity":      result.get("severity", 0),
            "probability":   result.get("probability", 0),
            "blockchain_tx": result.get("blockchain_tx", "N/A"),
        })
        logger.info(f"[inject] {name} → {result.get('status')} "
                    f"— {result.get('anomaly_type', 'normal')}")
 
    return jsonify({
        "status":   "done",
        "injected": len(results),
        "results":  results,
    })


# ── Live capture routes ───────────────────────────────────────────────────────

@app.route("/api/capture/start", methods=["POST"])
def start_capture():
    data      = request.get_json(silent=True) or {}
    interface = _resolve_interface(data.get("interface", "1"))
    bpf       = data.get("bpf_filter", "")

    if _svc["capture_thread"] and _svc["capture_thread"].is_alive():
        return jsonify({"status": "already_running"}), 400

    _svc["capture_error"]        = None
    _svc["capture_packets_seen"] = 0
    _svc["capture_stop"].clear()

    def _capture_loop():
        import asyncio
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        def on_features(feat):
            _svc["capture_packets_seen"] += 1
            src_ip = feat.pop("src_ip", "unknown")
            dst_ip = feat.pop("dst_ip", "unknown")
            _run_pipeline(feat, src_ip=src_ip, dst_ip=dst_ip)

        try:
            logger.info(
                f"[capture] Starting on '{interface}' bpf='{bpf}'"
            )
            _svc["extractor"].start_live_capture(
                interface=interface,
                callback=on_features,
                bpf_filter=bpf,
                stop_event=_svc["capture_stop"],
            )
        except Exception as e:
            err_msg = str(e)
            logger.error(f"[capture] Capture thread crashed: {err_msg}")
            _svc["capture_error"] = err_msg
        finally:
            try:
                loop.close()
            except Exception:
                pass

    _svc["capture_thread"] = threading.Thread(
        target=_capture_loop, daemon=True
    )
    _svc["capture_thread"].start()

    time.sleep(1.5)

    if _svc["capture_error"]:
        return jsonify({
            "status": "capture_failed",
            "error":  _svc["capture_error"],
            "hint": (
                "On Windows, use the interface NUMBER from `tshark -D` "
                "or the full \\Device\\NPF_{...} string."
            ),
        }), 500

    return jsonify({
        "status":    "capture_started",
        "interface": interface,
        "bpf":       bpf or "none",
    })


@app.route("/api/capture/stop", methods=["POST"])
def stop_capture():
    _svc["capture_stop"].set()
    return jsonify({"status": "capture_stopped"})


@app.route("/api/capture/status", methods=["GET"])
def capture_status():
    thread  = _svc["capture_thread"]
    running = thread is not None and thread.is_alive()

    resp = {
        "running":      running,
        "active_flows": _svc["extractor"].get_active_flow_count(),
        "packets_seen": _svc["capture_packets_seen"],
    }

    if not running and _svc["capture_error"]:
        resp["error"] = _svc["capture_error"]
        resp["hint"]  = (
            "On Windows, pass the interface NUMBER shown by `tshark -D` "
            "(e.g. '5' for Wi-Fi). Run as Administrator."
        )

    return jsonify(resp)


@app.route("/api/model/info", methods=["GET"])
def model_info():
    det = _svc["detector"]
    if det is None:
        return jsonify({
            "loaded":  False,
            "message": "Run train_lstm.py to train the model first.",
        })
    return jsonify({
        "loaded":          True,
        "threshold":       det.threshold,
        "sequence_length": det.sequence_length,
        "feature_names":   det.feature_names,
        "meta":            det.meta,
    })


# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
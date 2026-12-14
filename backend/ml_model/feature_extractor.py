"""
feature_extractor.py
Extracts per-packet AND flow-based features from live Wireshark/pcap captures.
Feeds them into the LSTM rolling buffer for sequential anomaly detection.

Dependencies:
    pip install scapy pyshark pandas numpy
"""

import time
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import numpy as np

try:
    import pyshark
    PYSHARK_AVAILABLE = True
except ImportError:
    PYSHARK_AVAILABLE = False
    print("[feature_extractor] WARNING: pyshark not installed. "
          "Live capture unavailable; use inject_record() instead.")

from lstm_model import FEATURE_NAMES  # keep import relative-friendly


# ─── Flow key ────────────────────────────────────────────────────────────────

def _flow_key(src_ip: str, dst_ip: str,
               src_port: int, dst_port: int,
               proto: int) -> str:
    """Canonical 5-tuple: always smaller IP first so A→B == B→A."""
    a = (src_ip, src_port)
    b = (dst_ip, dst_port)
    if a > b:
        a, b = b, a
    return f"{a[0]}:{a[1]}-{b[0]}:{b[1]}-{proto}"


# ─── Flow state ──────────────────────────────────────────────────────────────

@dataclass
class FlowState:
    start_time:   float = field(default_factory=time.time)
    last_time:    float = field(default_factory=time.time)
    src_bytes:    int   = 0
    dst_bytes:    int   = 0
    packet_count: int   = 0
    syn_count:    int   = 0
    fin_count:    int   = 0
    src_ip:       str   = ""
    dst_ip:       str   = ""
    src_port:     int   = 0
    dst_port:     int   = 0
    protocol:     int   = 0   # 0=TCP, 1=UDP, 2=ICMP


# ─── Feature extractor ───────────────────────────────────────────────────────

class FeatureExtractor:
    """
    Two-level feature extraction matching the architecture diagram:

    Level 1 – Per-packet features (instantaneous)
    Level 2 – Flow-based features (aggregated over the flow lifetime)

    The merged feature vector feeds the LSTM's rolling window.

    NOTE: extract_from_packet() also injects "src_ip" and "dst_ip" into
    the returned dict so the pipeline can log real IPs to the blockchain.
    These keys are NOT part of FEATURE_NAMES and must be popped before
    the dict is passed to the LSTM scaler (handled in app.py).
    """

    PROTOCOL_MAP = {"TCP": 0, "UDP": 1, "ICMP": 2}
    FLOW_TIMEOUT  = 120   # seconds of inactivity → expire flow

    def __init__(self):
        self._flows: Dict[str, FlowState] = {}
        self._lock  = threading.Lock()

    # ──────────────────────────────────────────────────────────────────
    # Public API
    # ──────────────────────────────────────────────────────────────────

    def extract_from_packet(self, pkt) -> Optional[dict]:
        """
        Parse a pyshark packet and return a feature dict.

        Keys = FEATURE_NAMES  +  "src_ip" / "dst_ip"  (extra, for logging).
        Returns None if the packet is not TCP / UDP / ICMP or lacks
        required fields.
        """
        try:
            proto_num, src_ip, dst_ip, src_port, dst_port, \
                pkt_len, flag_syn, flag_fin = self._parse_pyshark(pkt)
        except Exception:
            return None

        key = _flow_key(src_ip, dst_ip, src_port, dst_port, proto_num)
        now = time.time()

        with self._lock:
            self._expire_stale_flows(now)

            if key not in self._flows:
                self._flows[key] = FlowState(
                    start_time=now, last_time=now,
                    src_ip=src_ip, dst_ip=dst_ip,
                    src_port=src_port, dst_port=dst_port,
                    protocol=proto_num,
                )

            flow = self._flows[key]

            # Update flow state
            if src_ip == flow.src_ip:
                flow.src_bytes += pkt_len
            else:
                flow.dst_bytes += pkt_len

            flow.packet_count += 1
            flow.syn_count    += flag_syn
            flow.fin_count    += flag_fin
            flow.last_time     = now

            duration = now - flow.start_time

            # Snapshot IPs while still under the lock
            flow_src_ip = flow.src_ip
            flow_dst_ip = flow.dst_ip

        return {
            # ── LSTM features (must match FEATURE_NAMES order) ─────────────
            "duration":      duration,
            "protocol_type": proto_num,
            "src_bytes":     flow.src_bytes,
            "dst_bytes":     flow.dst_bytes,
            "src_port":      src_port,
            "dst_port":      dst_port,
            "packet_count":  flow.packet_count,
            "flag_syn":      flag_syn,
            "flag_fin":      flag_fin,
            # ── Extra fields for logging (popped in app.py before LSTM) ────
            "src_ip":        flow_src_ip,
            "dst_ip":        flow_dst_ip,
        }

    # ──────────────────────────────────────────────────────────────────

    def extract_from_dict(self, record: dict) -> dict:
        """
        Accept a plain dict (from the REST API / Gradio UI or a test
        harness) and return a feature dict.  Missing keys default to 0.
        """
        return {k: float(record.get(k, 0.0)) for k in FEATURE_NAMES}

    # ──────────────────────────────────────────────────────────────────
    # Live capture (Wireshark / tshark backend via pyshark)
    # ──────────────────────────────────────────────────────────────────

    def start_live_capture(self,
                           interface:  str,
                           callback,
                           bpf_filter: str = "",
                           stop_event: Optional[threading.Event] = None):
        """
        Blocking live capture loop.
        For each packet that yields features, `callback(feature_dict)` is called.
        The feature_dict includes "src_ip" and "dst_ip" in addition to
        FEATURE_NAMES — the caller (app.py) is responsible for popping them
        before passing the dict to the LSTM.

        Args:
            interface:  network interface name or number (Windows: use number
                        from `tshark -D`, e.g. "5" for Wi-Fi)
            callback:   function(dict) → called with each feature vector
            bpf_filter: optional BPF filter string, e.g. "tcp port 80"
            stop_event: threading.Event – set it to stop the loop cleanly
        """
        if not PYSHARK_AVAILABLE:
            raise RuntimeError("pyshark is required for live capture. "
                               "pip install pyshark")

        capture = pyshark.LiveCapture(
            interface=interface,
            bpf_filter=bpf_filter,
            display_filter="ip",          # ignore non-IP frames
        )

        print(f"[FeatureExtractor] Starting live capture on '{interface}' …")
        try:
            for pkt in capture.sniff_continuously():
                if stop_event and stop_event.is_set():
                    break
                features = self.extract_from_packet(pkt)
                if features is not None:
                    callback(features)
        finally:
            capture.close()
            print("[FeatureExtractor] Capture stopped.")

    # ──────────────────────────────────────────────────────────────────

    def load_pcap(self, pcap_path: str, callback) -> int:
        """
        Offline replay of a .pcap / .pcapng file.
        Returns the number of feature vectors produced.
        """
        if not PYSHARK_AVAILABLE:
            raise RuntimeError("pyshark is required for pcap reading. "
                               "pip install pyshark")

        capture = pyshark.FileCapture(pcap_path, display_filter="ip")
        count   = 0
        print(f"[FeatureExtractor] Loading pcap: {pcap_path}")
        for pkt in capture:
            features = self.extract_from_packet(pkt)
            if features is not None:
                callback(features)
                count += 1
        capture.close()
        print(f"[FeatureExtractor] Processed {count} packets from pcap.")
        return count

    # ──────────────────────────────────────────────────────────────────
    # Private helpers
    # ──────────────────────────────────────────────────────────────────

    @staticmethod
    def _parse_pyshark(pkt) -> Tuple:
        """
        Returns (proto_num, src_ip, dst_ip, src_port, dst_port,
                  pkt_len, flag_syn, flag_fin)
        Raises ValueError for unsupported / malformed packets.
        """
        if not hasattr(pkt, "ip"):
            raise ValueError("no IP layer")

        src_ip  = pkt.ip.src
        dst_ip  = pkt.ip.dst
        pkt_len = int(pkt.length)

        src_port = dst_port = 0
        flag_syn = flag_fin = 0
        proto_num = 2  # default ICMP

        if hasattr(pkt, "tcp"):
            proto_num = 0
            src_port  = int(pkt.tcp.srcport)
            dst_port  = int(pkt.tcp.dstport)
            flags     = int(pkt.tcp.flags, 16)
            flag_syn  = int(bool(flags & 0x02))
            flag_fin  = int(bool(flags & 0x01))
        elif hasattr(pkt, "udp"):
            proto_num = 1
            src_port  = int(pkt.udp.srcport)
            dst_port  = int(pkt.udp.dstport)
        elif hasattr(pkt, "icmp"):
            proto_num = 2
        else:
            raise ValueError("unsupported transport protocol")

        return (proto_num, src_ip, dst_ip,
                src_port, dst_port, pkt_len, flag_syn, flag_fin)

    # ──────────────────────────────────────────────────────────────────

    def _expire_stale_flows(self, now: float):
        stale = [k for k, f in self._flows.items()
                 if now - f.last_time > self.FLOW_TIMEOUT]
        for k in stale:
            del self._flows[k]

    # ──────────────────────────────────────────────────────────────────

    def get_active_flow_count(self) -> int:
        with self._lock:
            return len(self._flows)
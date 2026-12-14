"""
gradio_app.py  —  Network Anomaly Detection System
LSTM-Based Sequential Detection with Blockchain Logging
"""

import pandas as pd
import gradio as gr
import requests
from datetime import datetime
from urllib3.util.retry import Retry
from requests.adapters import HTTPAdapter

BACKEND_URL = "http://localhost:5000"

# ─────────────────────────────────────────────────────────────────────────────
# HTTP session
# ─────────────────────────────────────────────────────────────────────────────

def create_session():
    s = requests.Session()
    s.mount("http://", HTTPAdapter(max_retries=Retry(
        total=3, backoff_factor=1, status_forcelist=[500, 502, 503, 504]
    )))
    return s


# ─────────────────────────────────────────────────────────────────────────────
# Backend calls
# ─────────────────────────────────────────────────────────────────────────────

def detect_anomaly(duration, protocol_type, src_bytes, dst_bytes,
                   src_port, dst_port, packet_count, flag_syn, flag_fin,
                   src_ip, dst_ip):
    try:
        r = create_session().post(f"{BACKEND_URL}/api/detect", json={
            "duration":      float(duration),
            "protocol_type": int(protocol_type),
            "src_bytes":     int(src_bytes),
            "dst_bytes":     int(dst_bytes),
            "src_port":      int(src_port),
            "dst_port":      int(dst_port),
            "packet_count":  int(packet_count),
            "flag_syn":      int(flag_syn),
            "flag_fin":      int(flag_fin),
            "src_ip":        src_ip,
            "dst_ip":        dst_ip,
        }, timeout=15)

        if r.status_code != 200:
            return f"Backend error {r.status_code}: {r.text}", "⚠ Error"

        res = r.json()
        if res.get("status") == "error":
            return f"Error: {res.get('message', 'Unknown')}", "⚠ Error"

        if res["status"] == "buffering":
            fill = res.get("buffer_fill", 0)
            need = res.get("needed", 100)
            return (
                f"⏳  Building sequence window...\n\n"
                f"  Packets buffered : {fill} / {need}\n"
                f"  Progress         : {'█' * int(fill/need*20)}{'░' * (20 - int(fill/need*20))}  {fill/need:.0%}\n\n"
                f"  The LSTM requires {need} packets before it can score traffic.\n"
                f"  Keep submitting records to fill the window.",
                "⏳ Buffering"
            )

        if res["status"] == "anomaly_detected":
            sev = res["severity"]
            stars = "★" * sev + "☆" * (5 - sev)
            return (
                f"🚨  ANOMALY DETECTED\n"
                f"{'─'*40}\n"
                f"  Type       :  {res.get('anomaly_type', 'Unknown')}\n"
                f"  Severity   :  {stars}  ({sev}/5)\n"
                f"  Confidence :  {res['probability']:.1%}\n"
                f"  Source     :  {res.get('src_ip', 'N/A')}\n"
                f"  Destination:  {res.get('dst_ip', 'N/A')}\n"
                f"{'─'*40}\n"
                f"  Blockchain TX :  {res['blockchain_tx']}",
                "🚨 Anomaly"
            )

        return (
            f"✅  TRAFFIC NORMAL\n"
            f"{'─'*40}\n"
            f"  Anomaly probability :  {res.get('probability', 0):.1%}\n"
            f"  Buffer              :  {res.get('buffer_fill', 0)} / 100 packets\n"
            f"{'─'*40}\n"
            f"  No suspicious activity detected.",
            "✅ Normal"
        )

    except requests.exceptions.ConnectionError:
        return "🔌  Cannot connect to backend.\n\n  Make sure Flask is running:  python backend/app.py", "⚠ Offline"
    except Exception as e:
        return f"Unexpected error: {e}", "⚠ Error"


def load_anomalies(session_only: bool):
    try:
        r = create_session().get(f"{BACKEND_URL}/api/anomalies",
            params={"session_only": str(session_only).lower(), "limit": 50},
            timeout=15)
        r.raise_for_status()
        data = r.json()
        if not data:
            return pd.DataFrame({"Message": ["No anomalies recorded yet."]}), "0 records"
        df = pd.DataFrame(data)
        df["timestamp"] = pd.to_datetime(df["timestamp"], unit="s").dt.strftime("%Y-%m-%d %H:%M:%S")
        df = df[["id", "timestamp", "sourceIp", "destinationIp", "anomalyType", "severity"]].rename(columns={
            "id": "ID", "timestamp": "Timestamp", "sourceIp": "Source IP",
            "destinationIp": "Dest IP", "anomalyType": "Type", "severity": "Sev"
        })
        scope = "this session" if session_only else "all time"
        return df, f"{len(df)} anomaly/anomalies — {scope}"
    except Exception as e:
        return pd.DataFrame({"Error": [str(e)]}), "Error"


def get_network_stats():
    try:
        r = create_session().get(f"{BACKEND_URL}/api/network_stats", timeout=10)
        r.raise_for_status()
        s = r.json()
        total = max(s["total_packets"], 1)
        anomaly_rate = s["anomalies_count"] / total * 100
        bw_bar = "█" * int(s["bandwidth_usage"] / 5) + "░" * (20 - int(s["bandwidth_usage"] / 5))
        return (
            f"{'─'*42}\n"
            f"  Total Packets      :  {s['total_packets']:,}\n"
            f"  Anomalies Detected :  {s['anomalies_count']:,}  ({anomaly_rate:.1f}%)\n"
            f"  Bandwidth Usage    :  {bw_bar}  {s['bandwidth_usage']}%\n"
            f"  Active Flows       :  {s.get('buffer_fill', 'N/A')}\n"
            f"{'─'*42}\n"
            f"  Top Source IPs     :  {', '.join(s['top_source_ips'])}\n"
            f"  Top Dest IPs       :  {', '.join(s['top_destination_ips'])}"
        )
    except Exception as e:
        return f"Error: {e}"


def get_model_info():
    try:
        r = create_session().get(f"{BACKEND_URL}/api/model/info", timeout=10)
        r.raise_for_status()
        m = r.json()
        if not m.get("loaded"):
            return f"⚠  Model not loaded.\n\n  {m.get('message', '')}", "⚠ Not Loaded"
        meta = m.get("meta", {})
        auc = meta.get("val_auc", "N/A")
        acc = meta.get("val_accuracy", "N/A")
        auc_str = f"{float(auc):.4f}" if isinstance(auc, (int, float)) else auc
        acc_str = f"{float(acc):.4f}" if isinstance(acc, (int, float)) else acc
        return (
            f"{'─'*42}\n"
            f"  Status           :  ✅  Loaded\n"
            f"  Sequence Length  :  {m['sequence_length']} packets\n"
            f"  Feature Count    :  {len(m['feature_names'])}\n"
            f"  Decision Threshold: {m['threshold']}\n"
            f"{'─'*42}\n"
            f"  Validation AUC   :  {auc_str}\n"
            f"  Validation Acc   :  {acc_str}\n"
            f"{'─'*42}\n"
            f"  Features:  {', '.join(m['feature_names'])}"
        ), "✅ Loaded"
    except Exception as e:
        return f"Error: {e}", "⚠ Error"


def start_capture(interface, bpf_filter):
    if not interface.strip():
        return "⚠  Please enter a network interface name or number."
    try:
        r = requests.Session().post(f"{BACKEND_URL}/api/capture/start",
            json={"interface": interface.strip(), "bpf_filter": bpf_filter},
            timeout=15)
        data = r.json()
        if r.status_code == 400:
            return f"⚠  Already running."
        if r.status_code != 200 or data.get("status") == "capture_failed":
            return (
                f"❌  Capture failed.\n\n"
                f"  Error :  {data.get('error', 'Unknown')}\n\n"
                f"  Hint  :  {data.get('hint', '')}"
            )
        return (
            f"▶  Capture started on '{interface.strip()}'\n"
            f"   BPF filter : {bpf_filter or 'none'}\n\n"
            f"   Packets are being analysed automatically.\n"
            f"   Click Refresh Status to confirm traffic is flowing."
        )
    except Exception as e:
        return f"Error: {e}"


def stop_capture():
    try:
        r = create_session().post(f"{BACKEND_URL}/api/capture/stop", timeout=10)
        return f"⏹  Capture stopped."
    except Exception as e:
        return f"Error: {e}"


def get_capture_status():
    try:
        r = create_session().get(f"{BACKEND_URL}/api/capture/status", timeout=10)
        s = r.json()
        state = "▶  RUNNING" if s["running"] else "⏹  STOPPED"
        lines = [
            f"  Status       :  {state}",
            f"  Active flows :  {s['active_flows']}",
            f"  Packets seen :  {s.get('packets_seen', 'N/A')}",
        ]
        if s.get("error"):
            lines += ["", f"  ❌ Error :  {s['error']}", f"  💡 Hint  :  {s.get('hint', '')}"]
        return "\n".join(lines)
    except Exception as e:
        return f"Error: {e}"


def inject_attacks(attack_type):
    try:
        r = create_session().post(f"{BACKEND_URL}/api/test/inject_attacks",
            json={"attack_type": attack_type}, timeout=60)
        data = r.json()
        if data.get("status") == "error":
            return f"❌  {data.get('message')}"
        lines = [f"✅  Injected {data['injected']} synthetic attack(s)\n{'─'*42}"]
        for res in data.get("results", []):
            if res["status"] == "anomaly_detected":
                lines.append(
                    f"  🚨  {res['anomaly_type']:<20}  "
                    f"severity={res['severity']}  prob={res['probability']:.2f}\n"
                    f"      TX: {res['blockchain_tx']}"
                )
            else:
                lines.append(f"  ℹ   status={res['status']}  prob={res['probability']:.2f}")
        lines.append(f"\n{'─'*42}\nRefresh Anomaly Log to see blockchain records.")
        return "\n".join(lines)
    except requests.exceptions.ConnectionError:
        return "🔌  Cannot connect to backend."
    except Exception as e:
        return f"Error: {e}"


# ─────────────────────────────────────────────────────────────────────────────
# Custom CSS — dark security aesthetic
# ─────────────────────────────────────────────────────────────────────────────

CSS = """
/* ── Google Fonts ── */
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;600&family=Syne:wght@400;600;800&display=swap');

/* ── Root palette ── */
:root {
    --bg:        #0a0e17;
    --surface:   #111827;
    --surface2:  #1a2235;
    --border:    #1e2d45;
    --accent:    #00d4ff;
    --accent2:   #0066ff;
    --danger:    #ff3b5c;
    --success:   #00e5a0;
    --warn:      #ffaa00;
    --text:      #e2e8f0;
    --muted:     #64748b;
    --mono:      'JetBrains Mono', monospace;
    --sans:      'Syne', sans-serif;
}

/* ── Base ── */
body, .gradio-container {
    background: var(--bg) !important;
    font-family: var(--mono) !important;
    color: var(--text) !important;
}

/* ── Header banner ── */
.app-header {
    background: linear-gradient(135deg, #0a0e17 0%, #0d1526 50%, #0a0e17 100%);
    border-bottom: 1px solid var(--border);
    padding: 28px 36px 20px;
    margin-bottom: 4px;
    position: relative;
    overflow: hidden;
}
.app-header::before {
    content: '';
    position: absolute;
    top: -60px; right: -60px;
    width: 220px; height: 220px;
    background: radial-gradient(circle, rgba(0,212,255,0.07) 0%, transparent 70%);
    pointer-events: none;
}
.app-title {
    font-family: var(--sans) !important;
    font-size: 1.75rem !important;
    font-weight: 800 !important;
    color: #fff !important;
    letter-spacing: -0.02em;
    margin: 0 0 2px !important;
}
.app-title span { color: var(--accent); }
.app-sub {
    font-size: 0.72rem !important;
    color: var(--muted) !important;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    margin: 0 !important;
}
.status-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: rgba(0,229,160,0.1);
    border: 1px solid rgba(0,229,160,0.25);
    border-radius: 20px;
    padding: 3px 12px;
    font-size: 0.68rem;
    color: var(--success);
    letter-spacing: 0.1em;
    text-transform: uppercase;
    margin-top: 10px;
}
.status-pill::before {
    content: '';
    width: 6px; height: 6px;
    background: var(--success);
    border-radius: 50%;
    animation: pulse 2s infinite;
}
@keyframes pulse {
    0%, 100% { opacity: 1; }
    50%       { opacity: 0.3; }
}

/* ── Tab bar ── */
.tabs > .tab-nav {
    background: var(--surface) !important;
    border-bottom: 1px solid var(--border) !important;
    padding: 0 20px !important;
    gap: 0 !important;
}
.tabs > .tab-nav button {
    font-family: var(--mono) !important;
    font-size: 0.72rem !important;
    font-weight: 600 !important;
    letter-spacing: 0.08em !important;
    text-transform: uppercase !important;
    color: #ffffff !important;
    padding: 14px 18px !important;
    border: none !important;
    border-bottom: 2px solid transparent !important;
    background: transparent !important;
    border-radius: 0 !important;
    transition: all 0.2s !important;
}
.tabs > .tab-nav button:hover {
    color: var(--text) !important;
}
.tabs > .tab-nav button.selected {
    color: var(--accent) !important;
    border-bottom-color: var(--accent) !important;
}

/* ── Panels & cards ── */
.gradio-container .block,
.gradio-container .form,
.gradio-container .panel {
    background: var(--surface) !important;
    border: 1px solid var(--border) !important;
    border-radius: 8px !important;
}

/* ── Labels ── */
label, .label-wrap span, .block > label span {
    font-family: var(--mono) !important;
    font-size: 0.70rem !important;
    font-weight: 600 !important;
    letter-spacing: 0.08em !important;
    text-transform: uppercase !important;
    color: var(--muted) !important;
}

/* ── Inputs ── */
input[type=number], input[type=text], textarea, select {
    background: var(--bg) !important;
    border: 1px solid var(--border) !important;
    border-radius: 6px !important;
    color: var(--text) !important;
    font-family: var(--mono) !important;
    font-size: 0.82rem !important;
    transition: border-color 0.2s !important;
}
input[type=number]:focus, input[type=text]:focus, textarea:focus {
    border-color: var(--accent) !important;
    outline: none !important;
    box-shadow: 0 0 0 2px rgba(0,212,255,0.1) !important;
}

/* ── Dropdowns ── */
.wrap-inner, .multiselect {
    background: var(--bg) !important;
    border-color: var(--border) !important;
}
.item { color: var(--text) !important; }
.item:hover { background: var(--surface2) !important; }

/* ── Textboxes (output) ── */
textarea[readonly], .output-textbox textarea {
    background: var(--bg) !important;
    border-color: var(--border) !important;
    color: var(--text) !important;
    font-family: var(--mono) !important;
    font-size: 0.80rem !important;
    line-height: 1.7 !important;
}

/* ── Buttons ── */
button.lg.primary {
    background: linear-gradient(135deg, var(--accent2), var(--accent)) !important;
    border: none !important;
    border-radius: 6px !important;
    font-family: var(--mono) !important;
    font-size: 0.75rem !important;
    font-weight: 600 !important;
    letter-spacing: 0.1em !important;
    text-transform: uppercase !important;
    color: #fff !important;
    padding: 12px 20px !important;
    transition: opacity 0.2s, transform 0.15s !important;
}
button.lg.primary:hover {
    opacity: 0.88 !important;
    transform: translateY(-1px) !important;
}
button.lg.secondary {
    background: var(--surface2) !important;
    border: 1px solid var(--border) !important;
    border-radius: 6px !important;
    font-family: var(--mono) !important;
    font-size: 0.75rem !important;
    font-weight: 600 !important;
    letter-spacing: 0.08em !important;
    text-transform: uppercase !important;
    color: var(--text) !important;
    transition: border-color 0.2s !important;
}
button.lg.secondary:hover { border-color: var(--accent) !important; }
button.lg.stop {
    background: rgba(255,59,92,0.12) !important;
    border: 1px solid rgba(255,59,92,0.35) !important;
    border-radius: 6px !important;
    font-family: var(--mono) !important;
    font-size: 0.75rem !important;
    font-weight: 600 !important;
    letter-spacing: 0.08em !important;
    text-transform: uppercase !important;
    color: var(--danger) !important;
}
button.lg.stop:hover {
    background: rgba(255,59,92,0.22) !important;
}

/* ── Dataframe / table ── */
.dataframe table {
    background: var(--bg) !important;
    font-family: var(--mono) !important;
    font-size: 0.76rem !important;
}
.dataframe th {
    background: var(--surface2) !important;
    color: var(--muted) !important;
    font-weight: 600 !important;
    letter-spacing: 0.08em !important;
    text-transform: uppercase !important;
    border-bottom: 1px solid var(--border) !important;
    padding: 10px 14px !important;
}
.dataframe td {
    color: var(--text) !important;
    border-bottom: 1px solid var(--border) !important;
    padding: 9px 14px !important;
}
.dataframe tr:hover td { background: var(--surface2) !important; }

/* ── Section headings ── */
.section-title {
    font-family: var(--sans) !important;
    font-size: 0.68rem !important;
    font-weight: 600 !important;
    letter-spacing: 0.18em !important;
    text-transform: uppercase !important;
    color: var(--muted) !important;
    padding: 0 0 8px !important;
    border-bottom: 1px solid var(--border) !important;
    margin-bottom: 14px !important;
}

/* ── Info/description markdown ── */
.gr-markdown p, .gr-markdown li {
    font-family: var(--mono) !important;
    font-size: 0.78rem !important;
    color: #ffffff !important;
    line-height: 1.7 !important;
}
.gr-markdown strong { color: var(--text) !important; }
.gr-markdown code {
    background: var(--surface2) !important;
    padding: 1px 6px !important;
    border-radius: 4px !important;
    font-size: 0.76rem !important;
    color: var(--accent) !important;
}

/* ── Scrollbars ── */
::-webkit-scrollbar { width: 6px; height: 6px; }
::-webkit-scrollbar-track { background: var(--bg); }
::-webkit-scrollbar-thumb { background: var(--border); border-radius: 3px; }
::-webkit-scrollbar-thumb:hover { background: var(--muted); }

/* ── Sliders / range ── */
input[type=range] { accent-color: var(--accent) !important; }

/* ── Tab content padding ── */
.tabitem { padding: 20px !important; }
"""


# ─────────────────────────────────────────────────────────────────────────────
# UI
# ─────────────────────────────────────────────────────────────────────────────

with gr.Blocks(css=CSS, title="NetGuard — Anomaly Detection") as app:

    # ── Header ────────────────────────────────────────────────────────────────
    gr.HTML("""
    <div class="app-header">
        <div class="app-title">Net<span>Guard</span></div>
        <div class="app-sub">LSTM Anomaly Detection &nbsp;·&nbsp; Blockchain Audit Trail</div>
        <div class="status-pill">System Online</div>
    </div>
    """)

    with gr.Tabs():

        # ─────────────────────────────────────────────────────────────────────
        # TAB 1 — LIVE CAPTURE
        # ─────────────────────────────────────────────────────────────────────
        with gr.Tab("📡  Live Capture"):
            gr.Markdown("""
            Start a **live Wireshark capture** on any interface. Every packet is
            automatically extracted, sequenced, and scored by the LSTM.
            """)

            with gr.Row(equal_height=True):
                with gr.Column(scale=3):
                    iface_input = gr.Textbox(
                        label="Network Interface",
                        value=r"\Device\NPF_{0D60CCB5-C7B7-4026-956E-109360D66A13}",
                        placeholder=r"5  /  eth0  /  Wi-Fi  /  \Device\NPF_{...}",
                    )
                with gr.Column(scale=2):
                    bpf_input = gr.Textbox(
                        label="BPF Filter  (optional)",
                        placeholder='tcp  /  host 192.168.1.1  /  port 80',
                    )

            with gr.Row():
                btn_start  = gr.Button("▶  Start Capture",  variant="primary")
                btn_stop   = gr.Button("⏹  Stop Capture",   variant="stop")
                btn_status = gr.Button("↻  Refresh Status", variant="secondary")

            with gr.Row():
                capture_out = gr.Textbox(label="Capture Log",    lines=4, interactive=False)
                status_out  = gr.Textbox(label="Live Status",    lines=4, interactive=False)

            btn_start .click(start_capture,      inputs=[iface_input, bpf_input], outputs=capture_out)
            btn_stop  .click(stop_capture,       outputs=capture_out)
            btn_status.click(get_capture_status, outputs=status_out)

        # ─────────────────────────────────────────────────────────────────────
        # TAB 2 — MANUAL DETECTION
        # ─────────────────────────────────────────────────────────────────────
        with gr.Tab("🔬  Manual Detection"):
            gr.Markdown("""
            Submit a **single flow record** to the LSTM pipeline manually.
            Results improve as the 100-packet sequence buffer fills up — keep
            submitting records to reach a full window.
            """)

            with gr.Row(equal_height=False):

                with gr.Column(scale=1):
                    gr.HTML('<div class="section-title">Endpoints</div>')
                    with gr.Row():
                        src_ip = gr.Textbox(label="Source IP",      value="192.168.1.100")
                        dst_ip = gr.Textbox(label="Destination IP", value="10.0.0.1")

                    gr.HTML('<div class="section-title" style="margin-top:16px">Flow Metrics</div>')
                    with gr.Row():
                        duration = gr.Number(label="Duration (s)", value=10.0, minimum=0)
                        protocol = gr.Dropdown(
                            choices=[("TCP", "0"), ("UDP", "1"), ("ICMP", "2")],
                            label="Protocol", value="0",
                        )
                    with gr.Row():
                        src_bytes = gr.Number(label="Src Bytes",     value=500,   minimum=0)
                        dst_bytes = gr.Number(label="Dst Bytes",     value=1000,  minimum=0)
                    with gr.Row():
                        src_port     = gr.Number(label="Src Port",    value=54321, minimum=0, maximum=65535)
                        dst_port     = gr.Number(label="Dst Port",    value=80,    minimum=0, maximum=65535)
                    pkt_count = gr.Number(label="Packet Count", value=10, minimum=1)

                    gr.HTML('<div class="section-title" style="margin-top:16px">TCP Flags</div>')
                    with gr.Row():
                        flag_syn = gr.Radio(choices=[("0", "0"), ("1", "1")], label="SYN", value="1")
                        flag_fin = gr.Radio(choices=[("0", "0"), ("1", "1")], label="FIN", value="0")

                    btn_detect = gr.Button("Run Detection →", variant="primary")

                with gr.Column(scale=1):
                    gr.HTML('<div class="section-title">Result</div>')
                    detect_out    = gr.Textbox(label="", lines=14, interactive=False)
                    detect_status = gr.Textbox(label="Status", lines=1, interactive=False)

            btn_detect.click(
                detect_anomaly,
                inputs=[duration, protocol, src_bytes, dst_bytes,
                        src_port, dst_port, pkt_count, flag_syn, flag_fin,
                        src_ip, dst_ip],
                outputs=[detect_out, detect_status],
            )

        # ─────────────────────────────────────────────────────────────────────
        # TAB 3 — ANOMALY LOG
        # ─────────────────────────────────────────────────────────────────────
        with gr.Tab("📋  Anomaly Log"):
            gr.Markdown("""
            All detected anomalies are **permanently logged to the blockchain**.
            Load this session's events or browse the full audit trail.
            """)

            with gr.Row():
                btn_session = gr.Button("↻  This Session",   variant="primary")
                btn_all     = gr.Button("📚  All Records",   variant="secondary")
                btn_stats   = gr.Button("📊  Network Stats", variant="secondary")

            log_status  = gr.Textbox(label="", value="Click 'This Session' to load.", lines=1, interactive=False)
            anomaly_df  = gr.Dataframe(
                label="Blockchain Audit Log",
                headers=["ID", "Timestamp", "Source IP", "Dest IP", "Type", "Sev"],
                interactive=False, wrap=True,
            )
            stats_out   = gr.Textbox(label="Network Statistics", lines=9, interactive=False)

            def _session(): df, msg = load_anomalies(True);  return df, msg
            def _all():     df, msg = load_anomalies(False); return df, msg

            btn_session.click(_session,          outputs=[anomaly_df, log_status])
            btn_all    .click(_all,              outputs=[anomaly_df, log_status])
            btn_stats  .click(get_network_stats, outputs=stats_out)

            # ── Inject test attacks ──────────────────────────────────────────
            gr.HTML('<hr style="border-color:var(--border);margin:24px 0 20px">')
            gr.HTML('<div class="section-title">Demo — Inject Synthetic Attacks</div>')
            gr.Markdown("""
            Fills the LSTM buffer with a synthetic attack pattern and logs a **real
            blockchain transaction** — no live capture required. Use this to
            demonstrate the full detection pipeline to an examiner.
            """)
            with gr.Row():
                attack_drop = gr.Dropdown(
                    choices=["all", "port_scan", "dos", "icmp", "exfil"],
                    value="all", label="Attack Type", scale=1,
                )
                btn_inject = gr.Button("🚨  Inject Attack", variant="stop", scale=1)
            inject_out = gr.Textbox(label="Injection Result", lines=8, interactive=False)
            btn_inject.click(inject_attacks, inputs=[attack_drop], outputs=inject_out)

        
       


if __name__ == "__main__":
    app.launch(server_name="127.0.0.1", server_port=7860)

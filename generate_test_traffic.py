# generate_test_traffic.py  (run from project root)
# ─────────────────────────────────────────────────
# Run this WHILE Wireshark is capturing AND Flask + Gradio are running.
# Each attack pattern will appear in Wireshark AND trigger the LSTM.

import socket, time, subprocess, sys, threading

TARGET = "127.0.0.1"

def section(title):
    print(f"\n{'='*50}")
    print(f"  {title}")
    print(f"{'='*50}")
    time.sleep(2)   # pause so attacks are clearly separated in Wireshark

def port_scan():
    section("PORT SCAN  →  Wireshark filter: tcp.flags.syn==1 && tcp.flags.ack==0")
    print("Scanning ports 1–200 with SYN packets...")
    for port in range(1, 201):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.03)
            s.connect_ex((TARGET, port))
            s.close()
        except Exception:
            pass
    print("✅ Port scan complete — check Wireshark for SYN burst")

def icmp_flood():
    section("ICMP FLOOD  →  Wireshark filter: icmp")
    print("Sending 300 ICMP pings rapidly...")
    flag = "-n" if sys.platform == "win32" else "-c"
    subprocess.run(["ping", flag, "300", "-w", "1", TARGET],
                   capture_output=True)
    print("✅ ICMP flood complete — check Wireshark for ping burst")

def large_upload():
    section("DATA EXFIL  →  Wireshark filter: tcp.dstport==9999")
    print("Sending 5MB to port 9999 (suspicious exfil port)...")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((TARGET, 9999))
        s.sendall(b"EXFIL_DATA" * 500_000)   # ~5 MB
        s.close()
    except Exception as e:
        # Expected if no listener — packet still appears in Wireshark
        print(f"  (connection refused — expected: {e})")
    print("✅ Exfil sim complete — check Wireshark for large TCP stream")

def normal_traffic():
    section("NORMAL TRAFFIC  →  Wireshark filter: tcp.dstport==80")
    print("Sending 20 normal HTTP-like requests...")
    import urllib.request
    for _ in range(20):
        try:
            urllib.request.urlopen("http://example.com", timeout=3)
        except Exception:
            pass
        time.sleep(0.3)
    print("✅ Normal traffic complete — should NOT trigger anomaly")

if __name__ == "__main__":
    print("Starting test traffic generation...")
    print("Make sure Wireshark is already capturing on your interface!")
    time.sleep(3)

    normal_traffic()   # baseline — no alert expected
    port_scan()        # alert expected: Port_Scan
    icmp_flood()       # alert expected: ICMP_Flood
    large_upload()     # alert expected: Data_Exfiltration

    print("\n✅ All test patterns complete.")
    print("Now check:")
    print("  1. Wireshark — apply filters from each section above")
    print("  2. Gradio    — Anomaly History tab should show new entries")
    print("  3. Ganache   — Transactions tab should show new blocks")
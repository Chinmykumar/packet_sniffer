#!/usr/bin/env python3
"""
Secure Network Packet Analyzer (single-file)

Usage:
    sudo python3 secure_packet_analyzer.py --iface eth0

Dependencies:
    pip install scapy matplotlib python-dateutil
"""

import argparse
import json
import threading
import time
from collections import Counter, defaultdict, deque
from datetime import datetime
from dateutil import tz
import os
import sys
import traceback

# Scapy imports
from scapy.all import sniff, TCP, UDP, ICMP, IP, Raw, DNS, DNSQR, conf

# Matplotlib for visualization
import matplotlib.pyplot as plt
import matplotlib.animation as animation

# ---- Configuration / thresholds ----
PACKET_WINDOW_SECONDS = 10          # sliding window for rate calculations
PPS_ALERT_THRESHOLD = 200           # packets per second overall -> alert (adjust to environment)
PER_IP_PPS_THRESHOLD = 100          # packets per second from a single IP -> possible DDoS
SYN_RATE_THRESHOLD = 50             # SYNs per second from single IP -> SYN flood candidate
REPEATED_CONN_THRESHOLD = 20        # repeated attempts to same port from same IP within window
UNUSUAL_PACKET_SIZE_THRESHOLD = 1500  # bytes (above this flagged) - adjust to network MTU
SMALL_PACKET_THRESHOLD = 40        # bytes (too small) - potential malformed
TOP_TALKERS_N = 8

ALERT_LOGFILE = "alerts.log"

# ---- Runtime structures ----
lock = threading.Lock()
packet_times = deque()  # (timestamp, src, dst, proto, length)
per_ip_times = defaultdict(deque)  # ip -> deque of timestamps
per_ip_syns = defaultdict(deque)   # ip -> deque of SYN timestamps
per_ip_port_hits = defaultdict(lambda: defaultdict(deque))  # ip -> port -> deque timestamps
protocol_counter = Counter()
top_talkers = Counter()
malformed_count = 0

# timezone
local_tz = tz.tzlocal()

# ensure logfile
def log_alert(alert_dict):
    alert_dict['detected_at'] = datetime.now(local_tz).isoformat()
    line = json.dumps(alert_dict)
    with lock:
        with open(ALERT_LOGFILE, "a") as f:
            f.write(line + "\n")
    # also print concise text
    print("[ALERT] {}: {}".format(alert_dict['type'], alert_dict.get('message', '') ))

# helper to add packet
def register_packet(pkt_time, src, dst, proto_name, length, extra=None):
    with lock:
        packet_times.append(pkt_time)
        per_ip_times[src].append(pkt_time)
        top_talkers[src] += 1
        protocol_counter[proto_name] += 1
        # trim old entries
        cutoff = pkt_time - PACKET_WINDOW_SECONDS
        # global
        while packet_times and packet_times[0] < cutoff:
            packet_times.popleft()
        # per ip
        dq = per_ip_times[src]
        while dq and dq[0] < cutoff:
            dq.popleft()
        # per-ip port hits trimming is handled where used
        # per-ip syns trimmed in check

# detection checks
def run_detection_checks(src, dst, pkt_time, pkt_len, tcp_layer):
    # overall PPS
    with lock:
        now = pkt_time
        cutoff = now - PACKET_WINDOW_SECONDS
        global_pps = len(packet_times) / (PACKET_WINDOW_SECONDS or 1)
    if global_pps > PPS_ALERT_THRESHOLD:
        log_alert({
            "type": "High overall packet rate",
            "pps": global_pps,
            "message": f"Overall packet rate {global_pps:.1f} pps exceeds threshold {PPS_ALERT_THRESHOLD}"
        })

    # per-ip pps
    with lock:
        ip_dq = per_ip_times[src]
        ip_pps = len(ip_dq) / (PACKET_WINDOW_SECONDS or 1)
    if ip_pps > PER_IP_PPS_THRESHOLD:
        log_alert({
            "type": "High per-IP packet rate",
            "source_ip": src,
            "pps": ip_pps,
            "message": f"{src} sending {ip_pps:.1f} pps (> {PER_IP_PPS_THRESHOLD}) - possible DDoS"
        })

    # SYN flood detection
    if tcp_layer is not None:
        flags = tcp_layer.flags
        # TCP SYN without ACK (S flag set, A clear)
        if flags & 0x02 and not (flags & 0x10):
            with lock:
                per_ip_syns[src].append(pkt_time)
                # trim
                cutoff_syn = pkt_time - PACKET_WINDOW_SECONDS
                while per_ip_syns[src] and per_ip_syns[src][0] < cutoff_syn:
                    per_ip_syns[src].popleft()
                syn_rate = len(per_ip_syns[src]) / (PACKET_WINDOW_SECONDS or 1)
            if syn_rate > SYN_RATE_THRESHOLD:
                log_alert({
                    "type": "SYN flood candidate",
                    "source_ip": src,
                    "syns_per_sec": syn_rate,
                    "message": f"{src} sending {syn_rate:.1f} SYNs/sec"
                })

        # repeated connection attempts to specific port
        dst_port = tcp_layer.dport
        with lock:
            dqport = per_ip_port_hits[src][dst_port]
            dqport.append(pkt_time)
            cutoff_port = pkt_time - PACKET_WINDOW_SECONDS
            while dqport and dqport[0] < cutoff_port:
                dqport.popleft()
            hits = len(dqport)
        if hits >= REPEATED_CONN_THRESHOLD:
            log_alert({
                "type": "Port probe / repeated connection",
                "source_ip": src,
                "dest_port": dst_port,
                "hits": hits,
                "message": f"{src} hit port {dst_port} {hits} times in last {PACKET_WINDOW_SECONDS} seconds"
            })

    # malformed / odd size
    if pkt_len >= UNUSUAL_PACKET_SIZE_THRESHOLD:
        log_alert({
            "type": "Large packet",
            "source_ip": src,
            "dest_ip": dst,
            "length": pkt_len,
            "message": f"Packet length {pkt_len} >= {UNUSUAL_PACKET_SIZE_THRESHOLD}"
        })
    if pkt_len <= SMALL_PACKET_THRESHOLD:
        log_alert({
            "type": "Small packet",
            "source_ip": src,
            "dest_ip": dst,
            "length": pkt_len,
            "message": f"Packet length {pkt_len} <= {SMALL_PACKET_THRESHOLD}"
        })

# packet handler called by Scapy
def packet_handler(pkt):
    pkt_time = time.time()
    try:
        if IP not in pkt:
            # non-IP (ARP etc)
            proto_name = pkt.name if hasattr(pkt, 'name') else 'NON-IP'
            src = pkt.src if hasattr(pkt, 'src') else 'UNKNOWN'
            dst = pkt.dst if hasattr(pkt, 'dst') else 'UNKNOWN'
            length = len(pkt)
            register_packet(pkt_time, src, dst, proto_name, length)
            return
        ip_layer = pkt[IP]
        src = ip_layer.src
        dst = ip_layer.dst
        length = len(pkt)
        proto_name = "OTHER"
        tcp_layer = None
        # detect protocol
        if pkt.haslayer(TCP):
            tcp_layer = pkt[TCP]
            proto_name = "TCP"
            # try to detect HTTP: presence of Raw payload with HTTP-like
            if pkt.haslayer(Raw):
                raw = pkt[Raw].load
                if raw.startswith(b"GET") or raw.startswith(b"POST") or b"HTTP/" in raw:
                    proto_name = "HTTP"
        elif pkt.haslayer(UDP):
            proto_name = "UDP"
            if pkt.haslayer(DNS):
                proto_name = "DNS"
        elif pkt.haslayer(ICMP):
            proto_name = "ICMP"
        register_packet(pkt_time, src, dst, proto_name, length)
        # run detection heuristics
        run_detection_checks(src, dst, pkt_time, length, tcp_layer)

    except Exception as e:
        # count malformed
        global malformed_count
        malformed_count += 1
        # log malformed packet
        log_alert({
            "type": "Malformed packet / exception",
            "exception": str(e),
            "traceback": traceback.format_exc()[:1000],
            "message": "Exception while parsing packet (possible malformed)"
        })

# ---- Visualization components ----
fig = plt.figure(figsize=(10,6))
ax1 = plt.subplot2grid((3,2),(0,0),colspan=2)  # PPS chart
ax2 = plt.subplot2grid((3,2),(1,0))            # top talkers
ax3 = plt.subplot2grid((3,2),(1,1))            # protocol pie
ax4 = plt.subplot2grid((3,2),(2,0),colspan=2)  # summary text

pps_history = deque(maxlen=60)  # store recent pps values
pps_times = deque(maxlen=60)

def animate(frame):
    now = time.time()
    # compute PPS
    with lock:
        cutoff = now - PACKET_WINDOW_SECONDS
        pts_in_window = [t for t in packet_times if t >= cutoff]
        pps = len(pts_in_window) / (PACKET_WINDOW_SECONDS or 1)
        pps_history.append(pps)
        pps_times.append(datetime.now(local_tz))
        # top talkers snapshot
        top = top_talkers.most_common(TOP_TALKERS_N)
        protocols = dict(protocol_counter)
        malformed = malformed_count
    # PPS plot
    ax1.clear()
    ax1.plot(list(range(len(pps_history))), list(pps_history))
    ax1.set_title("Packets per second (sliding window {}s)".format(PACKET_WINDOW_SECONDS))
    ax1.set_ylabel("pps")
    ax1.set_xlabel("recent ticks")
    ax1.grid(True)
    # Top talkers
    ax2.clear()
    if top:
        ips, counts = zip(*top)
        ax2.barh(list(ips)[::-1], list(counts)[::-1])
        ax2.set_title("Top talkers (source IPs)")
    else:
        ax2.text(0.5,0.5,"No traffic yet", ha='center')
    # Protocol pie
    ax3.clear()
    labels = list(protocols.keys())
    sizes = list(protocols.values())
    if sum(sizes) > 0:
        ax3.pie(sizes, labels=labels, autopct='%1.1f%%', startangle=140)
        ax3.set_title("Protocol distribution")
    else:
        ax3.text(0.5,0.5,"No protocols yet", ha='center')
    # summary info
    ax4.clear()
    text = [
        f"Total unique talkers: {len(top_talkers)}",
        f"Malformed packet count: {malformed}",
        f"Total protocol counts: {sum(protocols.values())}",
        f"Alerts log: {os.path.abspath(ALERT_LOGFILE)}",
        f"Config: PPS_alert={PPS_ALERT_THRESHOLD}, per_ip_pps={PER_IP_PPS_THRESHOLD}, syn_rate={SYN_RATE_THRESHOLD}"
    ]
    ax4.axis('off')
    ax4.text(0, 0.9, "\n".join(text), fontsize=10, family='monospace')

# ---- CLI & runner ----
def start_sniffing(interface, bpf_filter):
    print(f"Starting sniff on {interface} with filter '{bpf_filter}'. Press Ctrl+C to stop.")
    # scapy default config adjustments
    conf.sniff_promisc = True
    sniff(iface=interface, prn=packet_handler, store=0, filter=bpf_filter)

def main():
    parser = argparse.ArgumentParser(description="Secure Network Packet Analyzer")
    parser.add_argument("--iface", "-i", required=True, help="Network interface to sniff on (e.g., eth0)")
    parser.add_argument("--filter", "-f", default="", help="BPF filter for sniff (optional)")
    parser.add_argument("--no-ui", action="store_true", help="Disable live matplotlib UI (headless mode)")
    args = parser.parse_args()

    # clear log
    open(ALERT_LOGFILE, "a").close()
    # start sniffing in separate thread
    t = threading.Thread(target=start_sniffing, args=(args.iface, args.filter), daemon=True)
    t.start()

    if args.no_ui:
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("Stopping capture.")
            sys.exit(0)
    else:
        ani = animation.FuncAnimation(fig, animate, interval=1000)
        plt.tight_layout()
        try:
            plt.show()
        except KeyboardInterrupt:
            print("Stopping.")
            sys.exit(0)

if __name__ == "__main__":
    main()

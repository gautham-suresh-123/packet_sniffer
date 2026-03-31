import os, sys, time, threading
from datetime import datetime
from collections import defaultdict

# Dependency Check
try:
    __import__("scapy")
except ImportError:
    print("[!] Missing: pip install scapy"); sys.exit(1)

from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw, get_if_list, conf

#  CONSTANTS

PORT_NAMES = {
    21:"FTP", 22:"SSH", 23:"Telnet", 25:"SMTP", 53:"DNS",
    80:"HTTP", 110:"POP3", 143:"IMAP", 443:"HTTPS", 445:"SMB",
    3306:"MySQL", 3389:"RDP", 4444:"Metasploit", 8080:"HTTP-Alt"
}
SUSPICIOUS_PORTS = {23, 445, 4444, 6667, 1337, 31337}

#  GLOBAL STATE

packets    = []
alerts     = []
stats      = {"total":0,"tcp":0,"udp":0,"icmp":0,"dns":0,"http":0,"other":0}
ip_ports   = defaultdict(set)
syn_count  = defaultdict(int)
lock       = threading.Lock()
start_time = None

#  ALERT SYSTEM

def raise_alert(atype, src, detail):
    """Record and print a security alert."""
    entry = {"time": datetime.now().strftime("%H:%M:%S"),
             "type": atype, "src": src, "detail": detail}
    alerts.append(entry)
    print(f"\n  *** ALERT [{atype}]  IP: {src}  ->  {detail}\n")

#  THREAT DETECTION

def detect_threats(src_ip, dst_port, flags):
    """
    Three threat detections:
      1. Port Scan  - one IP probing many ports
      2. SYN Flood  - one IP sending many SYN packets
      3. Suspicious Port - known dangerous port accessed
    """
    # Port Scan: same IP hitting 15+ different ports
    ip_ports[src_ip].add(dst_port)
    if len(ip_ports[src_ip]) == 15:
        raise_alert("PORT SCAN", src_ip,
                    f"Probing {len(ip_ports[src_ip])} different ports")

    # SYN Flood: 80+ SYN-only packets from same IP
    if flags and "S" in str(flags) and "A" not in str(flags):
        syn_count[src_ip] += 1
        if syn_count[src_ip] == 80:
            raise_alert("SYN FLOOD", src_ip,
                        f"{syn_count[src_ip]} SYN packets detected")

    # Suspicious port access
    if dst_port in SUSPICIOUS_PORTS:
        svc = PORT_NAMES.get(dst_port, "Unknown")
        raise_alert("SUSPICIOUS PORT", src_ip,
                    f"Traffic on high-risk port {dst_port} ({svc})")

#  PACKET PARSER

def parse_packet(pkt):
    """
    Decode packet layers and return a summary dict.
    Handles: IP, TCP, UDP, ICMP, DNS, HTTP
    """
    p = {
        "time":     datetime.now().strftime("%H:%M:%S.%f")[:12],
        "proto":    "OTHER",
        "src_ip":   "?", "dst_ip": "?",
        "src_port": "-", "dst_port": "-",
        "flags":    "", "length": len(pkt), "info": ""
    }

    # Layer 3: IP
    if pkt.haslayer(IP):
        p["src_ip"] = pkt[IP].src
        p["dst_ip"] = pkt[IP].dst

    # Layer 4: ICMP
    if pkt.haslayer(ICMP):
        p["proto"] = "ICMP"
        p["info"]  = f"Type={pkt[ICMP].type} Code={pkt[ICMP].code}"
        stats["icmp"] += 1

    # Layer 4: UDP (+ DNS inside)
    elif pkt.haslayer(UDP):
        p["proto"]    = "UDP"
        p["src_port"] = pkt[UDP].sport
        p["dst_port"] = pkt[UDP].dport
        stats["udp"] += 1
        if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
            p["proto"] = "DNS"
            p["info"]  = "Query: " + pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
            stats["dns"] += 1

    # Layer 4: TCP (+ HTTP inside)
    elif pkt.haslayer(TCP):
        p["proto"]    = "TCP"
        p["src_port"] = pkt[TCP].sport
        p["dst_port"] = pkt[TCP].dport
        p["flags"]    = str(pkt[TCP].flags)
        stats["tcp"] += 1

        # HTTP detection on port 80/8080
        if pkt[TCP].dport in [80, 8080] or pkt[TCP].sport in [80, 8080]:
            p["proto"] = "HTTP"
            stats["http"] += 1
            if pkt.haslayer(Raw):
                raw = pkt[Raw].load.decode(errors="ignore")
                for method in ["GET ", "POST ", "PUT ", "HTTP/"]:
                    if raw.startswith(method):
                        p["info"] = raw.split("\r\n")[0][:60]
                        break

        # Service name hint
        svc = PORT_NAMES.get(pkt[TCP].dport, "")
        if svc and not p["info"]: p["info"] = svc

        # Run threat detection on TCP packets
        detect_threats(p["src_ip"], pkt[TCP].dport, p["flags"])

    else:
        stats["other"] += 1

    return p

#  PACKET CALLBACK (called per captured packet)

def handle_packet(pkt):
    """Called by scapy for every captured packet."""
    with lock:
        stats["total"] += 1
        num = stats["total"]

    p = parse_packet(pkt)

    with lock:
        packets.append(p)

    flags = f"[{p['flags']}] " if p["flags"] else ""
    print(f"  {num:>4}  {p['time']}  {p['proto']:<6}  "
          f"{p['src_ip']:>15} -> {p['dst_ip']:<15}  "
          f"{str(p['src_port']):>5}->{str(p['dst_port']):<5}  "
          f"{flags}{p['info']}")

#  SAVE LOG TO TEXT FILE

def save_log():
    """Save all captured packets and alerts to a .txt log file."""
    elapsed = round((datetime.now() - start_time).total_seconds(), 1)
    fname   = f"sniff_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"

    with open(fname, "w") as f:
        f.write("=" * 60 + "\n")
        f.write("  NETWORK PACKET SNIFFER - Session Log\n")
        f.write("  Subject: Network and Wireless Security\n")
        f.write("=" * 60 + "\n\n")
        f.write(f"  Started  : {start_time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"  Duration : {elapsed}s\n")
        f.write(f"  Total    : {stats['total']} packets\n")
        f.write(f"  TCP:{stats['tcp']}  UDP:{stats['udp']}  "
                f"ICMP:{stats['icmp']}  DNS:{stats['dns']}  "
                f"HTTP:{stats['http']}  Alerts:{len(alerts)}\n\n")

        f.write("-" * 60 + "\n")
        f.write(f"  {'#':<5} {'TIME':<13} {'PROTO':<7} "
                f"{'SRC IP':<17} {'DST IP':<17} INFO\n")
        f.write("-" * 60 + "\n")
        for i, p in enumerate(packets, 1):
            f.write(f"  {i:<5} {p['time']:<13} {p['proto']:<7} "
                    f"{p['src_ip']:<17} {p['dst_ip']:<17} {p['info']}\n")

        if alerts:
            f.write("\n" + "=" * 60 + "\n")
            f.write("  SECURITY ALERTS\n")
            f.write("=" * 60 + "\n\n")
            for a in alerts:
                f.write(f"  [{a['time']}] {a['type']}"
                        f"  IP: {a['src']}  ->  {a['detail']}\n")

    print(f"\n  [OK] Log saved: {fname}")
    return elapsed

#  SESSION SUMMARY

def print_summary(elapsed):
    print("\n" + "=" * 55)
    print("  SESSION SUMMARY")
    print("=" * 55)
    print(f"  Total Packets : {stats['total']}")
    print(f"  TCP           : {stats['tcp']}")
    print(f"  UDP           : {stats['udp']}")
    print(f"  ICMP          : {stats['icmp']}")
    print(f"  DNS           : {stats['dns']}")
    print(f"  HTTP          : {stats['http']}")
    print(f"  Other         : {stats['other']}")
    print(f"  Alerts        : {len(alerts)}")
    print(f"  Duration      : {elapsed}s")
    if alerts:
        print("\n  -- Alerts --")
        for a in alerts:
            print(f"  [{a['time']}] {a['type']:<20}  {a['src']} -> {a['detail']}")
    print("=" * 55 + "\n")

#  CLI MENU

def menu():
    print("\n" + "=" * 55)
    print("  NETWORK PACKET SNIFFER")
    print("  Subject : Network and Wireless Security")
    print("  Project : #57 - Packet Sniffer")
    print("=" * 55)
    print("\n  NOTE: Use only on networks you own or have permission to monitor.\n")

    ifaces = get_if_list()
    print("  Available Interfaces:")
    for i, iface in enumerate(ifaces, 1):
        print(f"    [{i}] {iface}")

    c = input("\n  Select interface number (Enter = default): ").strip()
    iface = ifaces[int(c)-1] if c.isdigit() and 1 <= int(c) <= len(ifaces) else conf.iface
    print(f"  Using: {iface}")

    n = input("  Max packets to capture (Enter = 100): ").strip()
    count = int(n) if n.isdigit() else 100

    t = input("  Time limit in seconds  (Enter = none): ").strip()
    dur = int(t) if t.isdigit() else None

    return iface, count, dur

#  ENTRY POINT

if __name__ == "__main__":
    iface, max_pkts, duration = menu()
    start_time = datetime.now()

    print(f"\n  Interface : {iface}")
    print(f"  Capturing : {max_pkts} packets")
    print(f"  Started   : {start_time.strftime('%H:%M:%S')}")
    print("  Press Ctrl+C to stop early\n")
    print("  " + "-" * 75)
    print(f"  {'#':>4}  {'TIME':<13}  {'PROTO':<6}  "
          f"{'SRC':>15}    {'DST':<15}  PORTS       INFO")
    print("  " + "-" * 75)

    try:
        sniff(iface=iface, prn=handle_packet,
              count=max_pkts, timeout=duration, store=False)
    except KeyboardInterrupt:
        pass

    elapsed = save_log()
    print_summary(elapsed)
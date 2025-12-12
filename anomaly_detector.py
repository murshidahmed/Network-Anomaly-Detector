#importing the required libraries
import sys
import time
from scapy.all import rdpcap, TCP, UDP, IP
import pandas as pd

# packets from same src in TIME_WINDOW -> anomaly
PACKETS_PER_WINDOW = 100
# unique dst ports by same src in TIME_WINDOW -> port scan
PORTS_PER_WINDOW = 20
# bytes -> large packet
LARGE_PACKET_SIZE = 1200
# seconds for aggregation window
TIME_WINDOW = 10

#file where all the alerts will be saved
LOGFILE = "alerts.log"

# Creates a timestamp and writes the alert to both terminal and log file
def log_alert(msg):
    t = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    line = f"{t} [ALERT] {msg}"
    print(line)
    with open(LOGFILE, "a") as f:
        f.write(line + "\n")

# Loads the PCAP file and prints how many packets were captured
def load_pcap(pcap_path):
    print(f"Loading PCAP: {pcap_path} ...")
    pkts = rdpcap(pcap_path)
    print(f"Total packets loaded: {len(pkts)}")
    return pkts

# Converts raw packets into a clean DataFrame
def extract(pkts):
    rows = []
    for p in pkts:

        if not p.haslayer(IP):
            continue
        ts = float(p.time)
        src = p[IP].src
        dst = p[IP].dst
        length = len(p)
        proto = None
        sport = None
        dport = None
        flags = None
        if p.haslayer(TCP):
            proto = "TCP"
            sport = int(p[TCP].sport)
            dport = int(p[TCP].dport)
            flags = str(p[TCP].flags)
        elif p.haslayer(UDP):
            proto = "UDP"
            sport = int(p[UDP].sport)
            dport = int(p[UDP].dport)
        else:
            proto = "OTHER"
        rows.append({
            "time": ts,
            "src": src,
            "dst": dst,
            "sport": sport,
            "dport": dport,
            "protocol": proto,
            "length": length,
            "flags": flags
        })
    df = pd.DataFrame(rows)
    return df

# If no IP packets exist, just exit
def detect_rules(df):
    if df.empty:
        print("No IP packets found in PCAP.")
        return

    # Sort by time
    df = df.sort_values("time").reset_index(drop=True)

    # create time windows
    df['window'] = (df['time'] // TIME_WINDOW).astype(int)

    # Rule 1: Too many packets from the same IP
    grp = df.groupby(['src', 'window']).size().reset_index(name='count')
    for _, row in grp.iterrows():
        if row['count'] >= PACKETS_PER_WINDOW:
            log_alert(f"High packet rate: {row['src']} sent {row['count']} packets in {TIME_WINDOW}s window")

    # Rule 2: Possible port scanning
    ports = df.dropna(subset=['dport']).groupby(['src','window'])['dport'].nunique().reset_index(name='unique_ports')
    for _, row in ports.iterrows():
        if row['unique_ports'] >= PORTS_PER_WINDOW:
            log_alert(f"Possible port scan: {row['src']} scanned {row['unique_ports']} unique ports in {TIME_WINDOW}s")

    # Rule 3: Large packet detection
    large_pkts = df[df['length'] >= LARGE_PACKET_SIZE]
    for _, row in large_pkts.iterrows():
        log_alert(f"Large packet: {row['src']} -> {row['dst']} size={row['length']} bytes proto={row['protocol']}")

    # Rule 4: Detect SYN flood attack
    # Count SYN flags (for TCP only)
    tcp_df = df[df['protocol']=='TCP'].copy()
    if not tcp_df.empty:

        # Mark which packets are SYN
        tcp_df['is_syn'] = tcp_df['flags'].fillna('').apply(lambda x: 'S' in x.upper())

        # Count SYN packets per window for each source
        syn_counts = tcp_df.groupby(['src','window'])['is_syn'].sum().reset_index(name='syns')

        # Mark which packets are ACK
        tcp_df['is_ack'] = tcp_df['flags'].fillna('').apply(lambda x: 'A' in x.upper())

        # Count ACK packets per window
        ack_counts = tcp_df.groupby(['src','window'])['is_ack'].sum().reset_index(name='acks')

        # Combine SYN and ACK counts together
        merged = pd.merge(syn_counts, ack_counts, on=['src','window'], how='left').fillna(0)

        # Detect SYN flood pattern
        for _, r in merged.iterrows():
            if r['syns'] >= 50 and r['acks'] <= (r['syns'] * 0.2):
                log_alert(f"Possible SYN flood: {r['src']} sent {int(r['syns'])} SYNs and only {int(r['acks'])} ACKs in {TIME_WINDOW}s")

    print("Rule-based detection completed.")

def main():
    # Ensure user provides a PCAP filename
    if len(sys.argv) < 2:
        print("Usage: python anomaly_rule_based.py sample_traffic.pcap")
        sys.exit(1)

    pcap_path = sys.argv[1]

    # Step 1: Load the PCAP
    pkts = load_pcap(pcap_path)

    # Step 2: Extract useful data from packets
    df = extract(pkts)
    print("Extracted packets into DataFrame. Rows:", len(df))

    # Step 3: Apply all detection rules
    detect_rules(df)
    print("Alerts saved to", LOGFILE)

if __name__ == "__main__":
    main()

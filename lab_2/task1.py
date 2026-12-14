"""
Network Security - Lab 2, Task 1: Who Is Behind the NAT?
Isolates all TCP connections originating from the administrator's workstation behind a NAT
using passive OS fingerprinting (p0f-style SYN signature analysis) and reconstructs
the fragmented 48-character authentication token from HTTP X-Trace headers.
"""

from scapy.all import rdpcap, TCP, IP, Raw
import re

PCAP_FILE = "capture-7.pcap"

print(f"[*] Loading packet capture '{PCAP_FILE}'...")
try:
    packets = rdpcap(PCAP_FILE)
except FileNotFoundError:
    exit(f"[-] Error: file '{PCAP_FILE}' not found.")


def get_signature(pkt):
    """
    Extracts a 5-feature p0f-style SYN signature from an IP/TCP packet.
    Using both option values (MSS, WScale) and the exact sequence of TCP options
    prevents collisions with other hosts sharing default OS parameters.
    """
    opt_order = []
    mss = None
    wscale = None

    for opt in pkt[TCP].options:
        opt_name = opt[0]
        opt_order.append(opt_name)  # Preserve exact option ordering 
        if opt_name == "MSS":
            mss = opt[1]
        elif opt_name == "WScale":
            wscale = opt[1]

    return {
        "ttl": pkt[IP].ttl,
        "window": pkt[TCP].window,
        "mss": mss,
        "wscale": wscale,
        "opt_order": tuple(opt_order),  # Stored as a tuple for exact, hashable comparison
    }


# Step 1 (Anchoring): Locate the single POST /admin/login request to identify
# the NAT-translated source port assigned to the administrator's session.
admin_sport = None
for pkt in packets:
    if pkt.haslayer(TCP) and pkt.haslayer(Raw):
        payload = pkt[Raw].load.decode("utf-8", errors="ignore")
        if "POST /admin/login" in payload:
            admin_sport = pkt[TCP].sport
            print(f"[+] Admin login found! NAT source port: {admin_sport}")
            break

if not admin_sport:
    exit("[-] Error: POST /admin/login request not found in capture.")

# Step 2 (Signature Extraction): Find the initial SYN packet (flags == 'S', excluding SYN-ACK)
# belonging to the anchor connection and build the administrator's SYN signature.
admin_signature = None
for pkt in packets:
    if pkt.haslayer(TCP) and pkt.haslayer(IP) and pkt[TCP].flags == "S":
        if pkt[TCP].sport == admin_sport:
            admin_signature = get_signature(pkt)
            print(
                f"[+] Anchor SYN signature acquired: "
                f"TTL={admin_signature['ttl']}, Win={admin_signature['window']}, "
                f"MSS={admin_signature['mss']}, WS={admin_signature['wscale']}, "
                f"Opts={admin_signature['opt_order']}"
            )
            break

if not admin_signature:
    exit("[-] Error: Initial SYN packet for the anchor session not found.")

# Step 3 (Host Isolation): Scan all initial SYN packets across the capture and collect
# every NAT source port whose connection matches the administrator's exact SYN signature.
admin_ports = set()
for pkt in packets:
    if pkt.haslayer(TCP) and pkt.haslayer(IP) and pkt[TCP].flags == "S":
        if get_signature(pkt) == admin_signature:
            admin_ports.add(pkt[TCP].sport)

print(f"[+] Identified {len(admin_ports)} connections originating from the admin's PC.")

# Step 4 (Fragment Extraction): Inspect HTTP payloads sent from the isolated source ports
# and extract the indexed token chunks from the 'X-Trace: <n>-<6 hex digits>' headers.
x_traces = {}
for pkt in packets:
    if pkt.haslayer(TCP) and pkt.haslayer(Raw) and pkt[TCP].sport in admin_ports:
        payload = pkt[Raw].load.decode("utf-8", errors="ignore")
        match = re.search(r"X-Trace:\s*(\d)-([a-fA-F0-9]{6})", payload)
        if match:
            index = int(match.group(1))
            fragment = match.group(2)
            x_traces[index] = fragment

# Step 5 (Token Reconstruction): Sort the 8 fragments by their index (1..8) and join them.
print("[*] Reconstructing final token...")
if len(x_traces) == 8:
    token = "".join(x_traces[n] for n in sorted(x_traces.keys()))
    print(f"\n[SUCCESS] Flag:\nnetsec{{{token}}}\n")
else:
    print(f"[-] Incomplete token: found {len(x_traces)} out of 8 fragments.")

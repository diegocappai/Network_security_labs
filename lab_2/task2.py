"""
Network Security - Lab 2, Task 2: Which App Is Calling Home?
Automates the identification of malware Command-and-Control (C2) traffic in a PCAP
using a two-stage TLS fingerprinting workflow (JA4) and reconstructs the flag
from Domain Generation Algorithm (DGA) Server Name Indication (SNI) subdomains.
"""

import sys
import pyshark


def solve(file_pcap: str, c2_domain: str = "syncbridge.example") -> str:
    """
    Extracts the malware's JA4 fingerprint from its initial connection to the known C2 server,
    isolates all TLS ClientHello packets sharing that fingerprint, and concatenates the
    first 6-character hex label of each SNI field in capture order.
    """
    # Step 1: Filter TLS ClientHello packets (handshake.type == 1) directed to the known C2 domain
    # in order to acquire the malware client's unique JA4 TLS fingerprint.
    cap_c2 = pyshark.FileCapture(
        file_pcap,
        display_filter=f'tls.handshake.type == 1 && tls.handshake.extensions_server_name contains "{c2_domain}"',
    )

    ja4_malware = None
    for pkt in cap_c2:
        try:
            ja4_malware = pkt.tls.handshake_ja4
            break
        except AttributeError:
            continue
    cap_c2.close()

    if not ja4_malware:
        raise RuntimeError(f"Unable to extract JA4 fingerprint for C2 domain: {c2_domain}")

    print(f"[+] Malware JA4 fingerprint identified: {ja4_malware}")

    # Step 2: Scan the entire capture for all TLS ClientHello packets matching the malware's JA4
    # fingerprint, isolating the 8 DGA beacon connections from legitimate background traffic.
    cap_malware = pyshark.FileCapture(
        file_pcap,
        display_filter=f'tls.handshake.type == 1 && tls.handshake.ja4 == "{ja4_malware}"',
    )

    # Step 3: Parse the SNI extension of each isolated ClientHello in strict capture order
    # and extract the leading subdomain label (the 6 hexadecimal characters before the first dot).
    labels = []
    for pkt in cap_malware:
        try:
            sni = pkt.tls.handshake_extensions_server_name
            labels.append(sni.split(".")[0])
        except AttributeError:
            continue
    cap_malware.close()

    token = "".join(labels)
    return f"netsec{{{token}}}"


if __name__ == "__main__":
    pcap_path = sys.argv[1] if len(sys.argv) > 1 else "capture-7.pcap"
    print(f"[+] Flag: {solve(pcap_path)}")

if __name__ == "__main__":
    pcap_path = sys.argv[1] if len(sys.argv) > 1 else "capture-7.pcap"
    print(solve(pcap_path))

import sys
import pyshark


def solve(file_pcap: str, c2_domain: str = "syncbridge.example") -> str:
    # Passo 1: ricava il fingerprint JA4 dal ClientHello diretto al C2 noto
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
        raise RuntimeError(f"Impossibile trovare il fingerprint JA4 per {c2_domain}")

    print(f"[+] JA4 identificato: {ja4_malware}")

    # Passo 2: trova tutti i ClientHello con lo stesso JA4 ed estrae la prima label (6 hex) dello SNI
    cap_malware = pyshark.FileCapture(
        file_pcap,
        display_filter=f'tls.handshake.type == 1 && tls.handshake.ja4 == "{ja4_malware}"',
    )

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
    print(solve(pcap_path))

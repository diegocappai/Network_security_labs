from scapy.all import rdpcap, TCP, IP, Raw
import re

print("[*] Lettura del file capture-7.pcap in corso... (potrebbe richiedere un minuto)")
try:
    packets = rdpcap('capture-7.pcap')
except FileNotFoundError:
    print("[-] Errore: file 'capture-7.pcap' non trovato.")
    exit()


# Funzione per estrarre la firma p0f-style esatta richiesta
def get_signature(pkt):
    opt_order = []
    mss = None
    wscale = None
    # Estraiamo i valori specifici e l'ordine delle opzioni
    for opt in pkt[TCP].options:
        opt_order.append(opt[0])  # Salva solo il nome dell'opzione (es. 'MSS', 'Timestamp')
        if opt[0] == 'MSS':
            mss = opt[1]
        elif opt[0] == 'WScale':
            wscale = opt[1]

    return {
        'ttl': pkt[IP].ttl,
        'window': pkt[TCP].window,
        'mss': mss,
        'wscale': wscale,
        'opt_order': tuple(opt_order)
    }


admin_sport = None

# Passo 1: Trova la porta sorgente usata per il login admin
for pkt in packets:
    if pkt.haslayer(TCP) and pkt.haslayer(Raw):
        payload = pkt[Raw].load.decode('utf-8', errors='ignore')
        if "POST /admin/login" in payload:
            admin_sport = pkt[TCP].sport
            print(f"[+] Login admin trovato! Porta sorgente NATtata: {admin_sport}")
            break

if not admin_sport:
    exit("[-] Login non trovato.")

# Passo 2: Estrai la 'SYN signature' del PC dell'admin
admin_signature = None
for pkt in packets:
    if pkt.haslayer(TCP) and pkt.haslayer(IP) and pkt[TCP].flags == 'S':
        if pkt[TCP].sport == admin_sport:
            admin_signature = get_signature(pkt)
            print(
                f"[+] Firma acquisita: TTL={admin_signature['ttl']}, Win={admin_signature['window']}, MSS={admin_signature['mss']}, WS={admin_signature['wscale']}")
            break

# Passo 3: Trova tutte le altre connessioni dello stesso PC (match della firma)
admin_ports = set()
for pkt in packets:
    if pkt.haslayer(TCP) and pkt.haslayer(IP) and pkt[TCP].flags == 'S':
        sig = get_signature(pkt)
        if sig == admin_signature:
            admin_ports.add(pkt[TCP].sport)

print(f"[+] Identificate {len(admin_ports)} connessioni fatte dal PC dell'admin.")

# Passo 4: Estrai gli header X-Trace
x_traces = {}
for pkt in packets:
    if pkt.haslayer(TCP) and pkt.haslayer(Raw) and pkt[TCP].sport in admin_ports:
        payload = pkt[Raw].load.decode('utf-8', errors='ignore')
        match = re.search(r"X-Trace:\s*(\d)-([a-fA-F0-9]{6})", payload)
        if match:
            n = int(match.group(1))
            x_traces[n] = match.group(2)

# Passo 5: Unisci i frammenti ordinati
print("[*] Ricostruzione del token finale...")
if len(x_traces) == 8:
    token = "".join([x_traces[n] for n in sorted(x_traces.keys())])
    print(f"\n[SUCCESSO] La flag è:\nnetsec{{{token}}}\n")
else:
    print(f"[-] Token incompleto. Trovati {len(x_traces)} frammenti su 8.")
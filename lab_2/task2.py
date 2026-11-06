import pyshark

file_pcap = "capture-7.pcap"
c2_domain = "syncbridge.example" # L'unico dato iniziale che conosciamo

# --- PASSO 1: Trovare l'impronta JA4 del malware ---
print("Cerco il fingerprint JA4...")
# Filtra per isolare la connessione al C2
cap_c2 = pyshark.FileCapture(file_pcap, display_filter=f'tls.handshake.extensions_server_name == "{c2_domain}"')

ja4_malware = None
for pkt in cap_c2:
    try:
        # Pyshark sostituisce i punti dei campi tshark con degli underscore
        ja4_malware = pkt.tls.handshake_ja4
        break  # Trovato il pacchetto, interrompiamo il ciclo
    except AttributeError:
        pass
cap_c2.close()

print(f"Trovato JA4: {ja4_malware}\n")

# --- PASSO 2: Trovare le connessioni DGA usando il JA4 ---
print("Estraggo i domini e genero la flag...")
# Filtra l'intero traffico cercando solo l'impronta JA4 appena trovata
cap_malware = pyshark.FileCapture(file_pcap, display_filter=f'tls.handshake.ja4 == "{ja4_malware}"')

token = ""
# Itera sugli 8 pacchetti trovati in ordine di cattura[cite: 2]
for pkt in cap_malware:
    try:
        sni = pkt.tls.handshake_extensions_server_name
        # Isola la prima label del dominio (le prime 6 cifre esadecimali)[cite: 2]
        label = sni.split('.')[0]
        token += label
    except AttributeError:
        pass
cap_malware.close()

# Stampa il token da 48 cifre nel formato richiesto[cite: 2]
print(f"netsec{{{token}}}")
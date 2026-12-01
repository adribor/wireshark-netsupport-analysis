import sys
import re
from scapy.all import rdpcap, IP, TCP, DNSQR, Raw

def defang(ioc):
    """Rende sicuri IP e domini sostituendo '.' con '[.]'"""
    return ioc.replace(".", "[.]")

def analyze_pcap(pcap_file):
    print(f"[*] Caricamento di {pcap_file} in corso...\n")
    packets = rdpcap(pcap_file)

    external_ips = set()
    dns_queries = set()
    user_agents = set()
    c2_urls = set()

    for pkt in packets:
        # 1. Estrazione IP esterni (escludendo la rete locale 10.11.10.x)
        if pkt.haslayer(IP):
            dst_ip = pkt[IP].dst
            if not dst_ip.startswith("10.11.10.") and not dst_ip.startswith("224.") and not dst_ip.startswith("239.") and dst_ip != "255.255.255.255":
                external_ips.add(dst_ip)

        # 2. Estrazione query DNS
        if pkt.haslayer(DNSQR):
            domain = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
            if domain:
                dns_queries.add(domain)

        # 3. Estrazione User-Agent e percorsi HTTP sospeetti (es. NetSupport RAT)
        if pkt.haslayer(TCP) and pkt.haslayer(Raw):
            payload = pkt[Raw].load.decode("utf-8", errors="ignore")
            if "HTTP/" in payload:
                # Cerca User-Agent
                ua_match = re.search(r"User-Agent:\s*(.+)", payload)
                if ua_match:
                    user_agents.add(ua_match.group(1).strip())
                
                # Cerca richieste POST/GET
                req_match = re.search(r"^(GET|POST)\s+(\S+)\s+HTTP", payload, re.MULTILINE)
                host_match = re.search(r"Host:\s*(.+)", payload)
                if req_match and host_match:
                    method, path = req_match.groups()
                    host = host_match.group(1).strip()
                    c2_urls.add(f"{method} hxxp://{defang(host)}{path}")

    print("=== INDIRIZZI IP ESTERNI CONTATTATI ===")
    for ip in sorted(external_ips):
        print(f" - {defang(ip)}")

    print("\n=== DOMINI DNS INTERROGATI ===")
    for d in sorted(dns_queries):
        print(f" - {defang(d)}")

    print("\n=== USER-AGENT HTTP RILEVATI ===")
    for ua in sorted(user_agents):
        print(f" - {ua}")

    print("\n=== RICHIESTE HTTP RILEVATE ===")
    for url in sorted(c2_urls):
        print(f" - {url}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Uso: python scripts/analyze_pcap.py <percorso_file.pcap>")
        sys.exit(1)
    analyze_pcap(sys.argv[1])

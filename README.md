# Wireshark NetSupport RAT Analysis

Network traffic analysis of a NetSupport RAT infection, performed with Wireshark and a Python script used to extract and summarize indicators from the packet capture.

## Dataset

The PCAP used in this exercise comes from:

- [Malware-Traffic-Analysis.net - 2026-11-10](https://www.malware-traffic-analysis.net/2026/11/10/index.html)

This repository is intended for educational and defensive analysis purposes. It contains analysis artifacts, screenshots, and an extraction script, but no executable malware.

## Repository structure

```text
.
├── images/
│   ├── kerberos_user.png
│   ├── netsupport_http_filter.png
│   ├── netsupport_http_stream.png
│   └── powershell_payload.png
└── scripts/
    └── analyze_pcap.py
```

## How the investigation was performed

The investigation started by loading the downloaded PCAP in Wireshark and building an overview of the captured traffic. I focused first on protocol distribution and external network connections, then narrowed the analysis to HTTP, DNS, and Kerberos traffic.

The main steps were:

1. Imported the PCAP into Wireshark and inspected packet summaries, conversations, and protocol statistics.
2. Applied an HTTP filter to isolate suspicious NetSupport-related requests and responses.
3. Followed the relevant TCP streams to recover complete HTTP exchanges and inspect URLs, headers, and transmitted content.
4. Examined the PowerShell-related content found in the traffic and identified the associated commands or payload evidence.
5. Investigated Kerberos traffic to identify the account associated with the infected host or session.
6. Correlated HTTP destinations, domains, IP addresses, User-Agent values, and authentication activity to establish a clearer sequence of events.
7. Automated repetitive indicator extraction with a Python script based on Scapy.
8. Defanged domains and IP addresses before documenting them so that they cannot be accidentally opened or activated.

## Tools used

- **Wireshark:** Packet inspection, display filters, protocol analysis, conversation analysis, and HTTP stream reconstruction.
- **Python 3:** Automation and processing of the captured packets.
- **Scapy:** Loading PCAP files and extracting IP, DNS, TCP, Raw payload, and HTTP-related fields.
- **Malware-Traffic-Analysis.net:** Source of the exercise PCAP and the accompanying traffic-analysis scenario.

## Findings

- HTTP traffic associated with NetSupport RAT was identified through packet filtering and stream-following.
- HTTP content revealed suspicious communication and payload-related activity.
- Kerberos traffic helped identify the user associated with the analyzed session.
- PowerShell-related content was present in the captured evidence.
- External IP addresses and DNS domains could be extracted to build a small set of network indicators.
- Correlating HTTP requests with stream content and authentication traffic made the infection context easier to understand.

## Evidence

### NetSupport HTTP filter

![NetSupport HTTP filter](images/netsupport_http_filter.png)

### NetSupport HTTP stream

![NetSupport HTTP stream](images/netsupport_http_stream.png)

### Kerberos user

![Kerberos user](images/kerberos_user.png)

### PowerShell payload

![PowerShell payload](images/powershell_payload.png)

## Python script

`scripts/analyze_pcap.py` uses Scapy to read a PCAP file and report:

- External IP addresses contacted;
- Domains queried through DNS;
- HTTP User-Agent values detected;
- HTTP requests containing the method, host, and path.

Network indicators are defanged (for example, `example.com` becomes `example[.]com`) to prevent accidental opening or activation.

## Requirements

- Python 3
- Scapy

Install Scapy on Linux or macOS:

```bash
python3 -m pip install scapy
```

## Usage

Download the PCAP from the page listed in the Dataset section, then run:

```bash
python3 scripts/analyze_pcap.py path/to/file.pcap
```

Example:

```bash
python3 scripts/analyze_pcap.py 2026-11-10-NetSupport-RAT.pcap
```

## What I learned

- How display filters and stream-following can turn a large capture into a manageable investigation.
- How HTTP metadata and content can expose command-and-control traffic and related payload activity.
- How to extract DNS, IP, User-Agent, and HTTP request indicators programmatically from PCAP data.
- How Kerberos information can provide context about the user or system involved in a security incident.
- How packet evidence should be correlated with endpoint, process, DNS, authentication, and EDR telemetry rather than treated as proof on its own.
- How safe handling practices such as defanging indicators and avoiding execution of suspicious artifacts reduce operational risk.
- The importance of documenting the investigation path so that another analyst can reproduce and validate the findings.

## Notes

- The internal network range used in this analysis is `10.11.10.0/24`.
- Multicast, broadcast, and internal addresses are excluded from the external IP list.
- Script output should be correlated with endpoint logs, process execution records, DNS telemetry, and EDR data before assigning a malicious verdict.

## Disclaimer

Use this PCAP and the collected indicators only in authorized environments. Handle suspicious artifacts in an isolated sandbox and do not execute unknown payloads on a production system.

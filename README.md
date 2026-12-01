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

## Analysis areas

- Identifying HTTP traffic associated with NetSupport RAT.
- Inspecting HTTP streams and transferred payloads.
- Identifying the involved Kerberos user.
- Searching for PowerShell commands or payloads in the captured traffic.
- Extracting external IP addresses, DNS queries, HTTP User-Agent values, and suspicious HTTP requests.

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

## Notes

- The internal network range used in this analysis is `10.11.10.0/24`.
- Multicast, broadcast, and internal addresses are excluded from the external IP list.
- Script output should be correlated with endpoint logs, process execution records, DNS telemetry, and EDR data before assigning a malicious verdict.

## Disclaimer

Use this PCAP and the collected indicators only in authorized environments. Handle suspicious artifacts in an isolated sandbox and do not execute unknown payloads on a production system.

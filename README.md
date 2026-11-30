# NetSentinel – Live Network Intrusion Detection & Alert System

An educational, passive NIDS prototype for authorized monitoring. It supports offline PCAP/PCAPNG analysis and continuous live capture with concurrent packet processing.

## What's upgraded
- Continuous capture using Scapy `AsyncSniffer` (Npcap on Windows).
- Streamlit live dashboard refreshes approximately every second.
- Bounded thread-safe packet queue; queue-overflow drops are visible.
- Stateful detection across incoming packet batches.
- Port-scan, SYN-rate, TCP SYN burst, repeated service traffic, TCP reset, UDP-rate, ICMP-rate, DNS-query-rate, periodic-beaconing and rolling traffic-outlier indicators.
- Alert severity, confidence, supporting evidence and cooldown-based deduplication.
- Existing offline PCAP workflow, SQLite alert history, CSV export and PDF reports retained.

## Windows setup (PowerShell)
Install Wireshark with Npcap. Keep Npcap WinPcap compatibility mode disabled unless another application explicitly requires it. Then:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python -m unittest discover -s tests -p "test_*.py" -v
python -c "from scapy.all import show_interfaces; show_interfaces()"
streamlit run app.py
```

If packet capture permissions are denied, close Streamlit and reopen VS Code/PowerShell as Administrator. Enter the exact interface name shown by Scapy. Start with the BPF filter `ip or ip6`.

## Live monitoring workflow
1. Run `streamlit run app.py`.
2. Open **Live Monitoring**.
3. Select the interface used by the machine, or leave blank for Scapy's default.
4. Click **Start monitoring**.
5. Generate ordinary traffic (for example, browse a site or ping a host you are authorized to contact).
6. Observe packet metadata, protocol distribution, top sources and alerts updating.
7. Click **Stop monitoring** when finished.

Capture and analysis happen concurrently. The packet callback only parses and queues records; the Streamlit thread drains batches and runs detection. The queue is bounded to avoid unbounded memory growth. The dashboard reports packets dropped when the queue is full.

## Detection interpretation
Rules are heuristic indicators, not proof of compromise. Thresholds are initial lab defaults in `config.py` and should be tuned using representative captures. In particular:
- SYN rate and connection-attempt bursts do not prove a completed flood or identify handshake success.
- Repeated service traffic can include retransmissions.
- Periodic timing can occur in legitimate software and is only a beaconing indicator.
- DNS query-rate detection examines DNS query metadata, not domain reputation or encrypted DNS content.
- Traffic outlier detection is a simple rolling peer comparison, not a trained anomaly model.
- The detector does not decrypt TLS, reconstruct all TCP sessions, inspect application payloads, or block packets.

## Wireshark relationship
Wireshark and NetSentinel can capture from the same interface, but avoid starting two high-volume captures simultaneously if system resources are limited. Use Wireshark to independently inspect packets and validate the metadata behind NetSentinel alerts. NetSentinel does not control Wireshark.

## Scope and safety
This is a passive IDS, not an IPS. It does not block traffic. A host capture generally sees traffic visible to that host, not all traffic on a switched LAN/Wi-Fi network. Whole-network visibility requires an authorized mirror/SPAN port, TAP or gateway capture. Capture only systems and networks you own or are explicitly authorized to monitor. Packet metadata and PCAPs may contain sensitive information.

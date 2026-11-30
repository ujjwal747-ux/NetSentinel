# Architecture

Network interface -> Npcap/libpcap -> Scapy AsyncSniffer -> packet parser -> bounded thread-safe queue -> Streamlit refresh/drain -> stateful DetectionEngine -> SQLite alert store and live dashboard.

The capture callback never calls Streamlit or SQLite. It performs lightweight parsing and queue insertion. Detection is performed by the Streamlit session thread when each batch is drained. A persistent detector retains rolling-window state across batches.

Offline path: uploaded PCAP/PCAPNG -> PcapReader -> packet parser -> fresh DetectionEngine -> SQLite -> dashboard/report.

The bounded queue provides backpressure by dropping new records when full and increments a visible dropped-packet counter. The retained dashboard history is also bounded.

# Project Plan
Goal: affordable defensive network visibility for small organizations.
Scope: offline PCAP analysis, authorized live capture, packet metadata extraction, heuristic detection, SQLite alerts, dashboard and incident export.
Out of scope: automatic blocking, endpoint monitoring, payload decryption and production-grade high availability.
Architecture: traffic source -> parser -> normalized records -> detection engine -> SQLite -> Streamlit/report generator.
Evaluation: functional rule tests, benign negative tests, throughput and analysis time, precision/recall/false-positive rate on labeled data.
Deliverables: source, synthetic test capture, test results, dashboard screenshots, incident report, README, architecture diagram and final report.

# Test Plan

1. Run `python -m unittest discover -s tests -p "test_*.py" -v`.
2. Run `python tests/generate_lab_pcap.py`, then upload the resulting PCAP in Analyze PCAP.
3. Start Live Monitoring on the active interface and generate ordinary authorized traffic.
4. Verify packet count, protocol distribution, recent metadata and Stop behavior.
5. In an isolated lab, replay synthetic captures or generate controlled test traffic to validate port scan, SYN-rate and other rule behavior.
6. Tune thresholds against benign captures; record true positives, false positives, precision, recall and processing delay.
7. Test queue overflow by reducing queue_size in a local test and verify dropped counter increments.

This test plan does not imply that all detections have been validated against real attacks.

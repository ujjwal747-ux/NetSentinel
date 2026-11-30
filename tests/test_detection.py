import unittest
from detection.detection_engine import DetectionEngine, detect

def tcp(ts, src="192.0.2.10", dst="198.51.100.20", port=80, syn=True, ack=False, rst=False):
    return {"timestamp": ts, "source_ip": src, "destination_ip": dst,
            "protocol": "TCP", "source_port": 40000, "destination_port": port,
            "tcp_flags": "S", "packet_length": 60, "is_tcp_syn": syn,
            "is_tcp_ack": ack, "is_tcp_rst": rst, "is_dns_query": False}

class DetectionTests(unittest.TestCase):
    def test_port_scan(self):
        base = 1700000000.0
        records = [tcp(base + i * .2, port=p) for i, p in enumerate(range(20, 40))]
        self.assertIn("PORT_SCAN", [a["rule_id"] for a in detect(records)])

    def test_state_persists_across_batches(self):
        engine = DetectionEngine()
        base = 1700000000.0
        first = [tcp(base + i * .2, port=p) for i, p in enumerate(range(20, 28))]
        second = [tcp(base + 2 + i * .2, port=p) for i, p in enumerate(range(28, 36))]
        self.assertEqual(engine.process(first), [])
        self.assertIn("PORT_SCAN", [a["rule_id"] for a in engine.process(second)])

    def test_dns_rate(self):
        engine = DetectionEngine()
        base = 1700000000.0
        rows = [{"timestamp": base + i*.1, "source_ip": "192.0.2.2",
                 "destination_ip": "192.0.2.53", "protocol": "UDP",
                 "source_port": 53000, "destination_port": 53,
                 "packet_length": 80, "is_dns_query": True}
                for i in range(105)]
        self.assertIn("DNS_QUERY_RATE", [a["rule_id"] for a in engine.process(rows)])

    def test_empty(self):
        self.assertEqual(detect([]), [])

if __name__ == "__main__":
    unittest.main()

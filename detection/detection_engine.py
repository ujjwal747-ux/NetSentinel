"""Stateful, explainable heuristic detector for packet metadata."""
from collections import defaultdict, deque
from datetime import datetime, timezone
from statistics import median
from config import DETECTION_CONFIG

class DetectionEngine:
    def __init__(self, config=None):
        self.cfg = config or DETECTION_CONFIG
        self.windows = defaultdict(deque)
        self.last_alert = {}
        self.last_seen = {}
        self.packet_history = deque(maxlen=50000)
        self.flow_times = defaultdict(lambda: deque(maxlen=30))
        self.source_counts = defaultdict(deque)
        self.alert_sequence = 0

    @staticmethod
    def _timestamp(ts):
        return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone().isoformat(timespec="seconds")

    def _window(self, key, ts, seconds, value=None):
        q = self.windows[key]
        q.append((ts, value))
        while q and ts - q[0][0] > seconds:
            q.popleft()
        return q

    def _emit(self, alerts, rule, severity, confidence, src, dst, ts, description, evidence, cooldown):
        key = (rule, src, dst)
        previous = self.last_alert.get(key, float("-inf"))
        if ts - previous < cooldown:
            return
        self.last_alert[key] = ts
        self.alert_sequence += 1
        alerts.append({
            "timestamp": self._timestamp(ts), "rule_id": rule,
            "severity": severity, "confidence": confidence,
            "source_ip": src, "destination_ip": dst,
            "description": description, "evidence": evidence,
        })

    def process(self, records):
        alerts = []
        for row in sorted(records, key=lambda item: item["timestamp"]):
            ts, src, dst = row.get("timestamp", 0), row.get("source_ip"), row.get("destination_ip")
            proto, dport = row.get("protocol"), row.get("destination_port")
            if not src:
                continue
            self.packet_history.append((ts, src, row.get("packet_length", 0)))
            self.source_counts[src].append(ts)
            while self.source_counts[src] and ts - self.source_counts[src][0] > 10:
                self.source_counts[src].popleft()

            if proto == "TCP" and dport is not None:
                port_q = self._window(("ports", src), ts, self.cfg["port_scan"]["window_seconds"], (dport, dst))
                unique_ports = {value[0] for _, value in port_q}
                p_cfg = self.cfg["port_scan"]
                if len(unique_ports) >= p_cfg["unique_ports"]:
                    self._emit(alerts, "PORT_SCAN", "High", 0.90, src, dst, ts,
                        "One source contacted an unusually large number of TCP destination ports.",
                        f"{len(unique_ports)} unique destination ports in {p_cfg['window_seconds']} seconds: {sorted(unique_ports)[:30]}",
                        p_cfg["cooldown_seconds"])

                if row.get("is_tcp_syn") and not row.get("is_tcp_ack"):
                    c = self.cfg["connection_burst"]
                    attempts = self._window(("syn_attempts", src), ts, c["window_seconds"])
                    if len(attempts) >= c["syn_attempts"]:
                        self._emit(alerts, "CONNECTION_ATTEMPT_BURST", "High", 0.82, src, dst, ts,
                            "High rate of TCP SYN connection attempts.",
                            f"{len(attempts)} SYN attempts in {c['window_seconds']} seconds; handshake completion is not inferred.",
                            c["cooldown_seconds"])

                    s = self.cfg["syn_rate"]
                    syns = self._window(("syn", src), ts, s["window_seconds"])
                    if len(syns) >= s["packets"]:
                        self._emit(alerts, "SYN_RATE", "Critical", 0.86, src, dst, ts,
                            "Potential SYN-flood-like traffic pattern.",
                            f"{len(syns)} SYN packets in {s['window_seconds']} seconds. Heuristic indicator only.",
                            s["cooldown_seconds"])

                if row.get("is_tcp_rst"):
                    self._emit(alerts, "TCP_RESET", "Low", 0.55, src, dst, ts,
                        "TCP reset observed; repeated resets may indicate failed or rejected connections.",
                        f"RST packet to {dst}:{dport}.", 15)

                repeated = self._window(("service", src, dst, dport), ts,
                    self.cfg["repeated_service"]["window_seconds"])
                r_cfg = self.cfg["repeated_service"]
                if len(repeated) >= r_cfg["attempts"]:
                    self._emit(alerts, "REPEATED_SERVICE_TRAFFIC", "Medium", 0.72, src, dst, ts,
                        f"Repeated TCP traffic to service {dport}.",
                        f"{len(repeated)} packets in {r_cfg['window_seconds']} seconds; may include retransmissions.",
                        r_cfg["cooldown_seconds"])

                # Use SYN starts as a rough connection-start proxy, not every TCP packet.
                if row.get("is_tcp_syn") and not row.get("is_tcp_ack"):
                    flow_key = (src, dst, dport)
                    times = self.flow_times[flow_key]
                    times.append(ts)
                    while times and ts - times[0] > 600:
                        times.popleft()
                    b_cfg = self.cfg["beaconing"]
                    if len(times) >= b_cfg["minimum_intervals"] + 1:
                        intervals = [times[i] - times[i-1] for i in range(1, len(times))]
                        avg = sum(intervals) / len(intervals)
                        if avg > 0 and all(abs(x - avg) / avg <= b_cfg["tolerance"] for x in intervals):
                            self._emit(alerts, "PERIODIC_BEACONING", "Medium", 0.68, src, dst, ts,
                                "TCP connection starts show unusually regular timing.",
                                f"{len(intervals)} intervals; mean {avg:.2f}s; relative tolerance {b_cfg['tolerance']:.0%}.",
                                b_cfg["cooldown_seconds"])

            elif proto == "UDP":
                u = self.cfg["udp_rate"]
                q = self._window(("udp", src), ts, u["window_seconds"])
                if len(q) >= u["packets"]:
                    self._emit(alerts, "UDP_RATE", "High", 0.78, src, dst, ts,
                        "Unusually high UDP packet rate from one source.",
                        f"{len(q)} UDP packets in {u['window_seconds']} seconds.",
                        u["cooldown_seconds"])

            elif proto == "ICMP":
                i = self.cfg["icmp_rate"]
                q = self._window(("icmp", src), ts, i["window_seconds"])
                if len(q) >= i["packets"]:
                    self._emit(alerts, "ICMP_RATE", "Medium", 0.75, src, dst, ts,
                        "Unusually high ICMP packet rate from one source.",
                        f"{len(q)} ICMP packets in {i['window_seconds']} seconds.",
                        i["cooldown_seconds"])

            if row.get("is_dns_query"):
                d = self.cfg["dns_rate"]
                q = self._window(("dns", src), ts, d["window_seconds"])
                if len(q) >= d["queries"]:
                    self._emit(alerts, "DNS_QUERY_RATE", "Medium", 0.76, src, dst, ts,
                        "High DNS query rate from one source.",
                        f"{len(q)} DNS queries in {d['window_seconds']} seconds.",
                        d["cooldown_seconds"])

            # Short rolling source-volume outlier against peer sources.
            if len(self.source_counts) >= 3:
                counts = [len(v) for v in self.source_counts.values() if v]
                peer_median = median(counts) if counts else 0
                t_cfg = self.cfg["traffic_spike"]
                threshold = max(t_cfg["minimum_packets"], peer_median * t_cfg["multiplier"])
                if len(self.source_counts[src]) >= threshold:
                    self._emit(alerts, "TRAFFIC_SPIKE", "Medium", 0.65, src, None, ts,
                        "Source packet volume is an outlier relative to other observed sources.",
                        f"{len(self.source_counts[src])} packets in {t_cfg['window_seconds']} seconds; peer median {peer_median:.1f}.",
                        t_cfg["cooldown_seconds"])

        # Bound long-running state when new traffic arrives; expire inactive keys.
        if self.packet_history and len(self.packet_history) % 5000 < len(records):
            cutoff = ts - 600
            for key, q in list(self.windows.items()):
                while q and cutoff - q[0][0] > 0:
                    q.popleft()
                if not q:
                    self.windows.pop(key, None)
            for key, q in list(self.flow_times.items()):
                while q and cutoff - q[0] > 0:
                    q.popleft()
                if not q:
                    self.flow_times.pop(key, None)
            for key, q in list(self.source_counts.items()):
                while q and ts - q[0] > 10:
                    q.popleft()
                if not q:
                    self.source_counts.pop(key, None)

        return sorted(alerts, key=lambda item: item["timestamp"], reverse=True)

def detect(records):
    """Stateless convenience wrapper for offline PCAP analysis."""
    return DetectionEngine().process(records)

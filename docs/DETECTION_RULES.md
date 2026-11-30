# Detection Rules

| Rule | Signal | Interpretation |
|---|---|---|
| PORT_SCAN | Unique TCP destination ports per source in rolling window | Possible port scan |
| CONNECTION_ATTEMPT_BURST | SYN packets per source | High connection-attempt rate |
| SYN_RATE | SYN packets per source | SYN-flood-like indicator |
| REPEATED_SERVICE_TRAFFIC | Packets to same source/destination/service tuple | Repeated service traffic |
| TCP_RESET | TCP RST packet | Reset/rejected connection indicator |
| UDP_RATE | UDP packets per source | UDP rate anomaly |
| ICMP_RATE | ICMP packets per source | ICMP rate anomaly |
| DNS_QUERY_RATE | DNS queries per source | High query rate |
| PERIODIC_BEACONING | Regular inter-packet timing to a destination/service | Possible periodic beacon |
| TRAFFIC_SPIKE | Source rolling packet count vs peer median | Traffic-volume outlier |

All detections are metadata-based heuristics. Confidence is a rule-weighted indicator, not a calibrated probability.

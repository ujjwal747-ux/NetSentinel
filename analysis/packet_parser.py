from collections import Counter
from scapy.all import IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR

def packet_to_record(packet):
    record = {
        "timestamp": float(packet.time), "source_ip": None, "destination_ip": None,
        "protocol": "OTHER", "source_port": None, "destination_port": None,
        "tcp_flags": "", "packet_length": len(packet),
        "is_tcp_syn": False, "is_tcp_ack": False, "is_tcp_rst": False,
        "is_tcp_fin": False, "is_dns_query": False, "dns_qname": None,
    }
    if IP in packet:
        record["source_ip"], record["destination_ip"] = packet[IP].src, packet[IP].dst
    elif IPv6 in packet:
        record["source_ip"], record["destination_ip"] = packet[IPv6].src, packet[IPv6].dst

    if TCP in packet:
        tcp = packet[TCP]
        flags = int(tcp.flags)
        record.update(protocol="TCP", source_port=int(tcp.sport),
                      destination_port=int(tcp.dport), tcp_flags=str(tcp.flags),
                      is_tcp_syn=bool(flags & 0x02), is_tcp_ack=bool(flags & 0x10),
                      is_tcp_rst=bool(flags & 0x04), is_tcp_fin=bool(flags & 0x01))
    elif UDP in packet:
        udp = packet[UDP]
        record.update(protocol="UDP", source_port=int(udp.sport),
                      destination_port=int(udp.dport))
    elif ICMP in packet:
        record["protocol"] = "ICMP"

    if DNS in packet and packet[DNS].qr == 0 and packet[DNS].qd is not None:
        record["is_dns_query"] = True
        try:
            record["dns_qname"] = packet[DNSQR].qname.decode(errors="replace").rstrip(".")
        except Exception:
            record["dns_qname"] = None
    return record

def summarize_records(records):
    protocols = Counter(row["protocol"] for row in records)
    sources = Counter(row["source_ip"] for row in records if row["source_ip"])
    return {
        "total_packets": len(records),
        "total_bytes": sum(row["packet_length"] for row in records),
        "protocol_counts": dict(protocols),
        "top_sources": sources.most_common(10),
    }

from scapy.utils import PcapReader
from analysis.packet_parser import packet_to_record

def read_pcap(path):
    rows=[]
    with PcapReader(str(path)) as reader:
        for packet in reader:
            try: rows.append(packet_to_record(packet))
            except Exception: continue
    return rows

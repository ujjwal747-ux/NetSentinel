from pathlib import Path
import time
from scapy.all import Ether,IP,TCP,wrpcap

out=Path(__file__).resolve().parents[1]/"data"/"captures"/"lab_port_scan.pcap"
base=time.time(); packets=[]
# Synthetic PCAP only: packets are written to disk, never transmitted.
for i,port in enumerate(range(20,45)):
    p=Ether()/IP(src="192.0.2.10",dst="198.51.100.20")/TCP(sport=40000+i,dport=port,flags="S",seq=1000+i)
    p.time=base+i*.2; packets.append(p)
for i in range(12):
    p=Ether()/IP(src="192.0.2.25",dst="198.51.100.20")/TCP(sport=41000+i,dport=443,flags="S")
    p.time=base+i*1.5; packets.append(p)
wrpcap(str(out),packets)
print(f"Created {out}")

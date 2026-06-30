from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP

def process_packet(packet):
    if packet.haslayer(IP):
        print("=" * 60)
        print("Source IP      :", packet[IP].src)
        print("Destination IP :", packet[IP].dst)

        if packet.haslayer(TCP):
            print("Protocol       : TCP")
            payload = bytes(packet[TCP].payload)
        elif packet.haslayer(UDP):
            print("Protocol       : UDP")
            payload = bytes(packet[UDP].payload)
        else:
            print("Protocol       : Other")
            payload = b""

        if payload:
            print("Payload        :", payload[:50])

        print("=" * 60)

print("Network Sniffer Started...")
print("Press CTRL + C to Stop\n")

sniff(prn=process_packet, store=False)

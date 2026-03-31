# sniffer.py
from scapy.all import sniff, IP, TCP, UDP, Raw
import datetime

def start_sniffer(packet_count=50):
    """
    Start network sniffer. Capture `packet_count` packets.
    """
    def process_packet(packet):
        print("\n===============================")
        print("Packet Captured at:", datetime.datetime.now())

        if packet.haslayer(IP):
            ip_layer = packet[IP]
            print(f"Source IP      : {ip_layer.src}")
            print(f"Destination IP : {ip_layer.dst}")

            if packet.haslayer(TCP):
                print("Protocol       : TCP")
            elif packet.haslayer(UDP):
                print("Protocol       : UDP")
            else:
                print("Protocol       : Other")

            if packet.haslayer(Raw):
                try:
                    payload = packet[Raw].load.decode(errors="ignore")
                    print(f"Payload        : {payload[:100]}")
                except:
                    print("Payload        : (Unreadable Data)")
        else:
            print("Non-IP Packet")

    print("Starting Network Sniffer... Press Ctrl+C to stop\n")
    sniff(prn=process_packet, store=False, count=packet_count)
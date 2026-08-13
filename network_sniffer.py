from scapy.all import sniff, IP, TCP, UDP

def process_packet(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        if packet.haslayer(TCP):
            proto_name = "TCP"
        elif packet.haslayer(UDP):
            proto_name = "UDP"
        else:
            proto_name = "OTHER"

        print("[+]", src_ip, "->", dst_ip, "| Protocol:", proto_name, "| Size:", len(packet), "bytes")

print("Starting CodeAlpha Network Sniffer... Press Ctrl+C to stop.")
sniff(prn=process_packet, store=False)

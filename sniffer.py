from scapy.all import sniff

def packet_callback(packet):
    print("\n--- Packet Captured ---")
    print("Packet Summary:", packet.summary())

    if packet.haslayer("IP"):
        ip_layer = packet["IP"]
        print("Source IP:", ip_layer.src)
        print("Destination IP:", ip_layer.dst)
        print("Protocol:", ip_layer.proto)

    if packet.haslayer("TCP"):
        tcp_layer = packet["TCP"]
        print("Source Port:", tcp_layer.sport)
        print("Destination Port:", tcp_layer.dport)

    elif packet.haslayer("UDP"):
        udp_layer = packet["UDP"]
        print("Source Port:", udp_layer.sport)
        print("Destination Port:", udp_layer.dport)

# Start sniffing (Ctrl + C to stop)
print("Starting packet sniffer... Press Ctrl + C to stop.")
sniff(prn=packet_callback, count=10)

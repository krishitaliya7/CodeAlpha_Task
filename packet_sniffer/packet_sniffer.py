from scapy.all import sniff, IP, TCP, UDP, ICMP

packet_count = 0

def process_packet(packet):
    global packet_count
    packet_count += 1

    print("\n" + "=" * 60)
    print(f"Packet #{packet_count}")

    if packet.haslayer(IP):
        ip = packet[IP]

        print(f"Source IP      : {ip.src}")
        print(f"Destination IP : {ip.dst}")
        print(f"Protocol       : {ip.proto}")
        print(f"Packet Length  : {len(packet)} bytes")

        if packet.haslayer(TCP):
            tcp = packet[TCP]
            print("Transport      : TCP")
            print(f"Source Port    : {tcp.sport}")
            print(f"Destination Port: {tcp.dport}")

        elif packet.haslayer(UDP):
            udp = packet[UDP]
            print("Transport      : UDP")
            print(f"Source Port    : {udp.sport}")
            print(f"Destination Port: {udp.dport}")

        elif packet.haslayer(ICMP):
            print("Transport      : ICMP")

    else:
        print("Non-IP Packet")

print("Starting packet capture...")
print("Press Ctrl+C to stop.\n")

sniff(prn=process_packet, store=False)


from scapy.all import *
import matplotlib.pyplot as plt

# Load file
packets = rdpcap(r"C:\Users\PARAS NATH KUMAR\Downloads\medium_final.pcapng")

# Store sent packets
sent_packets = {}
rtt_list = []

for pkt in packets:
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]

        # Store sequence number with time
        if tcp.seq not in sent_packets:
            sent_packets[tcp.seq] = pkt.time

        # Check ACK
        if tcp.flags & 0x10:  # ACK flag
            ack_num = tcp.ack - 1

            if ack_num in sent_packets:
                rtt = (pkt.time - sent_packets[ack_num]) * 1000  # ms
                rtt_list.append(rtt)

# -------------------------------
# INDEX INPUT
# -------------------------------
index = int(input("Enter index: "))

# Limit data
if index > len(rtt_list):
    index = len(rtt_list)

rtt_plot = rtt_list[:index]

# -------------------------------
# PLOT GRAPH
# -------------------------------
plt.plot(rtt_plot, marker='o')
plt.xlabel("Packet Number")
plt.ylabel("RTT (ms)")
plt.title("TCP RTT (Scapy with Index)")
plt.grid()
plt.show()
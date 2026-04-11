from scapy.all import *
import matplotlib.pyplot as plt

# Load file (IMPORTANT: full path)
packets = rdpcap(r"C:\Users\PARAS NATH KUMAR\Downloads\medium_final.pcapng")

# Filter TCP packets
tcp_packets = [pkt for pkt in packets if pkt.haslayer(TCP)]

# Calculate latency
latencies = []
for i in range(1, len(tcp_packets)):
    t1 = tcp_packets[i-1].time
    t2 = tcp_packets[i].time
    latency = (t2 - t1) * 1000
    latencies.append(latency)

# Take index input
index = int(input("Enter index: "))

# Plot graph
plt.plot(latencies[:index])
plt.xlabel("Packet Number")
plt.ylabel("Latency (ms)")
plt.title("medium Traffic TCP Latency")
plt.show()
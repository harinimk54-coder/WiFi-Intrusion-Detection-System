from scapy.all import rdpcap, Dot11, Dot11Deauth
from collections import Counter
# Load the filtered Wi-Fi capture
packets = rdpcap("dataset/raw/deauth_only.pcap")

# Count total packets
total_packets = len(packets)

# Count deauthentication frames
deauth_packets = 0

for packet in packets:
    if packet.haslayer(Dot11Deauth):
        deauth_packets += 1

print("Total packets:", total_packets)
print("Deauthentication frames:", deauth_packets)
percentage = (deauth_packets / total_packets) * 100

print("Deauthentication percentage:", round(percentage, 2), "%")
# Count deauthentication frames by source MAC address
source_counts = Counter()

for packet in packets:
    if packet.haslayer(Dot11Deauth):
        source_mac = packet[Dot11].addr2
        source_counts[source_mac] += 1

print("\nDeauthentication frames by source MAC:")

for mac, count in source_counts.most_common():
    print(mac, ":", count)
    import matplotlib.pyplot as plt

# Get MAC addresses and their counts
mac_addresses = list(source_counts.keys())
packet_counts = list(source_counts.values())

# Create bar chart
plt.figure(figsize=(9, 5))
plt.bar(mac_addresses, packet_counts)

plt.xlabel("Source MAC Address")
plt.ylabel("Number of Deauthentication Frames")
plt.title("Deauthentication Frames by Source MAC Address")

plt.xticks(rotation=15)
plt.tight_layout()
plt.savefig("reports/deauth_source_analysis.png", dpi=300)
plt.show()


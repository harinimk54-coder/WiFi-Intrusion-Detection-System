from scapy.all import rdpcap, Dot11, Dot11Deauth
import pandas as pd 
# Load the deauthentication packet capture
packets = rdpcap("dataset/raw/deauth_only.pcap")

print("Total packets loaded:", len(packets))
# Count deauthentication frames
deauth_count = 0

for packet in packets:
    if packet.haslayer(Dot11Deauth):
        deauth_count += 1

print("Deauthentication frames:", deauth_count)
# Store source and destination MAC addresses
source_macs = []
destination_macs = []

for packet in packets:
    if packet.haslayer(Dot11Deauth):
        source_macs.append(packet[Dot11].addr2)
        destination_macs.append(packet[Dot11].addr1)

print("Source MAC addresses:", len(source_macs))
print("Destination MAC addresses:", len(destination_macs))
# Count unique source MAC addresses
unique_sources = set(source_macs)

print("Unique source MAC addresses:", len(unique_sources))
print("Source MAC addresses found:", unique_sources)
from collections import Counter

# Count frames from each source MAC
source_counts = Counter(source_macs)

print("\nDeauthentication frames by source:")

for mac, count in source_counts.items():
    print(mac, ":", count)
# Calculate percentage of frames from each source
total_deauth = sum(source_counts.values())

print("\nSource-wise deauthentication percentage:")

for mac, count in source_counts.items():
    percentage = (count / total_deauth) * 100
    print(mac, ":", round(percentage, 2), "%")
    # Create a summary table
summary_data = []

for mac, count in source_counts.items():
    percentage = (count / total_deauth) * 100

    summary_data.append({
        "Source_MAC": mac,
        "Deauth_Frames": count,
        "Percentage": round(percentage, 2)
    })
    

summary_df = pd.DataFrame(summary_data)

# Save the summary
summary_df.to_csv("reports/deauth_source_summary.csv", index=False)

print("\nSummary report saved successfully!")
normal_packets = rdpcap("wireshark_captures/normal_wifi.pcapng")

print("Normal Wi-Fi packets loaded:", len(normal_packets))

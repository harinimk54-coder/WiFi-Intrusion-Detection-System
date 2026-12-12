from scapy.all import rdpcap, Ether
import pandas as pd
import os

# Load normal network packet capture
packets = rdpcap("wireshark_captures/normal_wifi.pcapng")

print("Total normal packets loaded:", len(packets))

# Store extracted features
features = []

for packet in packets:
    if packet.haslayer(Ether):
        ethernet = packet[Ether]

        features.append({
            "timestamp": float(packet.time),
            "packet_length": len(packet),
            "source_mac": ethernet.src,
            "destination_mac": ethernet.dst,
            "ether_type": hex(ethernet.type)
        })

# Convert features into a DataFrame
features_df = pd.DataFrame(features)

# Create output folder
os.makedirs("dataset/processed", exist_ok=True)

# Save extracted features
features_df.to_csv(
    "dataset/processed/normal_features.csv",
    index=False
)

print("\nNormal network features extracted successfully!")
print(features_df.head())
print("Dataset shape:", features_df.shape)
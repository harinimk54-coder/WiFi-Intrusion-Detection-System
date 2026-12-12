import pandas as pd
import joblib
from scapy.all import rdpcap
from pathlib import Path

# Find the project folder
PROJECT_DIR = Path(__file__).resolve().parent.parent

# Load the trained machine learning model
MODEL_PATH = PROJECT_DIR / "models" / "wifi_ids_full_data_final.pkl"

model = joblib.load(MODEL_PATH)

print("Wi-Fi IDS Model Loaded Successfully!")

# Select the captured PCAP file
PCAP_PATH = PROJECT_DIR / "wireshark_captures" / "normal_wifi.pcapng"

# Read packets
packets = rdpcap(str(PCAP_PATH))

print("Total packets captured:", len(packets))

# Extract features
data = []

previous_time = None

for packet in packets:

    packet_length = len(packet)
    current_time = float(packet.time)

    if previous_time is None:
        inter_arrival_time = 0
    else:
        inter_arrival_time = current_time - previous_time

    data.append([
        packet_length,
        inter_arrival_time
    ])

    previous_time = current_time

# Create feature table
df = pd.DataFrame(
    data,
    columns=["packet_length", "inter_arrival_time"]
)

# Predict packet classes
predictions = model.predict(df)

df["prediction"] = predictions

# Detection Summary

total_packets = len(df)

normal_count = (df["prediction"] == "Normal").sum()

deauth_count = (
    df["prediction"] == "Deauthentication"
).sum()

flagged_percentage = (
    (deauth_count / total_packets) * 100
    if total_packets > 0 else 0
)

print("\n========== WIFI IDS SUMMARY ==========")

print(f"Total Packets Analysed : {total_packets}")
print(f"Normal Packets         : {normal_count}")
print(f"Deauthentication Alerts: {deauth_count}")
print(f"Percentage Flagged     : {flagged_percentage:.2f}%")

print("======================================")
# Network Security Status

if deauth_count > 0:
    print("\nWARNING: Suspicious Activity Detected!")
    print("Possible Deauthentication Attack Detected!")
else:
    print("\nNetwork Traffic Appears Normal.")
print("\nFirst 10 Predictions:")
print(df.head(10))
print("\nActual packet types:")

from scapy.all import Dot11

actual_labels = []

for packet in packets:
    if packet.haslayer(Dot11):
        if packet[Dot11].type == 0 and packet[Dot11].subtype == 12:
            actual_labels.append("Deauthentication")
        else:
            actual_labels.append("Normal")
    else:
        actual_labels.append("Normal")

df["actual"] = actual_labels

from sklearn.metrics import classification_report, confusion_matrix

print("\nClassification Report:")
print(classification_report(df["actual"], df["prediction"]))

print("\nConfusion Matrix:")
print(confusion_matrix(df["actual"], df["prediction"]))
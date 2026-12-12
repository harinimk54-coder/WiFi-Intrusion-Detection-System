import streamlit as st
import pandas as pd
import joblib
import tempfile
from pathlib import Path
from datetime import datetime
from scapy.all import rdpcap

# Project paths
PROJECT_DIR = Path(__file__).resolve().parent.parent
MODEL_PATH = PROJECT_DIR / "models" / "wifi_ids_full_data_final.pkl"

# Page configuration
st.set_page_config(
    page_title="Wi-Fi IDS Dashboard",
    page_icon="🛡️",
    layout="wide"
)

# Load machine learning model
@st.cache_resource
def load_model():
    return joblib.load(MODEL_PATH)

model = load_model()

# Dashboard heading
st.title("🛡️ Wi-Fi Intrusion Detection System")
st.write("Machine Learning Based Network Traffic Detection")
st.success("Random Forest Model Loaded Successfully!")

st.divider()

# Upload PCAP file
st.subheader("Upload Network Capture")

uploaded_file = st.file_uploader(
    "Choose a PCAP or PCAPNG file",
    type=["pcap", "pcapng"]
)

if uploaded_file is not None:

    temp_path = None

    try:
        # Save uploaded file temporarily
        with tempfile.NamedTemporaryFile(delete=False) as temp:
            temp.write(uploaded_file.getvalue())
            temp_path = temp.name

        # Read PCAP packets
        packets = rdpcap(temp_path)

        # Record analysis time
        analysis_time = datetime.now().strftime("%d-%m-%Y %H:%M:%S")

        st.info(f"Analysis Time: {analysis_time}")

        # Sort packets by timestamp
        packets = sorted(
            packets,
            key=lambda p: float(p.time)
        )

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

        # Create feature DataFrame
        df = pd.DataFrame(
            data,
            columns=[
                "packet_length",
                "inter_arrival_time"
            ]
        )

        # Machine Learning prediction
        features = df[
            ["packet_length", "inter_arrival_time"]
        ]

        df["prediction"] = model.predict(features)

        # Calculate results
        total = len(df)

        normal = (
            df["prediction"] == "Normal"
        ).sum()

        deauth = (
            df["prediction"] == "Deauthentication"
        ).sum()

        percentage = (
            deauth / total * 100
            if total > 0 else 0
        )

        # Download CSV report
        csv_report = df.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            label="📥 Download Detection Report",
            data=csv_report,
            file_name="wifi_ids_detection_report.csv",
            mime="text/csv"
        )

        # Detection summary
        st.divider()
        st.subheader("Detection Summary")

        col1, col2, col3, col4 = st.columns(4)

        col1.metric("Total Packets", total)
        col2.metric("Normal Packets", normal)
        col3.metric("Deauthentication Alerts", deauth)
        col4.metric(
            "Percentage Flagged",
            f"{percentage:.2f}%"
        )

        # Security status
        if deauth > 0:
            st.error(
                "⚠️ Potential Suspicious Activity Detected!"
            )
        else:
            st.success(
                "✅ No Deauthentication Alerts Detected"
            )

        # Traffic classification graph
        st.subheader("Traffic Classification")

        chart_data = pd.DataFrame({
            "Packet Type": [
                "Normal",
                "Deauthentication"
            ],
            "Count": [
                normal,
                deauth
            ]
        })

        st.bar_chart(
            chart_data.set_index("Packet Type")
        )

        # All packet predictions
        st.subheader("Packet Prediction Details")

        st.dataframe(
            df.head(100),
            use_container_width=True
        )

        # Suspicious packet filtering
        st.divider()

        st.subheader("🚨 Suspicious Packet Details")

        suspicious_packets = df[
            df["prediction"] == "Deauthentication"
        ]

        st.write(
            f"Total Suspicious Packets: {len(suspicious_packets)}"
        )

        if len(suspicious_packets) > 0:

            st.dataframe(
                suspicious_packets.head(100),
                use_container_width=True
            )

        else:
            st.success("No suspicious packets detected!")

    except Exception as e:
        st.error(f"Error processing capture: {e}")

    finally:
        if temp_path is not None:
            Path(temp_path).unlink(missing_ok=True)

            
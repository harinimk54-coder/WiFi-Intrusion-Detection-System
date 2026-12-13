# Wi-Fi Intrusion Detection System (Wi-Fi IDS)

### Machine Learning-Based Network Traffic Detection

A Python-based Machine Learning application that analyses uploaded Wi-Fi packet capture files and identifies potential deauthentication activity using a Random Forest classifier.

##  Live Demo

**Try the application here:**

[Wi-Fi IDS Live Dashboard](https://wifi-intrusion-detection-system-ihfugubnp4fngcjjisbrkr.streamlit.app/)

Upload a `.pcap` or `.pcapng` file to analyse network traffic and view packet-level predictions.

## Project Overview

Wireless networks are vulnerable to attacks such as deauthentication attacks, which can disrupt network connectivity.

This project uses Machine Learning to analyse network packet features and classify traffic into:

- Normal
- Deauthentication

The application provides an interactive Streamlit dashboard for uploading packet captures, viewing detection results and downloading reports.

##  Objectives

- Understand Wi-Fi security and wireless network attacks.
- Collect and analyse network packet captures.
- Extract useful features from network packets.
- Train a Random Forest classification model.
- Detect potential deauthentication activity.
- Develop an interactive detection dashboard.

##  Technologies Used

| Technology | Purpose |
|---|---|
| Python | Programming language |
| Scapy | Packet capture analysis |
| Pandas | Data processing |
| NumPy | Numerical operations |
| Scikit-learn | Machine Learning |
| Random Forest | Classification algorithm |
| Joblib | Model saving and loading |
| Streamlit | Web dashboard |
| Wireshark | Network packet analysis |

##  Machine Learning Workflow

1. Dataset collection
2. Packet preprocessing
3. Feature extraction
4. Data labelling
5. Training and testing
6. Random Forest model development
7. Model evaluation
8. Dashboard deployment

### Features Extracted

- Packet Length
- Inter-arrival Time

##  Dashboard Features

- Upload PCAP and PCAPNG files.
- Analyse uploaded network packets.
- Predict normal and potential deauthentication packets.
- Display total packet count.
- Display normal packet count.
- Display deauthentication alerts.
- Calculate percentage of flagged packets.
- Visualise traffic classification.
- Download detection reports.

## Sample Testing Results

### Normal Capture

| Metric | Result |
|---|---:|
| Total Packets | 438 |
| Normal Predictions | 434 |
| Deauthentication Predictions | 4 |
| Percentage Flagged | 0.91% |

### Deauthentication Capture

Previous local test results:

| Metric | Result |
|---|---:|
| Total Packets | 207,222 |
| Deauthentication Predictions | 207,182 |
| Normal Predictions | 40 |
| Percentage Flagged | 99.98% |

**Note:** These are predictions from the current model, not independently validated detection-accuracy measurements. The captures differ in format and traffic characteristics, so further testing with independent, representative datasets is necessary.

##  Project Structure

```text
WiFi-Intrusion-Detection-System/
│
├── dashboard/
│   └── app.py
│
├── dataset/
│   ├── raw/
│   └── processed/
│
├── models/
│   └── wifi_ids_full_data_final.pkl
│
├── notebooks/
│   └── 01_data_exploration.ipynb
│
├── reports/
│
├── src/
│   └── pcap_detector.py
│
├── wireshark_captures/
│
├── requirements.txt
└── README.md
```

## ⚙️ Installation and Execution

### 1. Clone the Repository

```bash
git clone https://github.com/harinimk54-coder/WiFi-Intrusion-Detection-System.git
```

### 2. Navigate to the Project

```bash
cd WiFi-Intrusion-Detection-System
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the Streamlit Dashboard

```bash
python -m streamlit run dashboard/app.py
```

### 5. Open the Application

Open the local URL displayed in the terminal, usually:

```text
http://localhost:8501
```

Upload a supported PCAP or PCAPNG file to start the analysis.

##  Current Limitations

- The application performs offline packet capture analysis.
- It does not currently monitor live Wi-Fi traffic.
- Detection depends on the quality and characteristics of the uploaded capture.
- Further validation using independent Wi-Fi datasets is required before claiming general detection performance.

##  Future Enhancements

- Real-time Wi-Fi traffic monitoring.
- Detection of additional wireless attacks.
- Improved feature extraction.
- Testing with larger and more diverse datasets.
- Enhanced dashboard visualisation.
- Improved detection performance.

##  Author

**Harini M.K.**

B.Tech – Electronics and Communication Engineering

GitHub: [harinimk54-coder](https://github.com/harinimk54-coder)

---

 If you find this project interesting, feel free to explore the repository and try the live dashboard!

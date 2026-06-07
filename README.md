<div align="center">

# 🔵 NetVision AI

### Real-time Network Intelligence & Firewall System

[![C++](https://img.shields.io/badge/C++-00599C?style=for-the-badge&logo=c%2B%2B&logoColor=white)](https://isocpp.org/)
[![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![React](https://img.shields.io/badge/React-20232A?style=for-the-badge&logo=react&logoColor=61DAFB)](https://reactjs.org)
[![scikit-learn](https://img.shields.io/badge/scikit--learn-F7931E?style=for-the-badge&logo=scikit-learn&logoColor=white)](https://scikit-learn.org)

**A production-grade deep packet inspection firewall with real-time ML classification, TLS SNI extraction, dynamic IP blocking and live analytics dashboard.**

</div>

---

## 🎯 What It Does

```
Live Network Traffic (WiFi/Ethernet)
            ↓
C++ Packet Capture Engine (libpcap/Npcap)
            ↓
TLS SNI Extraction → Domain Name Detection
            ↓
Flow Tracking + IP Blocking Engine
            ↓
Multi-threaded Processing (Producer-Consumer)
            ↓
Python Flask API + ML Classification
            ↓
React Live Dashboard (NetVision AI)
            ↓
Real-time Anomaly Detection + Risk Scoring
```
## 🎥 Demo Video

[Click here to watch the demo](https://github.com/user-attachments/assets/fb7c3862-f6d8-4adb-9577-403f3c6258c0)

---

## ✨ Features

| Feature | Description | Tech |
|---------|-------------|------|
| 🔴 **Live Packet Capture** | Captures real WiFi/Ethernet traffic in real-time | C++, libpcap |
| 🔍 **TLS SNI Extraction** | Identifies HTTPS destinations by domain name from encrypted traffic | C++, TLS parsing |
| 🛡️ **Dynamic IP Blocking** | Block/unblock IPs in real-time from dashboard without recompiling | C++, REST API |
| 🧠 **ML Classification** | Random Forest model classifies traffic by application type | Python, scikit-learn |
| 🔄 **Multi-threading** | Producer-consumer pattern for high-performance packet processing | C++, std::thread |
| 📊 **Live Dashboard** | Real-time charts, risk scoring, anomaly detection | React, Recharts |
| ⚡ **Flow Tracking** | Groups packets by connection for network analysis | C++ STL |
| 🚨 **Anomaly Detection** | Automatically detects suspicious traffic patterns | React, Python |

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    NetVision AI                          │
├──────────────┬──────────────────┬───────────────────────┤
│  C++ Engine  │   Python Layer   │   React Dashboard     │
│              │                  │                       │
│ SNI Extract  │   server.py      │   Operations          │
│ Flow Tracker │   predict.py     │   Data Collection     │
│ IP Blocker   │   Flask API      │   Anomaly Detection   │
│ Multithreaded│   ML Model       │   Root Cause Analysis │
│ Dynamic List │   blocklist.txt  │   Incident Prediction │
│              │                  │   Auto-Suggestions    │
└──────────────┴──────────────────┴───────────────────────┘
```

---

## 🛠️ Tech Stack

### C++ Engine
- **libpcap / Npcap** — Raw packet capture on Windows
- **TLS/SSL parsing** — SNI domain extraction from HTTPS
- **std::thread, mutex** — Multi-threaded processing
- **STL containers** — map, set, queue, vector

### Python Layer
- **Flask + Flask-CORS** — REST API server
- **scikit-learn** — Random Forest ML classifier
- **pandas** — Data processing and CSV export

### React Dashboard
- **Vite** — Build tool
- **Recharts** — Live charts and area graphs
- **React Router** — Multi-page navigation
- **React Icons** — UI icon library

---

## 🚀 Quick Start

### Prerequisites
- Windows 10/11
- [Npcap](https://npcap.com) installed with WinPcap compatibility mode
- MinGW/GCC compiler
- Python 3.8+
- Node.js 16+

### Installation

```bash
# 1. Clone repository
git clone https://github.com/YOUR_USERNAME/NetVision-AI.git
cd NetVision-AI

# 2. Compile C++ engine
g++ src/simpler_firewall.cpp -o simpler_firewall -I include -L libs/x64 -lwpcap -lws2_32 -std=c++17

# 3. Install Python dependencies
pip install flask flask-cors scikit-learn pandas

# 4. Install React dependencies
cd network-dashboard && npm install && cd ..
```

### Run

Open **3 terminals:**

```bash
# Terminal 1 — C++ Firewall Engine
./simpler_firewall.exe

# Terminal 2 — Python API Server
python server.py

# Terminal 3 — React Dashboard
cd network-dashboard && npm run dev
```

Open: **[http://localhost:5173](http://localhost:5173)**

---

## 🧪 How to Test

### Test Dynamic IP Blocking:
1. Open Operations page
2. Copy any destination IP from Live Logs
3. Scroll to **Dynamic Firewall Control**
4. Paste IP → click **Block IP**
5. Watch packets change to ❌ BLOCKED within 5 seconds!

### Test SNI Domain Extraction:
1. Open any HTTPS website in browser
2. Check Live Logs — destinations show **green domain names** instead of IPs
3. Example: `google.com:443` instead of `142.250.80.46:443`

---

## 📊 Dashboard Pages

| Page | Description |
|------|-------------|
| **Operations** | Live KPIs, network throughput, risk score, live packet logs |
| **Data Collection** | Real-time packet stream with ML app classification |
| **Anomaly Detection** | ML-backed security alerts from live traffic |
| **Root Cause Analysis** | AI-generated breakdown of network issues |
| **Incident Prediction** | Risk assessment based on live traffic patterns |
| **Auto-Suggestions** | AI-generated mitigation actions |

---

## 📁 Project Structure

```
NetVision-AI/
├── src/
│   ├── pcap_reader.cpp            # Basic packet capture
│   ├── flow_tracker.cpp           # Flow tracking + CSV export
│   ├── blocking_engine.cpp        # Static IP blocking
│   ├── multithreaded_firewall.cpp # Multi-threaded engine
│   └── simpler_firewall.cpp       # Main engine (SNI + Dynamic)
├── include/                       # Npcap SDK headers
├── libs/                          # Npcap libraries
├── network-dashboard/             # React frontend
│   └── src/
│       ├── pages/                 # Dashboard pages
│       ├── components/            # UI components
│       │   └── firewall/          # BlocklistManager
│       ├── hooks/                 # Data fetching
│       └── data/                  # Utilities
├── server.py                      # Flask API + ML integration
├── predict.py                     # ML prediction script
├── blocklist.txt                  # Dynamic IP blocklist
└── README.md
```

---


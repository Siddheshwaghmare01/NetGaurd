# NetGuard — Real-Time Network Anomaly Detection with Blockchain Audit Trail

[![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![TensorFlow](https://img.shields.io/badge/TensorFlow-2.13%2B-FF6F00?logo=tensorflow&logoColor=white)](https://www.tensorflow.org/)
[![Solidity](https://img.shields.io/badge/Solidity-0.8.0-363636?logo=solidity&logoColor=white)](https://soliditylang.org/)
[![Flask](https://img.shields.io/badge/Flask-2.3%2B-000000?logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![Gradio](https://img.shields.io/badge/Gradio-4.0%2B-F97316)](https://www.gradio.app/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**NetGuard** is an end-to-end intrusion detection and security auditing system that monitors network flows in real time using a **stacked LSTM neural network** and records every detected anomaly permanently onto an **Ethereum smart contract** (`AnomalyRegistry.sol`) for a tamper-proof audit trail.

---

## Table of Contents

- [Problem Statement & Motivation](#problem-statement--motivation)
- [System Architecture](#system-architecture)
- [Key Technical Highlights](#key-technical-highlights)
- [Model Architecture & Performance](#model-architecture--performance)
- [Project Structure](#project-structure)
- [Prerequisites](#prerequisites)
- [Installation & Setup](#installation--setup)
- [Running the Application](#running-the-application)
- [Training & Threshold Calibration](#training--threshold-calibration)
- [API Reference](#api-reference)
- [Diagnostics & Testing](#diagnostics--testing)
- [Contributing](#contributing)
- [License](#license)

---

## Problem Statement & Motivation

Conventional network intrusion detection systems face two structural limitations:

1. **Signature rigidity**: Static rule engines rely on known attack signatures and struggle to generalize to sequential or evolving attack patterns across multiple packets.
2. **Mutable audit logs**: Local log files or centralized databases can be altered or deleted if a host is compromised.

NetGuard addresses both challenges by pairing **sequential deep learning** (evaluating 100-flow sliding windows rather than isolated packets) with **immutable on-chain logging** (persisting alert metadata, severity, and timestamps to Ethereum via signed transactions).

---

## System Architecture

```mermaid
flowchart TB
    subgraph Sources["Traffic & Input Sources"]
        A["Live Packet Capture (Wireshark / tshark via PyShark)"]
        B["Manual Flow Submission (Gradio UI / REST API)"]
        C["Synthetic Attack Injector (/api/test/inject_attacks)"]
    end

    subgraph Backend["Flask Detection Backend (port 5000)"]
        D["FeatureExtractor\n9 flow/packet features + 120s flow state"]
        E["LSTMAnomalyDetector\n100-packet rolling buffer + StandardScaler"]
        F["Heuristic Attack Classifier\nPort_Scan, DoS_Attack, DDoS_Attack,\nICMP_Flood, Data_Exfiltration"]
        G["BlockchainUtils (web3.py)\nThread-safe nonce lock + TX signing"]
    end

    subgraph Chain["Local Ethereum Blockchain (Ganache - port 7545)"]
        H["AnomalyRegistry.sol\nImmutable Audit Log & AnomalyLogged Events"]
    end

    subgraph UI["Dashboard (port 7860)"]
        I["Gradio Web UI (NetGuard)\nLive Capture · Manual Detection · Audit Log"]
    end

    A --> D
    B --> D
    C --> E
    D --> E
    E -->|"prob >= threshold"| F
    F --> G
    G -->|"Signed TX"| H
    I <-->|"HTTP / JSON"| Backend
```

### End-to-End Pipeline

1. **Packet Capture & Flow Aggregation**: `FeatureExtractor` captures live IP frames via `pyshark` (or parses REST JSON payloads), tracks bidirectional 5-tuple flows (`120s` inactivity timeout), and outputs 9 numerical features per record.
2. **Sequential Anomaly Scoring**: `LSTMAnomalyDetector` buffers the latest `100` feature vectors (`SEQUENCE_LENGTH = 100`), normalizes them using a `StandardScaler` fitted exclusively on normal traffic, and outputs an anomaly probability $\in [0, 1]$.
3. **Calibrated Decision & Severity Mapping**: Predictions meeting or exceeding the calibrated threshold (`0.8388`) trigger severity scoring (`1–5`) and rule-based attack categorization (`ICMP_Flood`, `Port_Scan`, `Data_Exfiltration`, `DoS_Attack`, `DDoS_Attack`, or `Suspicious_Flow`).
4. **Immutable On-Chain Logging**: `BlockchainUtils` serializes transaction nonces with a `threading.Lock`, signs the `logAnomaly(...)` call with the configured Ethereum private key, submits it to Ganache, and emits an `AnomalyLogged` event.

---

## Key Technical Highlights

- **Normal-Only Feature Scaling**: `StandardScaler` is fitted strictly on benign traffic (`labels == 0`) so anomalous byte volumes, durations, and flag combinations stand out in scaled feature space.
- **99th-Percentile Threshold Calibration**: Instead of relying on a naive `0.5` sigmoid cutoff, `calibrate_threshold()` scores normal baseline traffic windows and sets the boundary at the 99th percentile (clamped to `[0.55, 0.97]`) to control false positives.
- **Thread-Safe Blockchain Transactions**: Concurrent packet-capture threads are protected by a mutex (`_nonce_lock`) while fetching pending nonces and signing transactions, preventing `nonce too low` collisions while waiting for transaction receipts outside the lock.
- **Session-Scoped Audit Views**: On backend startup, `BlockchainUtils` records `_session_start_index` so the UI can distinguish current-session alerts from the full historical ledger.
- **Owner-Verified Smart Contract**: `AnomalyRegistry.sol` enforces an `onlyOwner` modifier on `logAnomaly()`, and `BlockchainUtils` verifies at startup that the `.env` signing key matches the deployed contract owner.

---

## Model Architecture & Performance

### Extracted Feature Vector (9 Features)

| Feature | Description |
| :--- | :--- |
| `duration` | Flow lifetime in seconds |
| `protocol_type` | Transport protocol (`0` = TCP, `1` = UDP, `2` = ICMP) |
| `src_bytes` | Cumulative bytes from flow initiator |
| `dst_bytes` | Cumulative bytes from responder |
| `src_port` | Source TCP/UDP port |
| `dst_port` | Destination TCP/UDP port |
| `packet_count` | Cumulative packets in the flow |
| `flag_syn` | Binary TCP SYN flag indicator |
| `flag_fin` | Binary TCP FIN flag indicator |

### Stacked LSTM Network (`backend/ml_model/lstm_model.py`)

```text
Input (100, 9)
  ├─► LSTM(128, return_sequences=True)  ─► BatchNormalization ─► Dropout(0.3)
  ├─► LSTM(64,  return_sequences=True)  ─► BatchNormalization ─► Dropout(0.3)
  ├─► LSTM(32,  return_sequences=False) ─► BatchNormalization ─► Dropout(0.2)
  ├─► Dense(64, ReLU) ─► Dropout(0.2)
  ├─► Dense(32, ReLU)
  └─► Dense(1, Sigmoid) → Anomaly Probability [0.0, 1.0]
```

### Saved Validation Metrics (`backend/ml_model/saved_model/meta.json`)

| Metric | Value |
| :--- | :--- |
| **Validation AUC** | `0.9996` |
| **Validation Accuracy** | `98.52%` |
| **Validation Precision** | `93.18%` |
| **Validation Recall** | `99.91%` |
| **Calibrated Threshold** | `0.8388` |
| **Sequence Window** | `100` packets |

> **Note:** Saved metrics reflect evaluation on the project's training split (CIC-IDS2017 DDoS dataset / synthetic traffic). When deploying on a different network environment, recalibrate the threshold or retrain on local baselines.

---

## Project Structure

```text
anomaly-detection-blockchain/
├── backend/
│   ├── app.py                          # Flask REST API, detection pipeline & live capture loop
│   ├── config.py                       # Deployed smart contract address (updated by deploy.py)
│   ├── requirements.txt                # Python dependencies
│   ├── blockchain/
│   │   ├── contracts/
│   │   │   └── AnomalyRegistry.sol     # Solidity ^0.8.0 audit registry smart contract
│   │   ├── build/contracts/
│   │   │   └── AnomalyRegistry.json    # Compiled ABI & bytecode
│   │   ├── deploy.py                   # Deploys AnomalyRegistry to Ganache & updates config.py
│   │   ├── web3_utils.py               # Thread-safe Web3 client & session-aware query helpers
│   │   └── diagnose_blockchain.py      # Connectivity, owner verification & test TX script
│   └── ml_model/
│       ├── lstm_model.py               # Stacked LSTM definition, trainer, inference & calibrator
│       ├── feature_extractor.py        # PyShark live/PCAP parser & 5-tuple flow aggregator
│       ├── train_lstm.py               # CLI trainer (synthetic, CSV, CIC-IDS2017/2018, PCAP)
│       ├── capture_normal_baseline.py  # Captures 5-minute normal traffic baseline CSV
│       ├── recalibrate.py              # CLI utility to update threshold in meta.json
│       ├── diagnose_lstm.py            # Smoke test for normal, port scan & DoS probabilities
│       └── saved_model/                # Pre-trained weights (.h5), scaler (.pkl) & meta.json
├── frontend/
│   └── gradio_app.py                   # NetGuard Gradio web interface (port 7860)
├── full_pipeline_test.py               # End-to-end test: LSTM → Blockchain → Flask API
├── generate_test_traffic.py            # Live traffic generator for Wireshark/PyShark validation
├── truffle-config.js                   # Truffle compiler (solc 0.8.0) & Ganache network config
├── .env.example                        # Environment variable template
├── CONTRIBUTING.md
└── LICENSE
```

---

## Prerequisites

- **Python** `3.9+` (tested with Python `3.11`)
- **Ganache** (Desktop or CLI) running on `http://127.0.0.1:7545`
- **Truffle** (`npm install -g truffle`) — only needed if modifying/recompiling `AnomalyRegistry.sol`
- **Wireshark / `tshark`** — required for live packet capture and `.pcap` replay via `pyshark` (Windows users should run capture with Administrator privileges and pass the interface index from `tshark -D` or `\Device\NPF_{...}`)

---

## Installation & Setup

### 1. Clone the Repository & Create a Virtual Environment

```bash
git clone https://github.com/<your-username>/anomaly-detection-blockchain.git
cd anomaly-detection-blockchain

python -m venv backend/env
# Windows (PowerShell):
.\backend\env\Scripts\Activate.ps1
# Linux / macOS:
# source backend/env/bin/activate

pip install -r backend/requirements.txt
```

### 2. Configure Environment Variables

Copy the template and add a private key from one of your Ganache accounts:

```bash
cp .env.example .env
```

Edit `.env`:

```env
PRIVATE_KEY=your_ganache_account_private_key_here
```

### 3. Compile & Deploy the Smart Contract

Start **Ganache** on `127.0.0.1:7545`, then compile (optional if using pre-compiled `AnomalyRegistry.json`) and deploy:

```bash
truffle compile
python backend/blockchain/deploy.py
```

`deploy.py` deploys `AnomalyRegistry` using `PRIVATE_KEY` and writes the resulting `CONTRACT_ADDRESS` to `backend/config.py`.

---

## Running the Application

### 1. Start the Flask Backend (`port 5000`)

```bash
python backend/app.py
```

Expected startup output confirms both the LSTM detector and Ganache contract owner verification are active.

### 2. Start the Gradio Dashboard (`port 7860`)

In a second terminal (with the same virtual environment activated):

```bash
python frontend/gradio_app.py
```

Open **`http://127.0.0.1:7860`** in your browser to access:
- **Live Capture**: Start/stop `pyshark` capture on a network interface with optional BPF filters.
- **Manual Detection**: Submit individual flow records and monitor the 100-packet sequence buffer fill.
- **Anomaly Log**: Inspect session or all-time blockchain records, view network stats, or inject synthetic attacks (`port_scan`, `dos`, `icmp`, `exfil`, `all`) for live demos.

---

## Training & Threshold Calibration

Pre-trained artifacts (`lstm_anomaly_model.h5`, `scaler.pkl`, `meta.json`) are included in `backend/ml_model/saved_model/` so you can run the system immediately.

To retrain from scratch:

```bash
# Train on bootstrapped synthetic traffic (20,000 samples)
python backend/ml_model/train_lstm.py

# Train on CIC-IDS2017 / CIC-IDS2018 CSV files (file or directory)
python backend/ml_model/train_lstm.py --cic path/to/CIC-IDS2017/

# Train on a custom labeled CSV
python backend/ml_model/train_lstm.py --csv path/to/labeled_flows.csv
```

To adjust the decision threshold without retraining:

```bash
# 1. Inspect raw probabilities on representative normal & attack patterns
python backend/ml_model/diagnose_lstm.py

# 2. Update the threshold in saved_model/meta.json (restart app.py afterward)
python backend/ml_model/recalibrate.py --threshold 0.78
```

You can also capture a 5-minute normal traffic baseline (`python backend/ml_model/capture_normal_baseline.py`) and invoke `LSTMAnomalyDetector.calibrate_threshold(normal_features, percentile=99)` to fit the cutoff to your local network.

---

## API Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Returns backend, LSTM, and blockchain readiness status |
| `POST` | `/api/detect` | Evaluates one flow JSON record through the 100-packet LSTM pipeline |
| `GET` | `/api/anomalies` | Fetches logged anomalies from `AnomalyRegistry` (`?session_only=true&limit=50`) |
| `GET` | `/api/network_stats` | Returns packet counts, anomaly counts, bandwidth estimate, and top IPs |
| `POST` | `/api/test/inject_attacks` | Injects synthetic attack sequences (`port_scan`, `dos`, `syn_flood`, `ddos`, `icmp`, `exfil`, `all`) |
| `POST` | `/api/capture/start` | Starts background `pyshark` live capture (`interface`, optional `bpf_filter`) |
| `POST` | `/api/capture/stop` | Signals the live capture thread to stop |
| `GET` | `/api/capture/status` | Reports capture thread state, active flows, and packets seen |
| `GET` | `/api/model/info` | Returns loaded threshold, window size, feature names, and validation metrics |

---

## Diagnostics & Testing

```bash
# Verify Ganache connectivity, contract ownership, and test transaction logging
python backend/blockchain/diagnose_blockchain.py

# Verify LSTM scoring on normal HTTP, port scan, and DoS patterns
python backend/ml_model/diagnose_lstm.py

# Run end-to-end integration test (requires Ganache + running Flask server)
python full_pipeline_test.py

# Generate real local test traffic (HTTP, port scan, ICMP ping flood, TCP upload)
python generate_test_traffic.py
```

---

## Contributing

Contributions are welcome! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and verification guidelines.

---

## License

This project is licensed under the [MIT License](LICENSE).

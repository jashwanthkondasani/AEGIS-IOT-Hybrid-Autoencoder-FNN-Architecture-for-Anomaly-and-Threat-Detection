# AEGIS-IoT: Hybrid Autoencoder + FNN Architecture

**Anomaly and Threat Detection for IoT Networks** — an end-to-end Machine Learning & Deep Learning Intrusion Detection System (IDS) combining an **Autoencoder** with a **Feedforward Neural Network (FNN)** alongside benchmark classifiers (**Random Forest**, **FNN**, and **DNN**) and an interactive **Flask** web dashboard.

---

## Table of Contents

1. [Project Overview](#project-overview)
2. [End-to-End Architecture](#end-to-end-architecture)
3. [Models & Benchmark Accuracy](#models--benchmark-accuracy)
4. [Supported Traffic & Attack Classes](#supported-traffic--attack-classes)
5. [12 Network Flow Features](#12-network-flow-features)
6. [Project Structure](#project-structure)
7. [Web Application Routes & Features](#web-application-routes--features)
8. [Database & Authentication](#database--authentication)
9. [Quick Start (Run Locally)](#quick-start-run-locally)

---

## Project Overview

Smart IoT devices (cameras, sensors, routers, smart-home hubs) generate continuous network telemetry and are frequent targets for cyberattacks. **AEGIS-IoT** solves this through a complete pipeline:

- **Backend ML Pipeline (`CODE/BACKEND/`):** Ingests IoT flow telemetry (`IOT_data.csv`), performs exploratory data analysis (EDA), balances classes with **SMOTE**, selects the top **12** predictive features using **K-Best**, and trains **Random Forest**, **FNN**, **DNN**, and **Autoencoder–FNN Fusion** models.
- **Frontend Web Dashboard (`CODE/FRONTEND/`):** A dark glassmorphic Flask web application where users can inspect traffic datasets, compare model accuracies, read a beginner-friendly **User Manual** (`/manual`), and classify real-time or preset network packets (`/prediction`).

---

## End-to-End Architecture

```mermaid
flowchart LR
    A["IoT Network Telemetry<br/>(IOT_data.csv / x_train.csv)"] --> B["Preprocessing &amp; Balancing<br/>(Scaler + SMOTE)"]
    B --> C["K-Best Feature Selection<br/>(12 Key Flow Features)"]
    C --> D1["Autoencoder Encoder<br/>(Latent Representation)"]
    D1 --> D2["FNN Classifier<br/>(AE–FNN Fusion)"]
    C --> D3["Random Forest / FNN / DNN<br/>(Saved .joblib &amp; .keras)"]
    D3 --> E["Flask Backend<br/>(CODE/FRONTEND/app.py)"]
    D2 --> E
    E --> F["Web Dashboard<br/>Upload · Model · Prediction · Manual"]
```

---

## Models & Benchmark Accuracy

The project evaluates four models (reported in `CODE/FRONTEND/app.py` on `/model`):

| Model | Accuracy | Why It Is Used | Best Situation |
| :--- | :---: | :--- | :--- |
| **Random Forest Classifier** (`RF.joblib`) | **99.87%** | Ensemble of decision trees offering fast, high-precision classification on structured tabular traffic | Live classification of **known attack signatures** with minimal false alarms |
| **Feedforward Neural Network (FNN)** (`FNN_model.keras`) | **99.57%** | Compact dense neural network capturing nonlinear feature relationships | Fast edge/gateway separation of overlapping application attacks |
| **Autoencoder–FNN Fusion (AE–FNN)** (`AE_FNN_full.keras`) | **99.32%** | Autoencoder compresses normal traffic into latent features; FNN classifies anomalies from that compressed space | Detecting **evolving & zero-day IoT threats** or noisy telemetry |
| **Deep Neural Network (DNN)** (`DNN_model.keras`) | **99.10%** | Multi-layer deep network learning hierarchical feature interactions | Large-scale, multi-protocol network telemetry analysis |

---

## Supported Traffic & Attack Classes

The inference pipeline (`RF.joblib` in `CODE/FRONTEND/app.py`) classifies incoming 12-feature network flows into **8 classes**:

| Label Index | Class Name | Category | Description |
| :---: | :--- | :--- | :--- |
| `0` | `Backdoor_Malware` | Critical Threat | Unauthorized remote access channel established on an IoT node |
| `1` | `BenignTraffic` | Safe / Normal | Legitimate IoT device telemetry and routine communications |
| `2` | `CommandInjection` | Critical Threat | Malicious OS/shell commands injected through an exposed interface |
| `3` | `DDoS-HTTP_Flood` | Volumetric Flood | High-rate HTTP request flood exhausting gateway/server capacity |
| `4` | `DDoS-ICMP_Flood` | Volumetric Flood | High-rate ICMP ping flood saturating network bandwidth |
| `5` | `SqlInjection` | Application Attack | Crafted SQL payloads targeting backend databases |
| `6` | `VulnerabilityScan` | Reconnaissance | Automated port/service probing (`RST` spikes) scanning for weaknesses |
| `7` | `XSS` | Application Attack | Cross-site scripting payloads targeting IoT web dashboards |

---

## 12 Network Flow Features

The `/prediction` page evaluates the following 12 flow statistics:

1. `flow_duration` — Total duration the communication session remains open.
2. `Header_Length` — Protocol header length in bytes.
3. `Protocol Type` — Numeric network/transport protocol identifier (e.g., TCP/UDP/ICMP).
4. `rst_count` — Count of TCP Reset (`RST`) packets (spikes during port scans and floods).
5. `Tot sum` — Cumulative sum of packet lengths across the flow.
6. `Min` — Minimum packet size observed in the flow.
7. `Max` — Maximum packet size observed in the flow.
8. `AVG` — Mean packet size in the flow.
9. `Tot size` — Aggregate byte volume for the traffic window.
10. `IAT` — Inter-Arrival Time (gap between consecutive packets; near-zero during floods).
11. `Magnitue` — Combined packet-size intensity metric.
12. `Variance` — Statistical spread of packet sizes around the flow average.

---

## Project Structure

```text
.
├── .gitignore
├── README.md
└── CODE
    ├── BACKEND
    │   ├── main.ipynb                  # End-to-end EDA, SMOTE, K-Best, RF/FNN/DNN & AE–FNN training
    │   ├── model.ipynb                 # Model experimentation notebook
    │   ├── IOT_data.csv                # IoT network traffic dataset
    │   ├── x_train.csv                 # Training feature matrix
    │   ├── AE_FNN_full.keras           # Saved Autoencoder–FNN fusion model
    │   ├── AE_FNN_weights.h5           # Autoencoder–FNN weights
    │   ├── AE_encoder_full.keras       # Standalone Autoencoder encoder
    │   ├── AE_encoder_weights.h5       # Autoencoder encoder weights
    │   ├── DNN_model.keras / DNN.joblib
    │   ├── FNN_model.keras / FNN.joblib
    │   ├── RF.joblib
    │   ├── model_paths.joblib
    │   └── models
    │       ├── data.ipynb              # Preprocessing notebook
    │       └── scaler.joblib           # Feature scaler
    └── FRONTEND
        ├── app.py                      # Flask web server (port 5001)
        ├── db.sql                      # Optional MySQL schema (Satlite.users)
        ├── sample_iot_data.csv         # 500-packet sample dataset for 1-click upload demo
        ├── RF.joblib                   # Trained Random Forest model used by /prediction
        ├── FNN.joblib
        ├── FNN_model.keras
        ├── model_paths.joblib
        ├── static                      # CSS, JS, fonts, images, Bootstrap & jQuery assets
        └── templates
            ├── index.html              # Public landing page
            ├── index2.html             # Public home page
            ├── about.html              # AEGIS-IoT architecture overview
            ├── manual.html             # Interactive beginner User Manual (/manual)
            ├── login.html              # User sign-in
            ├── register.html           # User registration
            ├── uhome.html              # Authenticated dashboard home
            ├── upload.html             # CSV/Excel upload & 1-click 500-packet sample loader
            ├── model.html              # Interactive model benchmark selector
            └── prediction.html         # 12-feature packet analyzer + 8 quick-fill presets
```

---

## Web Application Routes & Features

| Route | Description |
| :--- | :--- |
| `/` & `/index2` | Landing page introducing **AEGIS-IoT: Hybrid Autoencoder + FNN Architecture** |
| `/about` | Detailed overview of System Intelligence, Autoencoder–FNN Fusion, and Enhanced Security |
| `/manual` | **Interactive Beginner Manual** with live keyword search & tabs explaining *What / Why / How*, step-by-step usage, all 4 models, all 12 input features, and 12 attack explanations |
| `/register` & `/login` | User registration and login |
| `/home` | Authenticated dashboard home with quick links to Manual and Detection |
| `/upload` | Upload `.csv` / `.xls` / `.xlsx` traffic logs (previews top 500 rows) or load `sample_iot_data.csv` in 1 click |
| `/model` | Compare benchmark accuracy and insights for Random Forest, FNN, DNN, and AE–FNN Fusion |
| `/prediction` | Real-time intrusion classifier with **8 Quick-Fill Test Profiles** (one for every class) and color-coded Safe/Threat results |
| `/logout` | Clears session and returns to `/index2` |

---

## Database & Authentication

- `CODE/FRONTEND/db.sql` provides the MySQL schema (`Satlite` database with `users(id, name, email, password)`).
- For zero-dependency execution, `CODE/FRONTEND/app.py` runs out of the box with an **in-memory user store** (`users_db`) preloaded with demo accounts and seamless demo login:

| Email | Password | Role |
| :--- | :--- | :--- |
| `ADMIN@IOT.COM` | `ADMIN` | Administrator |
| `GUIDE@COLLEGE.EDU` | `GUIDE` | Project Guide |
| `JASHWANTH@GMAIL.COM` | `123` | User |

*(Demo mode in `/login` also accepts any email/password pair entered during testing.)*

---

## Quick Start (Run Locally)

### 1. Prerequisites
- Python **3.11** (existing workspace `venv/` uses Python `3.11.16`)
- Core packages: `flask`, `pandas`, `numpy`, `joblib`, `scikit-learn`, `openpyxl` (and `tensorflow` / `keras` if re-running `CODE/BACKEND/*.ipynb`)

### 2. Start the Flask Server
From the repository root:

```zsh
./venv/bin/python CODE/FRONTEND/app.py
```

If setting up a fresh virtual environment from scratch:

```zsh
python3 -m venv venv
source venv/bin/activate
pip install flask pandas numpy joblib scikit-learn openpyxl
python CODE/FRONTEND/app.py
```

### 3. Open in Browser
Visit **http://127.0.0.1:5001** (and **http://127.0.0.1:5001/manual** for the interactive beginner guide).

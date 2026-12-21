# AEGIS-IoT: Adaptive Intrusion Detection & Threat Mitigation for IoT Networks

**AEGIS-IoT** is an end-to-end **Machine Learning & Deep Learning Intrusion Detection System (IDS)** designed to detect, explain, and help mitigate cyberattacks targeting smart IoT devices. It combines an offline **Autoencoder + FNN** training pipeline and benchmark classifiers (**Random Forest**, **FNN**, **DNN**) with a **Flask + MySQL** web application featuring:

- **5-Step Email OTP Registration & Secure Login** (Gmail SMTP, HMAC-hashed OTPs, CSRF protection, rate limiting)
- **Built-In Live IP Inspector** (`/ip-inspect`) for IoT IPv4, IPv6, `IP:port`, URLs, and `.local` hostnames
- **Real-Time Threat Prediction** (`/prediction`) across **8 traffic/attack classes** with **12 flow features**
- **Threat Control & Attack Prevention Playbooks** persisted to MySQL (`Satlite`)
- **Interactive Knowledge Hub** (`/knowledge-hub`) explaining the application, models, features, and attacks in plain language
- **Admin-Only Audit History Dashboard** (`/history`)

---

## Table of Contents

1. [How the Project Works](#how-the-project-works)
2. [Tech Stack](#tech-stack)
3. [Models & Benchmark Accuracy](#models--benchmark-accuracy)
4. [Supported Traffic & Attack Classes](#supported-traffic--attack-classes)
5. [12 Network Flow Features](#12-network-flow-features)
6. [Email OTP Authentication Flow](#email-otp-authentication-flow)
7. [Database Schema (MySQL `Satlite`)](#database-schema-mysql-satlite)
8. [Web Routes & Pages](#web-routes--pages)
9. [Project Structure](#project-structure)
10. [Setup & Quick Start](#setup--quick-start)
11. [Running Tests](#running-tests)
12. [Security Features](#security-features)
13. [Limitations & Future Enhancements](#limitations--future-enhancements)

---

## How the Project Works

```mermaid
flowchart LR
    A["IoT Network Telemetry<br/>(IOT_data.csv / x_train.csv)"] --> B["Preprocessing &amp; Balancing<br/>(Scaler + SMOTE)"]
    B --> C["K-Best Feature Selection<br/>(12 Flow Features)"]
    C --> D1["Autoencoder Encoder<br/>+ FNN (AE–FNN Fusion)"]
    C --> D2["Random Forest / FNN / DNN<br/>(Saved .joblib &amp; .keras)"]
    D1 --> E["Flask Backend<br/>(CODE/FRONTEND/app.py)"]
    D2 --> E
    I["Live IP Inspector<br/>(ICMP + TCP + HTTP + ARP/WHOIS)"] --> E
    E --> M["MySQL Database<br/>(Satlite)"]
    E --> F["Web UI<br/>Prediction · Playbooks · History · Knowledge Hub"]
```

1. **Offline Training (`CODE/BACKEND/`):** Preprocesses IoT network traffic (`IOT_data.csv`), balances classes using **SMOTE**, selects the top **12** flow features with **K-Best**, and trains **Random Forest**, **FNN**, **DNN**, and **Autoencoder–FNN Fusion** models.
2. **Account Verification (`/register` → `/verify-otp` → `/create-password`):** Users verify their email via a 6-digit OTP delivered over Gmail SMTP before setting a password and creating their account.
3. **Live IP Telemetry Extraction (`/ip-inspect`):** Probes any target IPv4/IPv6/host locally (reverse DNS, ping/RTT, packet loss, TTL, WHOIS/ARP MAC, active OS sockets, 24 IoT/service ports + custom port, and HTTP/TLS headers), profiles the device role, and scales observations into the 12 model features.
4. **Threat Prediction & Mitigation (`/prediction`):** Feeds the 12 features into `RF.joblib` to classify the traffic into one of **8 classes**, logs the scan to MySQL `prediction_logs`, and renders an interactive **Threat Control** checklist and **Attack Prevention** guide. Users can mark threats as `Controlled`, updating MySQL via `POST /api/control/<log_id>`.

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend & Web** | Python 3.11, Flask 3.1.3, Werkzeug 3.1.8 |
| **ML & Deep Learning** | scikit-learn, TensorFlow / Keras, NumPy, Pandas, joblib |
| **Database** | MySQL 8.x / 9.x (`Satlite`), `mysql-connector-python` |
| **Auth & Security** | Python `secrets`, `hmac`, `hashlib`, `smtplib`, `email.message`, `email-validator`, `dnspython`, CSRF tokens, sliding-window rate limiting |
| **Frontend** | HTML5, CSS3 (dark glassmorphic responsive UI), JavaScript, Font Awesome 6 |
| **Testing** | Python `unittest` (automated end-to-end auth & regression tests) |

---

## Models & Benchmark Accuracy

Reported in [CODE/FRONTEND/app.py](CODE/FRONTEND/app.py) on `/model`:

| Model | Artifact | Accuracy | Role |
| :--- | :--- | :---: | :--- |
| **Random Forest Classifier** | `RF.joblib` | **99.87%** | Live web inference on `/prediction` for fast, reliable threat detection |
| **Feedforward Neural Network (FNN)** | `FNN_model.keras` / `FNN.joblib` | **99.57%** | Compact dense neural network for nonlinear IoT traffic patterns |
| **Autoencoder–FNN Fusion (AE–FNN)** | `AE_encoder_full.keras` + `AE_FNN_full.keras` | **99.32%** | Compresses normal traffic into latent features for evolving / zero-day IoT threats |
| **Deep Neural Network (DNN)** | `DNN_model.keras` / `DNN.joblib` | **99.10%** | Deep multi-layer network for hierarchical traffic pattern extraction |

---

## Supported Traffic & Attack Classes

| Label Index | Class Name | Category | Summary |
| :---: | :--- | :--- | :--- |
| `0` | `Backdoor_Malware` | Critical Threat | Unauthorized persistent remote access channel on a compromised device |
| `1` | `BenignTraffic` | Safe / Normal | Normal, healthy IoT sensor and device communications |
| `2` | `CommandInjection` | Critical Threat | Malicious OS/shell commands injected through an exposed interface |
| `3` | `DDoS-HTTP_Flood` | Volumetric Flood | High-rate HTTP request flood exhausting server/gateway resources |
| `4` | `DDoS-ICMP_Flood` | Volumetric Flood | High-volume ICMP ping flood saturating IoT bandwidth |
| `5` | `SqlInjection` | Application Attack | Crafted SQL payloads targeting backend database queries |
| `6` | `VulnerabilityScan` | Reconnaissance | Automated port/service probing with elevated TCP `RST` spikes |
| `7` | `XSS` | Application Attack | Cross-site scripting payloads targeting IoT web dashboards |

---

## 12 Network Flow Features

| # | Feature Name | Meaning |
| :-: | :--- | :--- |
| 1 | `flow_duration` | Total duration the traffic flow stayed open |
| 2 | `Header_Length` | Packet header length |
| 3 | `Protocol_Type` | Numeric network/transport protocol identifier |
| 4 | `rst_count` | Count of TCP Reset (`RST`) packets |
| 5 | `Tot_sum` | Cumulative sum of packet lengths |
| 6 | `Min` | Minimum packet size observed |
| 7 | `Max` | Maximum packet size observed |
| 8 | `AVG` | Average packet size |
| 9 | `Tot_size` | Total flow byte volume |
| 10 | `IAT` | Inter-Arrival Time between consecutive packets |
| 11 | `Magnitue` | Combined flow magnitude intensity *(exact key expected by model)* |
| 12 | `Variance` | Statistical variance of packet sizes |

---

## Email OTP Authentication Flow

```mermaid
flowchart TD
    S1["Step 1: Enter Email (/register)<br/>Validate syntax &amp; normalize"] --> C{"Verified user<br/>exists in users?"}
    C -- Yes --> E1["Show: Email already exists. Please login."]
    C -- No --> S2["Step 2: Generate 6-digit OTP (secrets)<br/>Store HMAC-SHA256 hash in email_otps<br/>Send via Gmail SMTP (TLS)"]
    S2 --> S3["Step 3: Verify OTP (/verify-otp)<br/>5-min expiry · max 5 attempts · 60s resend cooldown"]
    S3 --> S4["Step 4: Create Password (/create-password)<br/>Min 8 chars · confirm match · Werkzeug hash"]
    S4 --> S5["Step 5: Transaction Commit<br/>Insert into users (email_verified = 1)<br/>Delete temp email_otps row"]
    S5 --> L["Redirect to /login<br/>Account created successfully. Please login."]
```

- Users **cannot skip** OTP verification to reach `/create-password`.
- Pending unverified registrations refresh cleanly via `ON DUPLICATE KEY UPDATE` instead of creating duplicate records.
- Simultaneous duplicate creation is blocked with `SELECT ... FOR UPDATE` and a `UNIQUE` constraint on `users.email`.

---

## Database Schema (MySQL `Satlite`)

Defined in [CODE/FRONTEND/db.sql](CODE/FRONTEND/db.sql) and initialized automatically by `init_db()` on server startup:

| Table | Purpose |
| :--- | :--- |
| `users` | Verified user accounts (`id`, `name`, `email` UNIQUE, hashed `password`, `role`, `email_verified`, `email_validation_status`, `created_at`) |
| `email_otps` | Temporary pending registration OTPs (`session_token`, `email`, HMAC `otp_hash`, `otp_expires_at`, `failed_attempts`, `last_sent_at`, `is_verified`, `verified_at`) |
| `prediction_logs` | All scan predictions, severity, category, model used, `control_status` (`Safe` / `Action Required` / `Controlled`), recommended action, and all 12 feature values |
| `dataset_uploads` | Upload/audit tracking metadata |

---

## Web Routes & Pages

| Route | Auth Required | Description |
| :--- | :---: | :--- |
| `/` , `/index2` | No | Landing page |
| `/about` | No | Architecture overview |
| `/knowledge-hub` | No | Tabbed plain-language Knowledge Hub (Workflow, Models, 12 Features, Attack Results) |
| `/register` | No | Step 1: Email entry & duplicate check |
| `/verify-otp` | Pending session | Step 2–3: 6-digit OTP verification |
| `/resend-otp` | Pending session | Resend OTP with 60-second cooldown (`POST`) |
| `/create-password` | Verified OTP session | Step 4–5: Create password (min 8 chars) & create account |
| `/login` | No | Email + password login |
| `/logout` | Yes | Clears Flask session |
| `/home` | **Yes** | Authenticated dashboard |
| `/model` | Available | Model accuracy selector & comparison |
| `/ip-inspect` | Available | Live IPv4/IPv6/IoT telemetry extractor with one-click import to `/prediction` |
| `/prediction` | Available | 12-feature classification, color-coded threat info banner, Control & Prevention playbooks |
| `/api/control/<log_id>` | CSRF required | Updates `prediction_logs.control_status` to `'Controlled'` (`POST`) |
| `/history` | **Admin only** | Full MySQL threat audit log and mitigation status table |
| `/health` | No | JSON health & MySQL connectivity check |

---

## Project Structure

```text
.
├── .gitignore
├── README.md
└── CODE
    ├── BACKEND
    │   ├── main.ipynb                    # EDA, SMOTE, K-Best, RF/FNN/DNN & AE–FNN training
    │   ├── model.ipynb                   # Model experimentation notebook
    │   ├── IOT_data.csv                  # IoT telemetry dataset
    │   ├── x_train.csv                   # Training feature matrix
    │   ├── AE_FNN_full.keras / .h5       # Saved Autoencoder–FNN fusion model & weights
    │   ├── AE_encoder_full.keras / .h5   # Saved Autoencoder encoder & weights
    │   ├── DNN_model.keras / DNN.joblib
    │   ├── FNN_model.keras / FNN.joblib
    │   ├── RF.joblib
    │   ├── model_paths.joblib
    │   └── models
    │       ├── data.ipynb                # Data preprocessing notebook
    │       └── scaler.joblib             # Saved feature scaler
    └── FRONTEND
        ├── .env                          # Local secrets (gitignored — never commit)
        ├── .env.example                  # Placeholder env template
        ├── app.py                        # Flask server (port 5001), auth, ML & IP inspector
        ├── db.sql                        # MySQL schema (Satlite)
        ├── RF.joblib / FNN.joblib / FNN_model.keras / model_paths.joblib
        ├── sample_iot_data.csv
        ├── static/                       # Static assets & vendor files
        ├── templates/
        │   ├── index.html / index2.html  # Landing pages
        │   ├── about.html                # Architecture page
        │   ├── knowledge_hub.html        # Knowledge Hub
        │   ├── register.html             # Multi-step OTP registration UI
        │   ├── login.html                # Login UI
        │   ├── uhome.html                # Authenticated dashboard
        │   ├── model.html                # Model benchmark selector
        │   ├── ip_inspect.html           # Built-in IP Inspector
        │   ├── prediction.html           # Prediction + Threat Control & Prevention UI
        │   └── history.html              # Admin-only MySQL history log
        └── tests
            └── test_email_otp_auth.py    # Automated OTP auth & regression tests
```

---

## Setup & Quick Start

### 1. Configure Environment Variables
Copy the example template and fill in your local values inside `CODE/FRONTEND/.env` (this file is gitignored):

```bash
cp CODE/FRONTEND/.env.example CODE/FRONTEND/.env
```

```env
SECRET_KEY=replace_with_a_strong_64_char_random_secret_key
SESSION_COOKIE_SECURE=False

MYSQL_HOST=127.0.0.1
MYSQL_PORT=3306
MYSQL_USER=root
MYSQL_PASSWORD=your_mysql_password
MYSQL_DATABASE=Satlite

MAIL_SERVER=smtp.gmail.com
MAIL_PORT=587
MAIL_USE_TLS=True
MAIL_USERNAME=your_gmail_address@gmail.com
MAIL_PASSWORD=your_16_char_gmail_app_password
MAIL_DEFAULT_SENDER=your_gmail_address@gmail.com
```

> **Gmail App Password Setup:** Enable **2-Step Verification** on your Google Account, visit `https://myaccount.google.com/apppasswords`, generate a 16-character App Password, and paste it (without spaces) into `MAIL_PASSWORD`. `MAIL_DEFAULT_SENDER` should match `MAIL_USERNAME`.

### 2. Initialize MySQL Database
Make sure MySQL is running locally on port `3306`. Tables are created automatically on startup, or you can run `CODE/FRONTEND/db.sql` directly in MySQL Workbench.

### 3. Install Dependencies & Run Server
```bash
# Optional if installing into a fresh venv
./venv/bin/python -m pip install flask werkzeug mysql-connector-python pandas numpy joblib scikit-learn email-validator

# Start AEGIS-IoT Flask server
./venv/bin/python CODE/FRONTEND/app.py
```

Open **`http://127.0.0.1:5001`** in your browser.

---

## Running Tests

Run the automated end-to-end authentication & regression test suite (uses a local SMTP stub alongside live MySQL `Satlite`):

```bash
./venv/bin/python CODE/FRONTEND/tests/test_email_otp_auth.py
```

Covers:
- Full 4-screen registration (`Email → OTP → Create Password → Login`) and OTP-skip prevention
- Case/whitespace email normalization, duplicate rejection, and pending unverified OTP refresh
- 5-minute OTP expiration, 5-attempt lockout, and 60-second resend cooldown
- Login error handling (`Account not found`, `Incorrect password`, unverified account block)
- Logout & `/home` protection, plus core route and `/prediction` (`DDoS-HTTP_Flood`) checks

---

## Security Features

- **No hardcoded credentials:** Secrets, DB passwords, and Gmail App Passwords load from `.env` (`.gitignore` excludes `.env` and `CODE/FRONTEND/.env`).
- **Secure OTP handling:** Generated via `secrets.randbelow`, stored as keyed HMAC-SHA256 digests (`otp_hash`), checked using `hmac.compare_digest`, never exposed in HTML/JS/logs.
- **Password security:** Hashed via Werkzeug `generate_password_hash` and verified with `check_password_hash`.
- **CSRF protection:** Session-bound tokens enforced globally across state-changing requests (`csrf_token` form field and `X-CSRFToken` header for `fetch` API calls).
- **Session hardening:** `HttpOnly`, `SameSite=Lax`, configurable `Secure`, 4-hour lifetime, and CSRF rotation on login.
- **Rate limiting:** Thread-safe sliding-window limits on `/register`, `/verify-otp`, `/resend-otp`, and `/login`.
- **SQL injection prevention:** Parameterized SQL queries across all MySQL operations.

---

## Limitations & Future Enhancements

**Current Limitations**
- The built-in `/ip-inspect` probe extracts externally observable ICMP/TCP/HTTP/socket telemetry rather than full passive LAN packet capture (PCAP).
- Rate-limiting buckets are stored in memory and reset when the Flask server restarts.

**Planned Enhancements**
- Passive PCAP / eBPF flow ingestion for live inline IoT monitoring
- Redis-backed distributed rate limiting and multi-worker WSGI deployment (Gunicorn/uWSGI)
- Real-time WebSocket/email alerting for Critical threat detections
- Automated router/firewall API blocking integration

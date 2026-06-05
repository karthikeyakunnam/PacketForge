# 📡 PacketForge: Enterprise Network Traffic Analysis (NTA) & SOC Platform

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Python Version](https://img.shields.io/badge/Python-3.9+-green.svg)](https://www.python.org/)
[![PostgreSQL](https://img.shields.io/badge/Database-PostgreSQL-blue.svg)](https://www.postgresql.org/)
[![Docker](https://img.shields.io/badge/Orchestration-Docker-blue.svg)](https://www.docker.com/)

**PacketForge** is a production-grade, modular Network Traffic Analysis (NTA) and Intrusion Detection System (IDS) engineered for modern Security Operations Centers (SOC). The platform ingests live network feeds or PCAP uploads, aggregates packets into NetFlow-style session flows, enriches connections with Geo-IP and Threat Intelligence caching, maps malicious heuristics to the **MITRE ATT&CK®** framework, and broadcasts real-time security alerts to a custom dashboard.

Designed using a three-tier architecture (Ingestion Pipeline, Relational Persistency Layer, and a JWT-Protected REST API), PacketForge implements concurrent thread pools and caching engines to process packet bursts efficiently while serving multi-tenant administrative controls.

---

## 🏗️ System Architecture & Data Flow

PacketForge processes network traffic through an asynchronous pipeline, ensuring separation of concerns between packet ingestion, alert detection, and UI dissemination:

```mermaid
graph TD
    A[Raw Interface Sniff / PCAP File] -->|Raw Frames| B[Scapy Sniff Thread]
    B -->|Parsed Packets| C[Layer-2/3/4 Protocol Parser]
    C -->|Aggregated Flows & Events| D[Analysis Pipeline]
    
    subgraph Analysis Pipeline [Analysis & Enrichment Pipeline]
        D1[Threat Detection Engine] -->|Signatures| D2[MITRE ATT&CK Mapping]
        D3[NetFlow Session Aggregator]
        D4[Dynamic Asset Tracker]
        D5[Geo-IP & Threat Intel Caching]
    end
    
    D2 -->|Write Alerts| E[(PostgreSQL Database)]
    D3 -->|Write Flow Logs| E
    D4 -->|Update Assets| E
    D5 -->|Cache Queries| E
    
    D1 -->|Server-Sent Events| F[Flask SSE Broadcaster]
    F -->|Real-Time stream| G[Live Dark-Mode SOC Dashboard]
    E -->|REST API Queries| H[Flask REST API / JWT RBAC]
    H -->|Secured Routes| G
```

---

## 🌟 Resume-Ready Technical Highlights (ATS-Optimized)

For engineering recruiters and automated parsing software, this system demonstrates advanced proficiency in software engineering, security architecture, and system scalability:

### 1. Asynchronous Ingestion & Protocol Parsing
* **Concurrency**: Utilizes Python `threading` and queue-buffered workers to decouple packet capturing from heavy database write transactions, avoiding packet loss during burst scenarios.
* **Deep Packet Parsing**: Custom parser extracts L2 (Ethernet), L3 (IPv4, IPv6, ARP), and L4 (TCP, UDP, ICMP) headers, dissecting protocols such as HTTP, DNS, TLS, and DHCP.

### 2. Heuristic Threat Detection Engine (Signature-Based IDS)
Applies background statistical window operations to evaluate packets against critical threat vectors, linking outcomes to MITRE ATT&CK matrices:
* **Port Scanning (MITRE Discovery - T1046)**: Tracks unique destination IPs and ports in a 10-second sliding window, flagging hosts probing $>15$ unique targets.
* **SYN Flood DoS (MITRE Impact - T1498)**: Identifies volumetric attacks by monitoring connection states and flagging anomalous ratios ($>30$ TCP SYNs in 5 seconds without matching ACKs).
* **ICMP Volumetric Sweep (MITRE Discovery - T1046 / Impact - T1498)**: Detects network ping sweeps by registering host ICMP rates ($>20$ echo requests in 5 seconds).
* **DNS Tunneling (MITRE Command & Control - T1071.004 / Exfiltration - T1048)**: Computes domain query entropy and length thresholds ($>55$ characters) to flag exfiltration attempts.
* **C2 Beaconing (MITRE Command & Control - T1071)**: Calculates standard deviations ($\sigma < 0.7s$) between consecutive packet timestamps for external destination sockets to uncover periodic heartbeat signals.

### 3. Caching & Persistence Optimization
* **Geo-IP & Threat Intel Caching**: Drastically reduces HTTP latencies and API rate limit usage by maintaining an in-memory and PostgreSQL cache of IP metadata (ASN, ISP, country, threat confidence from AbuseIPDB and AlienVault OTX).
* **Database Performance**: Configured PostgreSQL with indexes on high-query columns (`timestamp`, `source_ip`, `dest_ip`) to enable millisecond queries over millions of flow records.

### 4. Enterprise Identity & Edge Security
* **JWT-Based RBAC**: Implements secure JSON Web Tokens with scope validation, defining clear operational boundaries for three access levels:
  - **Admin**: Full backend control (start/stop captures, upload PCAP files, compile reports, manage users).
  - **Analyst**: Complete search, read-only analytics, alert feeds, and geo-ip lookup access.
  - **Viewer**: Read-only access to dashboard statistics, maps, and pre-compiled reports.
* **Nginx Configuration**: Configured as an API gateway and reverse proxy, explicitly disabling proxy buffering (`proxy_buffering off;`) to support unbuffered Server-Sent Events (SSE) for live-stream alerts.

---

## 🛠️ Technology Stack

* **Backend core**: Python 3, Flask, Scapy, SQLAlchemy (ORM), PyJWT, FPDF2, Psycopg2-Binary
* **Database**: PostgreSQL (Production flow tracking, GeoIP/Threat cache, RBAC store)
* **Frontend UI**: Vanilla HTML5, CSS3 (Premium dark SOC dashboard, glassmorphic widgets), JavaScript ES6 (Chart.js, Leaflet.js Geo-mapping, SSE connection handler)
* **DevOps / Infra**: Docker, Docker Compose, Nginx (Reverse Proxy & SSE streaming gateway)

---

## 🚀 Setup & Deployment Guide

### Option A: Docker Compose (Recommended Production Setup)

This initializes PostgreSQL, Nginx, and the Python backend inside a sandboxed virtual network:

1. **Clone & Navigate**:
   ```bash
   git clone https://github.com/karthikeyakunnam/PacketForge.git
   cd PacketForge
   ```
2. **Build and Run**:
   ```bash
   docker-compose up --build
   ```
3. **Verify App Access**:
   Open **http://localhost:80** in your browser to access the SOC interface (routed through Nginx).

---

### Option B: Native Python Local Setup (macOS / Linux)

1. **Verify Prerequisites**:
   * PostgreSQL (Ensure it is running and accessible: `pg_isready`).
   * Python 3.9+ with `pip` and `venv`.
2. **Database Setup**:
   ```bash
   createdb packetforge
   ```
3. **Virtual Environment & Dependencies**:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   pip install -r web-requirements.txt
   pip install psycopg2-binary pyjwt fpdf2 requests
   ```
4. **Initialize DB & Seed Users**:
   ```bash
   python3 tests/test_db.py
   ```
5. **Run App (Requires sudo for Scapy socket binding)**:
   ```bash
   sudo venv/bin/python3 web/app.py
   ```
   Access the server locally at **http://localhost:5001**.

---

## 📋 Default Credentials & RBAC Matrix

The initial DB seeding populates the following accounts for system validation:

| Username | Password | Role | API Scope Boundaries |
| :--- | :--- | :--- | :--- |
| `admin` | `password123` | **Admin** | Full system operations, PCAP management, Capture control. |
| `analyst` | `analyst123` | **Analyst** | Access search widgets, threat maps, view live telemetry logs. |
| `viewer` | `viewer123` | **Viewer** | Read-only static dashboard metric access. Start/stop captures blocked. |

---

## 🔬 Automated Testing & Verification Suite

PacketForge contains three specialized validation scripts inside the `tests/` directory:

1. **Database Schema Verification**:
   Validates database connections, schema migrations, and user seed files.
   ```bash
   python3 tests/test_db.py
   ```
2. **IDS Threat Detection Engine Validation**:
   Synthesizes simulated port scans, SYN floods, ICMP sweeps, long DNS queries, and periodic beacon intervals, asserting database alerts are logged.
   ```bash
   python3 tests/test_threat_detection.py
   ```
3. **REST API & RBAC Scope Validation**:
   Performs integration tests on JWT authentication tokens and verifies access restriction rules.
   ```bash
   python3 tests/test_apis.py
   ```

---

## 📊 Analytics & SIEM Export Formats

PacketForge acts as a data pipeline for upstream SIEM/SOAR platforms by supporting three forensic export types:
* **PDF Report**: Formatted C-Suite security review summarizing protocol distribution, top talking hosts, and critical alerts.
* **CSV Flow Logs**: Clean CSV dump containing 5-tuple session telemetry for forensic spreadsheets.
* **JSON Metadata**: Dynamic schema exports suitable for ingestion by Splunk, Elastic, or Microsoft Sentinel.

---

## ⚖️ Legal & Security Disclaimer

This application is designed strictly for research, corporate auditing, and educational activities. Running packet sniffers on networks without explicit permission violates privacy laws and user-agreements. The creator assumes no legal liability for misuse of this tool.

---

### 👤 Contact & Developer Profile
* **Developer**: Karthikeya Unnam
* **Email**: [Karthikeyunnam1364@gmail.com](mailto:Karthikeyunnam1364@gmail.com)
* **GitHub Repository**: [https://github.com/karthikeyakunnam/PacketForge](https://github.com/karthikeyakunnam/PacketForge)
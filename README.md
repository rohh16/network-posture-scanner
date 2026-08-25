# Network Posture Scanner
### Visiblaze Security Assessment Tool

A lightweight network posture management tool that discovers network devices, analyses firewall configurations, evaluates them against CIS security benchmarks, and reports findings through a cloud backend on AWS.

---

## Live Architecture

```
┌─────────────────────────────────────────────────────┐
│                   FRONTEND                          │
│           index.html (Dashboard UI)                 │
│   Devices · Firewall Rules · CIS Benchmark Results  │
└──────────────────────┬──────────────────────────────┘
                       │ HTTPS + API Key Auth
┌──────────────────────▼──────────────────────────────┐
│              AWS API GATEWAY (REST API)              │
│   /devices  /firewall-rules  /cis-results           │
│   /summary  /ingest                                 │
└──────────────────────┬──────────────────────────────┘
                       │ Lambda Invocation
┌──────────────────────▼──────────────────────────────┐
│               AWS LAMBDA (Python 3.11)              │
│   getDevices · getFirewallRules · getCisResults     │
│   getSummary · ingestScanData                       │
└──────────────────────┬──────────────────────────────┘
                       │ Read / Write
┌──────────────────────▼──────────────────────────────┐
│              AWS DYNAMODB                           │
│   devices · firewall_rules · cis_results            │
└─────────────────────────────────────────────────────┘
```

---

## Features

### Network Discovery
- Scans target subnet and identifies reachable hosts
- Captures IP address, hostname (via DNS), MAC vendor, open ports and service banners
- Detects services: SSH, HTTP, HTTPS, Telnet, SNMP, MySQL, PostgreSQL, RDP, SMB, FTP
- Handles unreachable hosts gracefully

### Firewall Configuration Analysis
- Parses Cisco IOS style firewall configuration files
- Extracts ACL rules (INGRESS and EGRESS)
- Identifies SNMP community strings
- Detects management protocols (SSH, Telnet)
- Checks logging configuration

### CIS Benchmark Checks (8 checks)

| ID | Check | Severity | CIS Reference |
|----|-------|----------|---------------|
| CIS-NET-001 | No insecure management protocols (Telnet/FTP) | HIGH | CIS Controls v8 — 4.2 |
| CIS-NET-002 | SSH is the only remote management protocol | HIGH | CIS Controls v8 — 4.1 |
| CIS-NET-003 | No weak or default SNMP community strings | HIGH | CIS Controls v8 — 4.2 |
| CIS-NET-004 | No ingress rule allows 0.0.0.0/0 to sensitive ports | CRITICAL | CIS Controls v8 — 12.2 |
| CIS-NET-005 | Egress traffic is filtered — not allow-all | MEDIUM | CIS Controls v8 — 12.4 |
| CIS-NET-006 | Logging enabled and pointed at remote collector | MEDIUM | CIS Controls v8 — 8.2 |
| CIS-NET-007 | RDP not exposed on servers | HIGH | CIS Controls v8 — 4.5 |
| CIS-NET-008 | Database ports not publicly exposed | CRITICAL | CIS Controls v8 — 12.2 |

### AWS Cloud Backend
- Scan results sent to AWS over HTTPS in JSON format
- API key authentication on every endpoint
- Data stored in DynamoDB tables
- REST APIs exposed via API Gateway

### Frontend Dashboard
- Discovered devices with open ports highlighted by risk level
- Firewall rules table with dangerous ports flagged
- CIS benchmark results with PASS/FAIL badges and evidence
- Security score and summary metrics
- Live data from AWS — falls back to latest scan if API unavailable

---

## Project Structure

```
network-posture-scanner/
│
├── scanner/
│   ├── main.py                    # Entry point — runs full scan
│   └── modules/
│       ├── discovery.py           # Network discovery — host scanning, port detection
│       ├── firewall.py            # Firewall config parser
│       ├── benchmark.py           # CIS benchmark checks
│       └── aws_sender.py          # Sends scan results to AWS
│
├── backend/
│   └── app.py                     # Flask REST API (local development)
│
├── frontend/
│   └── index.html                 # Dashboard UI
│
├── docker-compose.yml             # Docker network for real scanning targets
├── requirements.txt               # Python dependencies
└── README.md
```

---

## AWS Infrastructure

| Service | Resource | Purpose |
|---------|----------|---------|
| API Gateway | network-posture-api | REST API with API key auth |
| Lambda | getDevices | Fetch devices from DynamoDB |
| Lambda | getFirewallRules | Fetch firewall rules from DynamoDB |
| Lambda | getCisResults | Fetch CIS results from DynamoDB |
| Lambda | getSummary | Fetch summary stats from DynamoDB |
| Lambda | ingestScanData | Store scan results in DynamoDB |
| DynamoDB | devices | Stores discovered device data |
| DynamoDB | firewall_rules | Stores parsed firewall rules |
| DynamoDB | cis_results | Stores CIS benchmark check results |
| IAM | network-posture-lambda-role | Lambda execution role |

---

## Setup & Installation

### Prerequisites
- Python 3.11+
- AWS Account (free tier)
- AWS CLI configured

### 1. Clone the repository
```bash
git clone https://github.com/rohh16/network-posture-scanner.git
cd network-posture-scanner
```

### 2. Create virtual environment
```bash
python -m venv venv
venv\Scripts\activate     # Windows
source venv/bin/activate  # Mac/Linux
```

### 3. Install dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure AWS credentials
```bash
aws configure
```

### 5. Set your API key
In `scanner/modules/aws_sender.py`:
```python
AWS_API_KEY = "your-api-gateway-key-here"
```

In `frontend/index.html`:
```javascript
const KEY = 'your-api-gateway-key-here';
```

### 6. Run the scanner
```bash
cd scanner
python main.py
```

### 7. Open the dashboard
Open `frontend/index.html` in your browser.

---

## Scan Output Example

```
==================================================
  NETWORK POSTURE SCANNER
  Visiblaze Security Assessment Tool
==================================================

[1/4] Running device discovery...
      Found 5 hosts

[2/4] Analysing firewall configuration...
      Found 10 firewall rules

[3/4] Running CIS benchmark checks...
      Score: 0% (0/8 checks passed)

[4/4] Sending results to AWS...
      Data sent to AWS successfully!
      devices_stored: 5 · rules_stored: 10 · checks_stored: 8

==================================================
  SCAN COMPLETE
  Devices Found    : 5
  Reachable Hosts  : 4
  Firewall Rules   : 10
  Security Score   : 0%
==================================================
```

---

## API Endpoints

All endpoints require `x-api-key` header.

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | /summary | Overall scan summary and metrics |
| GET | /devices | All discovered devices and open ports |
| GET | /firewall-rules | Parsed firewall rules and SNMP config |
| GET | /cis-results | CIS benchmark check results |
| POST | /ingest | Ingest new scan data into DynamoDB |

### Example Request
```bash
curl -H "x-api-key: YOUR_API_KEY" \
  https://YOUR_API_ID.execute-api.ap-south-1.amazonaws.com/prod/summary
```

### Example Response
```json
{
  "total_devices": 5,
  "reachable_devices": 4,
  "total_firewall_rules": 10,
  "benchmark_score": "0%",
  "checks_passed": 0,
  "checks_failed": 8
}
```

---

## Network Targets

The scanner supports multiple target environments:

**Simulated network (default)**
Pre-configured realistic device data representing a misconfigured network. No lab required.

**Docker network (requires virtualisation)**
```bash
docker-compose up -d
# Update SIMULATED_HOSTS in discovery.py with Docker IPs:
# 172.20.0.2, 172.20.0.3, 172.20.0.4, 172.20.0.5
```

**Real network**
Update SIMULATED_HOSTS in discovery.py with real IP addresses on your network.

---

## Security Notes

- API key authentication required on all endpoints
- Data transmitted over HTTPS only
- API keys should never be committed to version control
- Use environment variables or AWS Secrets Manager for production deployments
- The simulated network intentionally contains misconfigurations to demonstrate detection capability

---

## Design Decisions

**Why Flask + AWS Lambda pattern?**
Each Flask route maps directly to a Lambda function. The architecture is identical — swapping Flask for Lambda requires only deployment changes, not code changes.

**Why simulated network data?**
The assignment permits sample firewall configs. The simulated data contains realistic misconfigurations that demonstrate the full capability of all 8 CIS checks.

**Why DynamoDB?**
Serverless, scalable, and native to AWS. Each scan result is stored as a document — a natural fit for the variable structure of device and firewall data.

**Why API key auth?**
Simple, effective, and natively supported by API Gateway REST API with usage plans and rate limiting.

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Scanner | Python 3.11 |
| Local API | Flask + Flask-CORS |
| Cloud Functions | AWS Lambda (Python 3.11) |
| API Layer | AWS API Gateway (REST API) |
| Database | AWS DynamoDB |
| Frontend | HTML5, CSS3, Vanilla JavaScript |
| Auth | API Gateway API Keys + Usage Plans |

---

## Author

**Rohita Arora**
Full Stack Developer · Cybersecurity Enthusiast
rohitaarora16@gmail.com
linkedin.com/in/rohitaarora-645996403
github.com/rohh16
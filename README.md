# Threat Detection AI System

A production-ready ML-powered threat detection system that ingests security logs, detects anomalous and malicious behavior using supervised and unsupervised learning, and provides real-time alerts through an interactive dashboard.

## Features

- **Dual-Model Detection**: Combines Isolation Forest (unsupervised) and XGBoost (supervised) for comprehensive threat detection
- **Real-Time Analysis**: FastAPI-powered REST API with WebSocket support for live alerts
- **Explainable AI**: SHAP values provide interpretable explanations for each detection
- **Interactive Dashboard**: React-based UI showing real-time alerts, investigations, and model metrics
- **Production-Ready**: Docker deployment, Prometheus metrics, comprehensive logging
- **MITRE ATT&CK Mapping**: Detections aligned with adversary techniques

## Quick Start

### Prerequisites

- Python 3.10+
- Node.js 18+ (for dashboard)
- Docker & Docker Compose (optional)

### Option 1: Quick Start Script

```bash
# Install dependencies, generate data, train models, and start API
bash scripts/quickstart.sh
```

### Option 2: Manual Setup

```bash
# 1. Install Python dependencies
pip install -r requirements.txt

# 2. Generate synthetic training data
bash scripts/generate_data.sh

# 3. Train models
bash scripts/train_models.sh

# 4. Start API server
python -m uvicorn src.api.main:app --host 0.0.0.0 --port 8000

# 5. In another terminal, start dashboard
cd dashboard
npm install
npm start
```

### Option 3: Docker Deployment

```bash
# Build and start all services
docker-compose up --build

# Access:
# - API: http://localhost:8000
# - Dashboard: http://localhost:3000
# - API Docs: http://localhost:8000/docs
```

## Testing

```bash
# Run unit tests
pytest tests/ -v

# Test API endpoints
bash scripts/test_api.sh
```

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                   Dashboard (React)                  │
│        Real-time Alerts | Investigation | Metrics    │
└─────────────────────┬───────────────────────────────┘
                      │ WebSocket + REST
┌─────────────────────▼───────────────────────────────┐
│              FastAPI Server (Port 8000)              │
│    /detect | /batch_detect | /health | /metrics     │
└─────────────────────┬───────────────────────────────┘
                      │
┌─────────────────────▼───────────────────────────────┐
│              Threat Detector Engine                  │
│  ┌──────────────────┐  ┌─────────────────────────┐  │
│  │ Isolation Forest │  │  XGBoost Classifier     │  │
│  │  (Unsupervised)  │  │    (Supervised)         │  │
│  └──────────────────┘  └─────────────────────────┘  │
│              SHAP Explainer Integration              │
└─────────────────────┬───────────────────────────────┘
                      │
┌─────────────────────▼───────────────────────────────┐
│           Feature Engineering Pipeline               │
│  Temporal | Command Line | Network | Process         │
└──────────────────────────────────────────────────────┘
```

## Project Structure

```
threat-ai/
├── src/
│   ├── ingestion/           # Data ingestion & synthetic generation
│   ├── features/            # Feature engineering pipeline
│   ├── models/              # Training & inference
│   ├── api/                 # FastAPI server
│   └── utils/               # Config & utilities
├── dashboard/               # React dashboard
│   └── src/components/      # UI components
├── config/                  # Configuration files
├── scripts/                 # Automation scripts
├── tests/                   # Unit & integration tests
├── models/                  # Trained model artifacts
├── data/                    # Training data
└── docker-compose.yml       # Container orchestration
```

## API Endpoints

### Detection

```bash
POST /detect
{
  "timestamp": "2024-01-15T14:30:00",
  "event_type": "process_creation",
  "process_name": "powershell.exe",
  "parent_process": "winword.exe",
  "command_line": "powershell.exe -enc ...",
  "user": "alice",
  "src_ip": "10.0.1.100",
  "dst_ip": "192.168.1.50",
  "dst_port": 4444,
  "bytes_sent": 5000,
  "bytes_recv": 2000
}
```

Response:
```json
{
  "is_threat": true,
  "threat_score": 0.89,
  "severity": "HIGH",
  "explanation": "Alert triggered due to: suspicious_parent_child is suspicious, has_base64 is suspicious",
  "recommended_action": "URGENT: Review alert, validate with analyst, contain if confirmed",
  "top_features": [...]
}
```

### Other Endpoints

- `GET /health` - Health check
- `GET /stats` - Current statistics
- `GET /model/info` - Model information
- `GET /metrics` - Prometheus metrics
- `WS /ws/alerts` - WebSocket for real-time alerts

## Model Performance

Based on synthetic data (10,000 benign + 500 malicious events):

- **XGBoost Classifier**:
  - AUC-ROC: 0.95+
  - Average Precision: 0.90+
  - Precision @ 100: 0.85+

- **Isolation Forest**:
  - Detects novel/unknown attacks
  - Complements supervised approach

## Features Extracted

**Temporal** (5): hour, day_of_week, is_weekend, is_business_hours, is_night

**Command Line** (8): length, has_base64, has_hidden, has_noprofile, has_download, has_bypass, special_char_ratio, entropy

**Network** (6): is_internal_dst, is_common_port, is_high_port, bytes_total, bytes_ratio

**Process** (3): suspicious_parent_child, system_process_user_context

**Aggregate** (6): process counts and distinct entities per time window

## Configuration

Edit `config/config.yaml` to customize:

- Model hyperparameters
- Detection thresholds
- Feature engineering settings
- API configuration

## Monitoring

Prometheus metrics available at `http://localhost:8001/metrics`:

- `predictions_total` - Total predictions made
- `threats_detected` - Total threats detected
- `prediction_latency_seconds` - Prediction latency histogram
- `active_websocket_connections` - Active WebSocket connections

## Production Deployment

1. **Use Real Data**: Replace synthetic data with actual security logs (Sysmon, Zeek, Windows Event Logs, etc.)

2. **Retrain Models**: Train on real incidents and labeled data

3. **Scale**: Deploy on Kubernetes for horizontal scaling

4. **Monitoring**: Integrate with Grafana for visualization

5. **SIEM Integration**: Connect to Splunk, Elastic, or other SIEM platforms

6. **Drift Detection**: Monitor model performance and retrain when drift detected

## Datasets Supported

The system is designed to work with:

- **Mordor** - Simulated adversary datasets
- **BOTS** - Splunk Boss of the SOC datasets
- **EMBER** - Malware binary features
- **EVTX-ATTACK-SAMPLES** - Windows Event Logs with ATT&CK mapping
- **PCAP-ATTACK** - Network packet captures
- **Custom logs** - Sysmon, Zeek, Suricata, CloudTrail, etc.

## Extending the System

### Add New Features

Edit `src/features/feature_engineering.py` and add custom extractors.

### Add New Models

Create new model classes in `src/models/` and update the detector.

### Custom Detections

Integrate Sigma rules or custom detection logic in the pipeline.

## License

MIT License - See LICENSE file for details

## Support

For issues and questions, please open a GitHub issue.

---

**Built with**: Python, scikit-learn, XGBoost, FastAPI, React, Docker

# Quick Setup Guide

## Prerequisites

- Python 3.10+ installed
- pip package manager
- 2GB RAM minimum
- 1GB disk space

## Installation Steps

### 1. Create Virtual Environment (Recommended)

```bash
# Create virtual environment
python3 -m venv venv

# Activate it
# On macOS/Linux:
source venv/bin/activate

# On Windows:
venv\Scripts\activate
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

This will install:
- pandas, numpy (data processing)
- scikit-learn, xgboost (ML models)
- fastapi, uvicorn (API server)
- shap (explainability)
- prometheus-client (monitoring)
- And more...

### 3. Generate Training Data

```bash
bash scripts/generate_data.sh
```

This creates `data/raw/security_logs.parquet` with:
- 10,000 benign events
- 500 malicious events (MITRE ATT&CK based)

### 4. Train Models

```bash
bash scripts/train_models.sh
```

This trains and saves:
- Isolation Forest model
- XGBoost classifier
- Feature pipeline
- Performance metrics

Training takes ~30 seconds on a modern laptop.

### 5. Start the API Server

```bash
python -m uvicorn src.api.main:app --host 0.0.0.0 --port 8000
```

API will be available at:
- http://localhost:8000
- API Docs: http://localhost:8000/docs
- Health: http://localhost:8000/health

### 6. Test the API

In a new terminal:

```bash
bash scripts/test_api.sh
```

This will:
- Check API health
- Test malicious event detection
- Test benign event detection
- Show statistics

### 7. (Optional) Start Dashboard

```bash
cd dashboard
npm install
npm start
```

Dashboard opens at http://localhost:3000

---

## Alternative: Docker Setup

If you prefer Docker:

```bash
# Build and start all services
docker-compose up --build

# Access:
# - API: http://localhost:8000
# - Dashboard: http://localhost:3000
```

---

## Troubleshooting

### "Module not found" errors

Make sure virtual environment is activated:
```bash
source venv/bin/activate  # macOS/Linux
venv\Scripts\activate     # Windows
```

Then reinstall:
```bash
pip install -r requirements.txt
```

### "Permission denied" on scripts

Make scripts executable:
```bash
chmod +x scripts/*.sh
```

### API won't start

Check if models are trained:
```bash
ls -lh models/
```

You should see:
- `isolation_forest.joblib`
- `xgboost_model.joblib`
- `feature_pipeline.joblib`

If missing, run:
```bash
bash scripts/train_models.sh
```

### Port already in use

Change the port:
```bash
python -m uvicorn src.api.main:app --host 0.0.0.0 --port 8080
```

---

## Quick Test

After setup, test with curl:

```bash
curl -X POST http://localhost:8000/detect \
  -H "Content-Type: application/json" \
  -d '{
    "timestamp": "2024-01-15T14:30:00",
    "event_type": "process_creation",
    "process_name": "powershell.exe",
    "parent_process": "winword.exe",
    "command_line": "powershell.exe -enc aQBlAHgAIAAoAA==",
    "user": "alice",
    "src_ip": "10.0.1.100",
    "dst_ip": "192.168.1.50",
    "dst_port": 4444,
    "bytes_sent": 5000,
    "bytes_recv": 2000
  }'
```

Expected response: High severity threat detection with explanation.

---

## Next Steps

1. Read `README.md` for full documentation
2. Read `IMPLEMENTATION.md` for technical details
3. Review `config/config.yaml` to customize settings
4. Check `/docs` endpoint for interactive API documentation

---

## Support

If you encounter issues:
1. Check logs in `logs/` directory
2. Verify all prerequisites are installed
3. Try the Docker setup as alternative
4. Open a GitHub issue with error details

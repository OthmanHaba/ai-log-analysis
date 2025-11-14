# Enhanced Threat Detection AI - Setup Guide

Complete setup guide for the enhanced threat detection system with ensemble models, transformers, and Grafana-style UI.

## 🚀 What's New

### Machine Learning Enhancements
- **DistilBERT Transformer** for command-line analysis (pre-trained + fine-tuned)
- **LSTM Sequence Model** for temporal attack pattern detection
- **CatBoost** for better categorical feature handling
- **TabNet** for neural network tabular learning
- **Ensemble Architecture** combining all models with meta-learner
- **Transfer Learning** from Mordor APT datasets
- **Multi-task Learning** for technique prediction

### UI Enhancements
- **Grafana-style Dark Theme** - Complete UI redesign
- **Real-time Panels** - Live metrics and stats
- **Enhanced Alert Cards** - Rich threat information
- **Model Contributions** - See individual model predictions
- **MITRE ATT&CK Techniques** - Automatic technique inference

## 📋 Prerequisites

- Python 3.10+
- Node.js 18+
- Mac with M1/M2/M3 chip (for GPU acceleration) OR CPU
- 8GB+ RAM recommended
- 10GB+ free disk space

## ⚙️ Installation

### Step 1: Install Python Dependencies

```bash
# Install new dependencies (includes PyTorch, transformers, CatBoost, TabNet)
pip install -r requirements.txt

# This will install:
# - PyTorch with MPS (Mac GPU) support
# - Transformers (HuggingFace)
# - CatBoost, TabNet
# - Sentence-transformers
# - All existing dependencies
```

### Step 2: Test GPU Configuration

```bash
# Test Mac GPU (MPS) support
python src/utils/device_config.py

# You should see:
# ✅ Using Mac GPU (MPS)
# ✅ Device test passed!
```

### Step 3: Download Real Datasets (Optional but Recommended)

```bash
# Download Mordor datasets and PowerShell malware corpus
bash scripts/download_datasets.sh

# Or manually:
python scripts/download_datasets.py

# This downloads:
# - Mordor APT simulation datasets (20 files, ~100MB)
# - PowerShell malware command corpus
```

### Step 4: Generate Synthetic Training Data

```bash
# Generate synthetic security logs
bash scripts/generate_data.sh

# This creates data/raw/security_logs.parquet with 10,500 events
```

### Step 5: Train Enhanced Models

```bash
# Option A: Full training with all models (recommended)
python src/models/train_ensemble.py

# Option B: Skip transformer training (faster)
python src/models/train_ensemble.py --no-transformer

# Option C: No Mordor data (synthetic only)
python src/models/train_ensemble.py --no-mordor

# Option D: Use transformer embeddings as features
python src/models/train_ensemble.py --transformer-embeddings

# Training will take 20-60 minutes depending on options and hardware
```

### Step 6: Start API Server

```bash
# Start FastAPI server
python -m uvicorn src.api.main:app --host 0.0.0.0 --port 8000

# Or with auto-reload:
uvicorn src.api.main:app --reload
```

### Step 7: Start Grafana-style Dashboard

```bash
cd dashboard

# Install dependencies (if not already done)
npm install

# Option A: Start with Grafana-style UI (NEW)
# First, replace index.js with the new one:
cp src/index-grafana.js src/index.js

npm start

# Option B: Keep original UI
npm start
```

## 🎯 Quick Start (All-in-One)

```bash
# 1. Install dependencies
pip install -r requirements.txt
cd dashboard && npm install && cd ..

# 2. Download datasets
bash scripts/download_datasets.sh

# 3. Generate synthetic data
bash scripts/generate_data.sh

# 4. Train models (this takes time!)
python src/models/train_ensemble.py

# 5. Start API
python -m uvicorn src.api.main:app --host 0.0.0.0 --port 8000 &

# 6. Start Grafana UI
cd dashboard
cp src/index-grafana.js src/index.js
npm start
```

## 📊 Accessing the System

Once running:
- **Dashboard**: http://localhost:3000
- **API Docs**: http://localhost:8000/docs
- **API Health**: http://localhost:8000/health
- **Model Info**: http://localhost:8000/model/info
- **Metrics**: http://localhost:8000/metrics

## 🧪 Testing the Enhanced System

### Test API Endpoints

```bash
# Test health
curl http://localhost:8000/health

# Test model info (see which models are loaded)
curl http://localhost:8000/model/info

# Test prediction with new fields
curl -X POST http://localhost:8000/detect \
  -H "Content-Type: application/json" \
  -d '{
    "timestamp": "2024-01-15T14:30:00",
    "event_type": "process_creation",
    "process_name": "powershell.exe",
    "parent_process": "winword.exe",
    "command_line": "powershell.exe -enc SQBFAFgA",
    "user": "alice",
    "src_ip": "10.0.1.100",
    "dst_ip": "192.168.1.50",
    "dst_port": 4444,
    "bytes_sent": 5000,
    "bytes_recv": 2000
  }'

# Response now includes:
# - predicted_technique: MITRE ATT&CK technique ID
# - model_contributions: Individual model scores
```

### Test Individual Components

```bash
# Test CommandLineTransformer
python src/models/transformers/command_line_transformer.py

# Test LSTM Sequence Model
python src/models/sequence/lstm_sequence_detector.py

# Test CatBoost and TabNet
python src/models/ensemble/tabular_models.py

# Test Enhanced Detector
python src/models/enhanced_predict.py
```

## 🏗️ Architecture Overview

### Model Pipeline

```
Input Event
    ↓
Feature Engineering
    ↓
┌─────────────────────┬──────────────────┬───────────────────┬──────────────┐
│ Isolation Forest    │    XGBoost       │    CatBoost       │   TabNet     │
│  (Unsupervised)     │  (Supervised)    │  (Categorical)    │   (Neural)   │
└─────────────────────┴──────────────────┴───────────────────┴──────────────┘
                                ↓
                         Meta-Learner (Logistic Regression)
                                ↓
                    Final Prediction + Technique + Explanations
```

### CommandLine Transformer (Optional)

```
Command-Line Text
    ↓
DistilBERT Tokenizer
    ↓
Fine-tuned DistilBERT Model
    ↓
Embeddings → Can be used as additional features for ensemble
```

## 📈 Model Performance

Expected performance on Mordor + Synthetic data:

| Model | AUC-ROC | Avg Precision |
|-------|---------|---------------|
| XGBoost | 0.95+ | 0.90+ |
| CatBoost | 0.96+ | 0.92+ |
| TabNet | 0.94+ | 0.88+ |
| **Ensemble** | **0.97+** | **0.95+** |

## 🔧 Troubleshooting

### PyTorch MPS Issues

If you get MPS errors:
```bash
# Disable MPS and use CPU
export PYTORCH_ENABLE_MPS_FALLBACK=1
python src/models/train_ensemble.py
```

### Memory Issues

If training fails with OOM:
```bash
# Reduce batch sizes in config
# Or train without transformer:
python src/models/train_ensemble.py --no-transformer
```

### Dependencies Conflicts

```bash
# Create fresh virtual environment
python -m venv venv_enhanced
source venv_enhanced/bin/activate
pip install -r requirements.txt
```

## 🎨 Grafana UI Features

The new Grafana-style dashboard includes:

1. **Dark Theme** - Grafana's signature dark blue/gray colors
2. **Stat Panels** - Real-time metrics with trend indicators
3. **Alert Cards** - Color-coded by severity (Critical/High/Medium/Low)
4. **Panel Components** - Modular, reusable Grafana-style panels
5. **Real-time Updates** - WebSocket connection for live alerts
6. **Model Info** - See which models are active
7. **Alert Details** - Expandable cards with full threat information
8. **Responsive Design** - Works on all screen sizes

## 📁 Project Structure

```
threat-ai/
├── src/
│   ├── models/
│   │   ├── transformers/        # NEW: BERT models
│   │   ├── sequence/            # NEW: LSTM models
│   │   ├── ensemble/            # NEW: Ensemble architecture
│   │   ├── train_ensemble.py    # NEW: Comprehensive training
│   │   └── enhanced_predict.py  # NEW: Enhanced inference
│   ├── ingestion/
│   │   └── mordor_parser.py     # NEW: Mordor dataset parser
│   └── utils/
│       └── device_config.py     # NEW: GPU configuration
├── dashboard/
│   └── src/
│       ├── theme/               # NEW: Grafana theme
│       ├── components/
│       │   ├── Panel.js         # NEW: Base panel
│       │   ├── StatPanel.js     # NEW: Stat display
│       │   └── AlertCard.js     # NEW: Alert cards
│       ├── GrafanaApp.js        # NEW: Main Grafana UI
│       └── grafana-app.css      # NEW: Grafana styles
├── models/
│   ├── ensemble/                # NEW: Saved ensemble models
│   └── pretrained/              # NEW: Fine-tuned transformers
└── data/
    └── real_datasets/           # NEW: Mordor + malware corpus
```

## 🚦 Next Steps

1. **Fine-tune on Real Data**: Replace synthetic with your own security logs
2. **Add Custom Features**: Extend feature engineering for your environment
3. **Tune Thresholds**: Adjust detection thresholds based on your FP/FN tolerance
4. **Monitor Performance**: Track model metrics over time
5. **Retrain Periodically**: Update models as attack patterns evolve

## 📚 Additional Resources

- [Mordor Datasets](https://github.com/OTRF/Security-Datasets)
- [MITRE ATT&CK](https://attack.mitre.org/)
- [HuggingFace Transformers](https://huggingface.co/docs/transformers)
- [CatBoost Documentation](https://catboost.ai/)
- [TabNet Paper](https://arxiv.org/abs/1908.07442)

## 🐛 Known Issues

1. **MPS (Mac GPU) limitations**: Some operations may fall back to CPU
2. **Transformer training time**: Fine-tuning can take 10-30 minutes
3. **Memory usage**: Ensemble requires ~2-4GB RAM
4. **WebSocket reconnection**: May need manual refresh if connection drops

## 📝 License

MIT License - See LICENSE file

---

**Built with**: PyTorch, Transformers, CatBoost, TabNet, FastAPI, React, Grafana-inspired UI

#!/bin/bash

echo "========================================="
echo "Threat Detection AI - Quick Start"
echo "========================================="

# Check if Python is installed
if ! command -v python3 &> /dev/null; then
    echo "Error: Python 3 is not installed"
    exit 1
fi

# Install dependencies
echo -e "\n[1/4] Installing Python dependencies..."
pip3 install -r requirements.txt -q

# Generate data
echo -e "\n[2/4] Generating synthetic security logs..."
bash scripts/generate_data.sh

# Train models
echo -e "\n[3/4] Training ML models..."
bash scripts/train_models.sh

# Start API
echo -e "\n[4/4] Starting API server..."
echo "API will be available at http://localhost:8000"
echo "Dashboard will be available at http://localhost:3000 (after npm install in dashboard/)"
echo ""
echo "To test the API, run: bash scripts/test_api.sh"
echo ""

python3 -m uvicorn src.api.main:app --host 0.0.0.0 --port 8000

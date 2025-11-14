#!/bin/bash

echo "=============================="
echo "Training Threat Detection Models"
echo "=============================="

if [ ! -f "data/raw/security_logs.parquet" ]; then
    echo "Error: Training data not found!"
    echo "Please run: bash scripts/generate_data.sh"
    exit 1
fi

python3 src/models/train.py --data data/raw/security_logs.parquet --output models

echo ""
echo "✓ Models trained and saved to models/"

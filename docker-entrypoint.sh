#!/bin/bash
set -e

echo "=== Threat Detection AI - Container Startup ==="

# Check if models exist
if [ ! -f "models/xgboost_model.joblib" ] || [ ! -f "models/isolation_forest.joblib" ]; then
    echo ""
    echo "⚠️  Models not found. Training models..."
    echo ""

    # Generate data if not exists
    if [ ! -f "data/raw/security_logs.parquet" ]; then
        echo "Generating synthetic training data..."
        python3 -c "
import sys
sys.path.append('.')
from src.ingestion.synthetic_data import SyntheticLogGenerator
from pathlib import Path

Path('data/raw').mkdir(parents=True, exist_ok=True)
generator = SyntheticLogGenerator()
df = generator.generate_dataset(
    n_benign=10000,
    n_malicious=500,
    output_path='data/raw/security_logs.parquet'
)
print(f'\n✓ Generated {len(df)} events')
"
    fi

    # Train models
    echo ""
    echo "Training models (this takes ~30 seconds)..."
    python3 src/models/train.py --data data/raw/security_logs.parquet --output models
    echo ""
    echo "✓ Models trained successfully!"
fi

echo ""
echo "✅ Starting API server..."
echo "   API: http://0.0.0.0:8000"
echo "   Docs: http://0.0.0.0:8000/docs"
echo ""

# Start the API server
exec "$@"

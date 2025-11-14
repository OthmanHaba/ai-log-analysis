#!/bin/bash

echo "=================================="
echo "Generating Synthetic Security Logs"
echo "=================================="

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

print('\n✓ Dataset generated successfully!')
print(f'  Location: data/raw/security_logs.parquet')
print(f'  Total events: {len(df):,}')
print(f'  Malicious: {df[\"is_malicious\"].sum()} ({df[\"is_malicious\"].mean()*100:.2f}%)')
"

echo ""
echo "Done!"

#!/bin/bash
# Download real security datasets for transfer learning

echo "Downloading real security datasets..."
python scripts/download_datasets.py

echo ""
echo "Dataset download complete!"
echo "Next step: Install new dependencies with: pip install -r requirements.txt"

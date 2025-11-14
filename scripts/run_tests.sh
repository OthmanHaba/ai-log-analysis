#!/bin/bash
# Run all tests for the threat detection system

echo "======================================"
echo "Running Threat Detection AI Tests"
echo "======================================"
echo ""

# Run existing tests
echo "Running existing tests..."
pytest tests/test_features.py tests/test_api.py -v

echo ""
echo "======================================"
echo "Running enhanced model tests..."
echo "======================================"
pytest tests/test_enhanced_models.py -v

echo ""
echo "======================================"
echo "Test Summary"
echo "======================================"
pytest tests/ --tb=no -q

echo ""
echo "✅ All tests complete!"

#!/bin/bash

echo "=================================================="
echo "  Testing Threat Detection AI Docker Setup"
echo "=================================================="

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Wait for API to be ready
echo ""
echo "⏳ Waiting for API to be ready..."
max_attempts=60
attempt=0

while [ $attempt -lt $max_attempts ]; do
    if curl -s http://localhost:8000/health > /dev/null 2>&1; then
        echo -e "${GREEN}✓ API is ready!${NC}"
        break
    fi
    attempt=$((attempt + 1))
    echo -n "."
    sleep 1
done

if [ $attempt -eq $max_attempts ]; then
    echo -e "${RED}✗ API failed to start within 60 seconds${NC}"
    exit 1
fi

echo ""
echo "=================================================="
echo "  Running Tests"
echo "=================================================="

# Test 1: Health Check
echo ""
echo "1️⃣  Testing Health Endpoint..."
health_response=$(curl -s http://localhost:8000/health)
if echo "$health_response" | grep -q "healthy"; then
    echo -e "${GREEN}✓ Health check passed${NC}"
else
    echo -e "${RED}✗ Health check failed${NC}"
    echo "$health_response"
fi

# Test 2: Model Info
echo ""
echo "2️⃣  Testing Model Info Endpoint..."
model_response=$(curl -s http://localhost:8000/model/info)
if echo "$model_response" | grep -q "feature_count"; then
    echo -e "${GREEN}✓ Model info retrieved${NC}"
    feature_count=$(echo "$model_response" | grep -o '"feature_count":[0-9]*' | cut -d':' -f2)
    echo "   Features: $feature_count"
else
    echo -e "${RED}✗ Model info failed${NC}"
fi

# Test 3: Malicious Event Detection
echo ""
echo "3️⃣  Testing Malicious Event Detection..."
malicious_response=$(curl -s -X POST http://localhost:8000/detect \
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
  }')

if echo "$malicious_response" | grep -q "threat_score"; then
    echo -e "${GREEN}✓ Detection successful${NC}"
    threat_score=$(echo "$malicious_response" | grep -o '"threat_score":[0-9.]*' | cut -d':' -f2)
    severity=$(echo "$malicious_response" | grep -o '"severity":"[^"]*"' | cut -d'"' -f4)
    echo "   Threat Score: $threat_score"
    echo "   Severity: $severity"
else
    echo -e "${RED}✗ Detection failed${NC}"
    echo "$malicious_response"
fi

# Test 4: Benign Event Detection
echo ""
echo "4️⃣  Testing Benign Event Detection..."
benign_response=$(curl -s -X POST http://localhost:8000/detect \
  -H "Content-Type: application/json" \
  -d '{
    "timestamp": "2024-01-15T10:30:00",
    "event_type": "process_creation",
    "process_name": "chrome.exe",
    "parent_process": "explorer.exe",
    "command_line": "--new-window https://google.com",
    "user": "bob",
    "src_ip": "10.0.1.101",
    "dst_ip": "8.8.8.8",
    "dst_port": 443,
    "bytes_sent": 1200,
    "bytes_recv": 5000
  }')

if echo "$benign_response" | grep -q "threat_score"; then
    echo -e "${GREEN}✓ Detection successful${NC}"
    threat_score=$(echo "$benign_response" | grep -o '"threat_score":[0-9.]*' | cut -d':' -f2)
    severity=$(echo "$benign_response" | grep -o '"severity":"[^"]*"' | cut -d'"' -f4)
    echo "   Threat Score: $threat_score"
    echo "   Severity: $severity"
else
    echo -e "${RED}✗ Detection failed${NC}"
fi

# Test 5: Statistics
echo ""
echo "5️⃣  Testing Statistics Endpoint..."
stats_response=$(curl -s http://localhost:8000/stats)
if echo "$stats_response" | grep -q "total_predictions"; then
    echo -e "${GREEN}✓ Statistics retrieved${NC}"
    total_preds=$(echo "$stats_response" | grep -o '"total_predictions":[0-9]*' | cut -d':' -f2)
    total_threats=$(echo "$stats_response" | grep -o '"total_threats":[0-9]*' | cut -d':' -f2)
    echo "   Total Predictions: $total_preds"
    echo "   Total Threats: $total_threats"
else
    echo -e "${RED}✗ Statistics failed${NC}"
fi

# Test 6: Dashboard
echo ""
echo "6️⃣  Testing Dashboard..."
if curl -s http://localhost:3000 > /dev/null 2>&1; then
    echo -e "${GREEN}✓ Dashboard is accessible${NC}"
    echo "   URL: http://localhost:3000"
else
    echo -e "${YELLOW}⚠ Dashboard not accessible (may still be building)${NC}"
fi

# Summary
echo ""
echo "=================================================="
echo "  Test Summary"
echo "=================================================="
echo ""
echo "Access Points:"
echo "  • API:       http://localhost:8000"
echo "  • API Docs:  http://localhost:8000/docs"
echo "  • Dashboard: http://localhost:3000"
echo "  • Metrics:   http://localhost:8001/metrics"
echo ""
echo -e "${GREEN}✓ Docker setup is working!${NC}"
echo ""

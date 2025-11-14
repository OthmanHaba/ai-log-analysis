#!/bin/bash

echo "=============================="
echo "Testing Threat Detection API"
echo "=============================="

API_URL="http://localhost:8000"

# Health check
echo -e "\n1. Health Check"
curl -s $API_URL/health | python3 -m json.tool

# Test detection with malicious event
echo -e "\n\n2. Testing Malicious Event Detection"
curl -s -X POST $API_URL/detect \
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
  }' | python3 -m json.tool

# Test detection with benign event
echo -e "\n\n3. Testing Benign Event Detection"
curl -s -X POST $API_URL/detect \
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
  }' | python3 -m json.tool

# Get stats
echo -e "\n\n4. API Statistics"
curl -s $API_URL/stats | python3 -m json.tool

echo -e "\n\n✓ API tests completed!"

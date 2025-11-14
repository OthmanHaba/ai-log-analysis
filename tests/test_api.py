"""
Integration tests for API
"""
import sys
sys.path.append('.')

import pytest
from fastapi.testclient import TestClient
from src.api.main import app

client = TestClient(app)

def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert "status" in data
    assert "model_loaded" in data

def test_model_info():
    response = client.get("/model/info")
    assert response.status_code == 200
    data = response.json()
    assert "feature_count" in data
    assert "models" in data

def test_detect_endpoint():
    event = {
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
    }

    response = client.post("/detect", json=event)
    assert response.status_code == 200

    data = response.json()
    assert "is_threat" in data
    assert "threat_score" in data
    assert "severity" in data
    assert "explanation" in data

def test_stats_endpoint():
    response = client.get("/stats")
    assert response.status_code == 200
    data = response.json()
    assert "total_predictions" in data
    assert "total_threats" in data

if __name__ == "__main__":
    pytest.main([__file__, "-v"])

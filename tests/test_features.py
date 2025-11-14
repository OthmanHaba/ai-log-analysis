"""
Unit tests for feature engineering
"""
import sys
sys.path.append('.')

import pytest
import pandas as pd
from datetime import datetime
from src.features.feature_engineering import (
    TemporalFeatureExtractor,
    CommandLineFeatureExtractor,
    NetworkFeatureExtractor,
    ProcessFeatureExtractor,
    FeaturePipeline
)

@pytest.fixture
def sample_event():
    return pd.DataFrame([{
        'timestamp': '2024-01-15 14:30:00',
        'event_type': 'process_creation',
        'process_name': 'powershell.exe',
        'parent_process': 'winword.exe',
        'command_line': 'powershell.exe -enc aQBlAHgAIAAoAA==',
        'user': 'alice',
        'src_ip': '10.0.1.100',
        'dst_ip': '192.168.1.50',
        'dst_port': 4444,
        'bytes_sent': 5000,
        'bytes_recv': 2000
    }])

def test_temporal_features(sample_event):
    extractor = TemporalFeatureExtractor()
    result = extractor.transform(sample_event)

    assert 'hour' in result.columns
    assert 'day_of_week' in result.columns
    assert 'is_weekend' in result.columns
    assert 'is_business_hours' in result.columns
    assert result['hour'].iloc[0] == 14
    assert result['is_business_hours'].iloc[0] == 1

def test_commandline_features(sample_event):
    extractor = CommandLineFeatureExtractor()
    result = extractor.transform(sample_event)

    assert 'cmd_length' in result.columns
    assert 'has_base64' in result.columns
    assert 'entropy' in result.columns
    assert result['has_base64'].iloc[0] == 1  # Contains -enc

def test_network_features(sample_event):
    extractor = NetworkFeatureExtractor()
    result = extractor.transform(sample_event)

    assert 'is_internal_dst' in result.columns
    assert 'is_common_port' in result.columns
    assert 'bytes_total' in result.columns
    assert result['bytes_total'].iloc[0] == 7000

def test_process_features(sample_event):
    extractor = ProcessFeatureExtractor()
    result = extractor.transform(sample_event)

    assert 'suspicious_parent_child' in result.columns
    assert result['suspicious_parent_child'].iloc[0] == 1  # powershell from winword

def test_full_pipeline(sample_event):
    pipeline = FeaturePipeline()
    pipeline.fit(sample_event)

    result = pipeline.transform(sample_event)

    assert len(result.columns) > 0
    assert len(pipeline.feature_names) > 0
    assert result.shape[0] == 1

if __name__ == "__main__":
    pytest.main([__file__, "-v"])

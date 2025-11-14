"""
Comprehensive tests for enhanced threat detection models
Tests for transformers, LSTM, ensemble, and integration
"""
import sys
sys.path.append('.')

import pytest
import numpy as np
import pandas as pd
from sklearn.datasets import make_classification
from sklearn.model_selection import train_test_split
import tempfile
from pathlib import Path

from src.models.transformers.command_line_transformer import CommandLineTransformer
from src.models.sequence.lstm_sequence_detector import LSTMSequenceTrainer, LSTMSequenceDetector
from src.models.ensemble.tabular_models import CatBoostThreatDetector, TabNetThreatDetector
from src.models.ensemble.threat_ensemble import ThreatEnsemble
from src.models.enhanced_predict import EnhancedThreatDetector
from src.features.feature_engineering import FeaturePipeline

class TestCommandLineTransformer:
    """Test CommandLineTransformer class"""

    def test_initialization(self):
        """Test model initialization"""
        model = CommandLineTransformer()
        assert model is not None
        assert model.tokenizer is not None
        assert model.model is not None

    def test_preprocess_command(self):
        """Test command preprocessing"""
        model = CommandLineTransformer()

        # Test normal command
        cmd = "powershell.exe Get-Process"
        processed = model.preprocess_command(cmd)
        assert processed == cmd

        # Test empty command
        empty = model.preprocess_command("")
        assert empty == "[EMPTY]"

        # Test None command
        none_cmd = model.preprocess_command(None)
        assert none_cmd == "[EMPTY]"

    def test_tokenize_batch(self):
        """Test batch tokenization"""
        model = CommandLineTransformer()

        commands = [
            "powershell.exe Get-Process",
            "cmd.exe /c dir",
            "notepad.exe document.txt"
        ]

        encodings = model.tokenize_batch(commands)
        assert 'input_ids' in encodings
        assert 'attention_mask' in encodings
        assert len(encodings['input_ids']) == 3

    def test_predict_batch(self):
        """Test batch prediction"""
        model = CommandLineTransformer()

        commands = [
            "powershell.exe Get-Process",
            "powershell.exe -enc SQBFAFgA"  # Suspicious
        ]

        probs = model.predict_batch(commands)
        assert len(probs) == 2
        assert all(0 <= p <= 1 for p in probs)

    def test_get_embeddings(self):
        """Test embedding extraction"""
        model = CommandLineTransformer()

        commands = ["powershell.exe Get-Process", "cmd.exe"]
        embeddings = model.get_embeddings(commands)

        assert embeddings.shape[0] == 2
        assert embeddings.shape[1] == 768  # DistilBERT hidden size

    def test_save_load(self):
        """Test model save and load"""
        model = CommandLineTransformer()

        with tempfile.TemporaryDirectory() as tmpdir:
            # Save
            model.save(tmpdir)
            assert Path(tmpdir, 'metadata.joblib').exists()

            # Load
            loaded = CommandLineTransformer.load(tmpdir)
            assert loaded is not None


class TestLSTMSequenceDetector:
    """Test LSTM sequence model"""

    def test_model_creation(self):
        """Test LSTM model creation"""
        model = LSTMSequenceDetector(
            input_size=20,
            hidden_size=64,
            num_layers=2
        )
        assert model is not None
        assert model.input_size == 20
        assert model.hidden_size == 64

    def test_forward_pass(self):
        """Test forward pass"""
        import torch

        model = LSTMSequenceDetector(input_size=10, hidden_size=32)
        batch_size = 16
        seq_len = 15

        x = torch.randn(batch_size, seq_len, 10)
        logits, attention = model(x)

        assert logits.shape == (batch_size, 2)  # Binary classification
        if model.use_attention:
            assert attention.shape == (batch_size, seq_len)

    def test_trainer_sequence_creation(self):
        """Test sequence creation from events"""
        trainer = LSTMSequenceTrainer(input_size=10)

        # Create dummy event data
        df = pd.DataFrame({
            'timestamp': pd.date_range('2024-01-01', periods=100, freq='1min'),
            'user': ['alice'] * 50 + ['bob'] * 50,
            'feature1': np.random.randn(100),
            'feature2': np.random.randn(100),
            'feature3': np.random.randn(100),
            'feature4': np.random.randn(100),
            'feature5': np.random.randn(100),
            'feature6': np.random.randn(100),
            'feature7': np.random.randn(100),
            'feature8': np.random.randn(100),
            'feature9': np.random.randn(100),
            'feature10': np.random.randn(100),
            'is_malicious': [0] * 90 + [1] * 10
        })

        sequences, labels = trainer.create_sequences_from_events(
            df, window_size=10, stride=5
        )

        assert len(sequences) > 0
        assert len(sequences) == len(labels)

    def test_training(self):
        """Test LSTM training"""
        # Create dummy sequences
        input_size = 10
        num_sequences = 50
        seq_length = 8

        sequences = [np.random.randn(seq_length, input_size).tolist() for _ in range(num_sequences)]
        labels = np.random.randint(0, 2, num_sequences).tolist()

        trainer = LSTMSequenceTrainer(input_size=input_size, hidden_size=32, num_layers=1)

        # Train for 2 epochs
        history = trainer.train(
            sequences[:40], labels[:40],
            sequences[40:], labels[40:],
            epochs=2,
            batch_size=8
        )

        assert 'train_loss' in history
        assert 'train_acc' in history
        assert len(history['train_loss']) == 2

    def test_prediction(self):
        """Test LSTM prediction"""
        input_size = 10
        sequences = [np.random.randn(8, input_size).tolist() for _ in range(5)]

        trainer = LSTMSequenceTrainer(input_size=input_size, hidden_size=32)
        probs, attention = trainer.predict(sequences)

        assert len(probs) == 5
        assert all(0 <= p <= 1 for p in probs)


class TestTabularModels:
    """Test CatBoost and TabNet models"""

    @pytest.fixture
    def sample_data(self):
        """Create sample classification data"""
        X, y = make_classification(
            n_samples=500,
            n_features=20,
            n_informative=15,
            n_classes=2,
            weights=[0.9, 0.1],
            random_state=42
        )
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
        return X_train, X_test, y_train, y_test

    def test_catboost_training(self, sample_data):
        """Test CatBoost training"""
        X_train, X_test, y_train, y_test = sample_data

        model = CatBoostThreatDetector(iterations=10)
        model.train(X_train, y_train, X_test, y_test)

        assert model.is_trained
        assert model.model is not None

    def test_catboost_prediction(self, sample_data):
        """Test CatBoost prediction"""
        X_train, X_test, y_train, y_test = sample_data

        model = CatBoostThreatDetector(iterations=10)
        model.train(X_train, y_train)

        probs = model.predict_proba(X_test)
        assert len(probs) == len(X_test)
        assert all(0 <= p <= 1 for p in probs)

    def test_catboost_save_load(self, sample_data):
        """Test CatBoost save and load"""
        X_train, X_test, y_train, y_test = sample_data

        model = CatBoostThreatDetector(iterations=10)
        model.train(X_train, y_train)

        with tempfile.TemporaryDirectory() as tmpdir:
            model.save(tmpdir)
            loaded = CatBoostThreatDetector.load(tmpdir)

            # Test predictions match
            original_probs = model.predict_proba(X_test[:5])
            loaded_probs = loaded.predict_proba(X_test[:5])
            np.testing.assert_array_almost_equal(original_probs, loaded_probs, decimal=5)

    def test_tabnet_training(self, sample_data):
        """Test TabNet training"""
        X_train, X_test, y_train, y_test = sample_data

        model = TabNetThreatDetector()
        model.train(X_train, y_train, X_test, y_test, max_epochs=5, patience=3)

        assert model.is_trained

    def test_tabnet_prediction(self, sample_data):
        """Test TabNet prediction"""
        X_train, X_test, y_train, y_test = sample_data

        model = TabNetThreatDetector()
        model.train(X_train, y_train, max_epochs=5)

        probs = model.predict_proba(X_test)
        assert len(probs) == len(X_test)
        assert all(0 <= p <= 1 for p in probs)


class TestThreatEnsemble:
    """Test ensemble architecture"""

    @pytest.fixture
    def ensemble_data(self):
        """Create data for ensemble testing"""
        X, y = make_classification(
            n_samples=1000,
            n_features=30,
            n_informative=20,
            n_classes=2,
            weights=[0.95, 0.05],
            random_state=42
        )
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
        X_train, X_val, y_train, y_val = train_test_split(X_train, y_train, test_size=0.2, random_state=42)
        return X_train, X_val, X_test, y_train, y_val, y_test

    def test_ensemble_creation(self):
        """Test ensemble initialization"""
        ensemble = ThreatEnsemble(
            use_isolation_forest=True,
            use_xgboost=True,
            use_catboost=True,
            use_tabnet=True
        )
        assert ensemble is not None

    def test_ensemble_training(self, ensemble_data):
        """Test ensemble training"""
        X_train, X_val, X_test, y_train, y_val, y_test = ensemble_data

        ensemble = ThreatEnsemble(
            use_isolation_forest=True,
            use_xgboost=True,
            use_catboost=True,
            use_tabnet=False  # Skip for speed
        )

        results = ensemble.train(X_train, y_train, X_val, y_val)

        assert ensemble.is_trained
        assert 'ensemble' in results
        assert results['ensemble']['auc_roc'] > 0

    def test_ensemble_prediction(self, ensemble_data):
        """Test ensemble prediction"""
        X_train, X_val, X_test, y_train, y_val, y_test = ensemble_data

        ensemble = ThreatEnsemble(
            use_isolation_forest=True,
            use_xgboost=True,
            use_catboost=False,
            use_tabnet=False
        )

        ensemble.train(X_train, y_train, X_val, y_val)

        # Test prediction
        probs = ensemble.predict_proba(X_test)
        assert len(probs) == len(X_test)
        assert all(0 <= p <= 1 for p in probs)

        # Test binary predictions
        preds = ensemble.predict(X_test)
        assert all(p in [0, 1] for p in preds)

    def test_model_contributions(self, ensemble_data):
        """Test getting individual model contributions"""
        X_train, X_val, X_test, y_train, y_val, y_test = ensemble_data

        ensemble = ThreatEnsemble(
            use_isolation_forest=True,
            use_xgboost=True
        )
        ensemble.train(X_train, y_train, X_val, y_val)

        contributions = ensemble.get_model_contributions(X_test[:5])

        assert 'isolation_forest' in contributions
        assert 'xgboost' in contributions
        assert len(contributions['xgboost']) == 5

    def test_ensemble_save_load(self, ensemble_data):
        """Test ensemble save and load"""
        X_train, X_val, X_test, y_train, y_val, y_test = ensemble_data

        ensemble = ThreatEnsemble(use_xgboost=True, use_catboost=False, use_tabnet=False)
        ensemble.train(X_train, y_train, X_val, y_val)

        with tempfile.TemporaryDirectory() as tmpdir:
            ensemble.save(tmpdir)
            loaded = ThreatEnsemble.load(tmpdir)

            # Test predictions match
            original_probs = ensemble.predict_proba(X_test[:10])
            loaded_probs = loaded.predict_proba(X_test[:10])
            np.testing.assert_array_almost_equal(original_probs, loaded_probs, decimal=5)


class TestEnhancedThreatDetector:
    """Test enhanced threat detector integration"""

    def test_enhanced_detector_creation(self):
        """Test enhanced detector can be created"""
        # This will fail if models not trained, which is expected
        try:
            detector = EnhancedThreatDetector(model_dir='models')
            assert detector is not None
        except Exception as e:
            # Expected if models not trained yet
            assert "Failed to load models" in str(e) or "No such file" in str(e)

    def test_technique_inference(self):
        """Test MITRE technique inference"""
        # Create a mock detector instance
        from src.models.enhanced_predict import EnhancedThreatDetector

        # Test the _infer_technique method directly
        event = pd.Series({
            'command_line': 'powershell.exe -enc encoded_command',
            'process_name': 'powershell.exe'
        })

        detector = EnhancedThreatDetector.__new__(EnhancedThreatDetector)
        technique = detector._infer_technique(event)

        assert technique == 'T1059.001'  # PowerShell

    def test_severity_calculation(self):
        """Test severity level calculation"""
        detector = EnhancedThreatDetector.__new__(EnhancedThreatDetector)

        assert detector._calculate_severity(0.95) == 'CRITICAL'
        assert detector._calculate_severity(0.8) == 'HIGH'
        assert detector._calculate_severity(0.6) == 'MEDIUM'
        assert detector._calculate_severity(0.4) == 'LOW'
        assert detector._calculate_severity(0.2) == 'INFO'


def test_feature_pipeline_integration():
    """Test feature pipeline with new models"""
    # Create sample security log data
    df = pd.DataFrame({
        'timestamp': pd.date_range('2024-01-01', periods=100, freq='1H'),
        'event_type': ['process_creation'] * 100,
        'process_name': ['powershell.exe'] * 50 + ['chrome.exe'] * 50,
        'parent_process': ['cmd.exe'] * 50 + ['explorer.exe'] * 50,
        'command_line': ['Get-Process'] * 100,
        'user': ['alice'] * 100,
        'src_ip': ['10.0.1.1'] * 100,
        'dst_ip': ['192.168.1.1'] * 100,
        'dst_port': [443] * 100,
        'bytes_sent': np.random.randint(100, 10000, 100),
        'bytes_recv': np.random.randint(100, 10000, 100),
        'is_malicious': [0] * 90 + [1] * 10
    })

    # Test feature pipeline
    pipeline = FeaturePipeline()
    pipeline.fit(df)

    X = pipeline.transform(df)

    assert X is not None
    assert len(X) == 100
    assert len(pipeline.feature_names) > 0


if __name__ == '__main__':
    pytest.main([__file__, '-v'])

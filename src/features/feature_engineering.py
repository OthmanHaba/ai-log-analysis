"""
Feature engineering pipeline for security log data
"""
import pandas as pd
import numpy as np
from sklearn.preprocessing import RobustScaler, LabelEncoder
from sklearn.base import BaseEstimator, TransformerMixin
import joblib
import re
from datetime import datetime

class TemporalFeatureExtractor(BaseEstimator, TransformerMixin):
    """Extract time-based features"""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        X = X.copy()
        X['timestamp'] = pd.to_datetime(X['timestamp'])
        X['hour'] = X['timestamp'].dt.hour
        X['day_of_week'] = X['timestamp'].dt.dayofweek
        X['is_weekend'] = (X['day_of_week'] >= 5).astype(int)
        X['is_business_hours'] = ((X['hour'] >= 9) & (X['hour'] <= 17)).astype(int)
        X['is_night'] = ((X['hour'] >= 22) | (X['hour'] <= 6)).astype(int)
        return X

class CommandLineFeatureExtractor(BaseEstimator, TransformerMixin):
    """Extract features from command line strings"""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        X = X.copy()
        X['command_line'] = X['command_line'].fillna('')

        # Length features
        X['cmd_length'] = X['command_line'].str.len()

        # Suspicious patterns
        X['has_base64'] = X['command_line'].str.contains(r'-enc|-encodedcommand', case=False, regex=True).astype(int)
        X['has_hidden'] = X['command_line'].str.contains(r'-w hidden|-windowstyle hidden', case=False, regex=True).astype(int)
        X['has_noprofile'] = X['command_line'].str.contains(r'-nop|-noprofile', case=False, regex=True).astype(int)
        X['has_download'] = X['command_line'].str.contains(r'downloadstring|iex|invoke-expression|webclient', case=False, regex=True).astype(int)
        X['has_bypass'] = X['command_line'].str.contains(r'-bypass|-executionpolicy bypass', case=False, regex=True).astype(int)
        X['has_credential'] = X['command_line'].str.contains(r'mimikatz|lsass|procdump|credential', case=False, regex=True).astype(int)

        # Special characters (obfuscation indicators)
        X['special_char_ratio'] = X['command_line'].apply(self._special_char_ratio)
        X['entropy'] = X['command_line'].apply(self._entropy)

        return X

    @staticmethod
    def _special_char_ratio(cmd):
        if len(cmd) == 0:
            return 0
        special = len(re.findall(r'[^a-zA-Z0-9\s]', cmd))
        return special / len(cmd)

    @staticmethod
    def _entropy(s):
        if len(s) == 0:
            return 0
        prob = [float(s.count(c)) / len(s) for c in dict.fromkeys(list(s))]
        return -sum([p * np.log2(p) for p in prob])

class AggregateFeatureExtractor(BaseEstimator, TransformerMixin):
    """Extract aggregate/window features"""

    def __init__(self, windows=[300, 3600, 86400]):
        self.windows = windows  # seconds: 5min, 1hr, 24hr

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        X = X.copy()
        X['timestamp'] = pd.to_datetime(X['timestamp'])
        X = X.sort_values('timestamp')

        # Initialize columns
        for window in self.windows:
            window_name = self._window_name(window)
            X[f'process_count_{window_name}'] = 0
            X[f'distinct_users_{window_name}'] = 0
            X[f'distinct_ips_{window_name}'] = 0

        # Calculate rolling features (simplified for performance)
        if 'user' in X.columns:
            X['user_process_count'] = X.groupby('user').cumcount()

        # Count-based features
        X['process_name_count'] = X.groupby('process_name').cumcount()
        X['parent_process_count'] = X.groupby('parent_process').cumcount()

        return X

    @staticmethod
    def _window_name(seconds):
        if seconds < 3600:
            return f"{seconds//60}m"
        elif seconds < 86400:
            return f"{seconds//3600}h"
        else:
            return f"{seconds//86400}d"

class NetworkFeatureExtractor(BaseEstimator, TransformerMixin):
    """Extract network-based features"""

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        X = X.copy()

        # IP features
        X['is_internal_dst'] = X['dst_ip'].str.startswith(('10.', '192.168.', '172.')).astype(int)
        X['is_private_src'] = X['src_ip'].str.startswith(('10.', '192.168.', '172.')).astype(int)

        # Port features
        X['is_common_port'] = X['dst_port'].isin([80, 443, 53, 22]).astype(int)
        X['is_high_port'] = (X['dst_port'] > 1024).astype(int)

        # Traffic features
        X['bytes_total'] = X['bytes_sent'] + X['bytes_recv']
        X['bytes_ratio'] = X['bytes_sent'] / (X['bytes_recv'] + 1)  # Avoid division by zero

        return X

class ProcessFeatureExtractor(BaseEstimator, TransformerMixin):
    """Extract process relationship features"""

    def __init__(self):
        self.suspicious_parents = {
            'powershell.exe': ['winword.exe', 'excel.exe', 'outlook.exe', 'acrobat.exe'],
            'cmd.exe': ['winword.exe', 'excel.exe', 'outlook.exe'],
            'wscript.exe': ['winword.exe', 'excel.exe'],
            'cscript.exe': ['winword.exe', 'excel.exe'],
        }

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        X = X.copy()

        # Suspicious parent-child relationships
        X['suspicious_parent_child'] = X.apply(self._check_suspicious_parent, axis=1)

        # System process from user context
        system_processes = ['svchost.exe', 'lsass.exe', 'services.exe', 'csrss.exe']
        X['system_process_user_context'] = (
            X['process_name'].isin(system_processes) &
            (~X['user'].isin(['SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE']))
        ).astype(int)

        return X

    def _check_suspicious_parent(self, row):
        process = row['process_name'].lower()
        parent = row['parent_process'].lower()

        if process in self.suspicious_parents:
            return int(parent in self.suspicious_parents[process])
        return 0

class FeaturePipeline:
    """Complete feature engineering pipeline"""

    def __init__(self):
        self.temporal_extractor = TemporalFeatureExtractor()
        self.cmdline_extractor = CommandLineFeatureExtractor()
        self.aggregate_extractor = AggregateFeatureExtractor()
        self.network_extractor = NetworkFeatureExtractor()
        self.process_extractor = ProcessFeatureExtractor()

        self.label_encoders = {}
        self.scaler = RobustScaler()
        self.feature_names = None

    def fit(self, X, y=None):
        """Fit the pipeline"""
        X = self._extract_features(X)

        # Fit label encoders for categorical features
        categorical_cols = ['event_type', 'process_name', 'parent_process', 'user']
        for col in categorical_cols:
            if col in X.columns:
                le = LabelEncoder()
                le.fit(X[col].astype(str))
                self.label_encoders[col] = le

        # Select and fit scaler on numeric features
        X_encoded = self._encode_features(X)
        numeric_cols = X_encoded.select_dtypes(include=[np.number]).columns.tolist()

        # Remove target if present
        if 'is_malicious' in numeric_cols:
            numeric_cols.remove('is_malicious')
        if 'technique' in X_encoded.columns:
            numeric_cols = [c for c in numeric_cols if c != 'technique']

        self.feature_names = numeric_cols
        self.scaler.fit(X_encoded[numeric_cols])

        return self

    def transform(self, X):
        """Transform data"""
        X = self._extract_features(X)
        X = self._encode_features(X)

        # Scale numeric features
        X_scaled = X.copy()
        X_scaled[self.feature_names] = self.scaler.transform(X[self.feature_names])

        return X_scaled[self.feature_names]

    def fit_transform(self, X, y=None):
        """Fit and transform"""
        return self.fit(X, y).transform(X)

    def _extract_features(self, X):
        """Apply all feature extractors"""
        X = self.temporal_extractor.transform(X)
        X = self.cmdline_extractor.transform(X)
        X = self.aggregate_extractor.transform(X)
        X = self.network_extractor.transform(X)
        X = self.process_extractor.transform(X)
        return X

    def _encode_features(self, X):
        """Encode categorical features"""
        X = X.copy()
        for col, le in self.label_encoders.items():
            if col in X.columns:
                # Handle unseen categories
                X[col] = X[col].astype(str).apply(
                    lambda x: le.transform([x])[0] if x in le.classes_ else -1
                )
        return X

    def save(self, path):
        """Save pipeline"""
        joblib.dump({
            'temporal_extractor': self.temporal_extractor,
            'cmdline_extractor': self.cmdline_extractor,
            'aggregate_extractor': self.aggregate_extractor,
            'network_extractor': self.network_extractor,
            'process_extractor': self.process_extractor,
            'label_encoders': self.label_encoders,
            'scaler': self.scaler,
            'feature_names': self.feature_names
        }, path)

    @classmethod
    def load(cls, path):
        """Load pipeline"""
        data = joblib.load(path)
        pipeline = cls()
        pipeline.temporal_extractor = data['temporal_extractor']
        pipeline.cmdline_extractor = data['cmdline_extractor']
        pipeline.aggregate_extractor = data['aggregate_extractor']
        pipeline.network_extractor = data['network_extractor']
        pipeline.process_extractor = data['process_extractor']
        pipeline.label_encoders = data['label_encoders']
        pipeline.scaler = data['scaler']
        pipeline.feature_names = data['feature_names']
        return pipeline

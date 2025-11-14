"""
Enhanced Inference Module for Threat Detection
Supports both legacy (IF + XGBoost) and new ensemble models
"""
import pandas as pd
import numpy as np
import joblib
from pathlib import Path
import shap
import sys
sys.path.append('.')

from src.features.feature_engineering import FeaturePipeline
from src.models.ensemble.threat_ensemble import ThreatEnsemble

class EnhancedThreatDetector:
    """
    Production inference for threat detection
    Automatically detects and loads either legacy or ensemble models
    """

    def __init__(self, model_dir='models', use_ensemble=True):
        """
        Args:
            model_dir: Directory containing trained models
            use_ensemble: Try to load ensemble if available (fallback to legacy)
        """
        self.model_dir = Path(model_dir)
        self.use_ensemble = use_ensemble
        self.ensemble_available = False

        # Model components
        self.feature_pipeline = None
        self.ensemble = None

        # Legacy components (fallback)
        self.isolation_forest = None
        self.xgboost_model = None
        self.explainer = None

        self.load_models()

    def load_models(self):
        """Load models (ensemble or legacy)"""
        print(f"Loading models from {self.model_dir}...")

        # Load feature pipeline (always required)
        self.feature_pipeline = FeaturePipeline.load(
            self.model_dir / 'feature_pipeline.joblib'
        )
        print(f"✅ Feature pipeline loaded ({len(self.feature_pipeline.feature_names)} features)")

        # Try to load ensemble first
        if self.use_ensemble and (self.model_dir / 'ensemble').exists():
            try:
                print("Loading ensemble models...")
                self.ensemble = ThreatEnsemble.load(self.model_dir / 'ensemble')
                self.ensemble_available = True
                print("✅ Ensemble models loaded")
                return
            except Exception as e:
                print(f"⚠️  Failed to load ensemble: {e}")
                print("   Falling back to legacy models...")

        # Fallback to legacy models
        print("Loading legacy models (Isolation Forest + XGBoost)...")

        try:
            self.isolation_forest = joblib.load(self.model_dir / 'isolation_forest.joblib')
            self.xgboost_model = joblib.load(self.model_dir / 'xgboost_model.joblib')

            # Initialize SHAP explainer
            print("Initializing SHAP explainer...")
            self.explainer = shap.TreeExplainer(self.xgboost_model)

            print("✅ Legacy models loaded successfully")

        except Exception as e:
            raise RuntimeError(f"Failed to load models: {e}")

    def predict(self, event_data):
        """
        Predict threat for a single event or batch

        Args:
            event_data: dict or DataFrame

        Returns:
            dict or list of dicts with predictions and explanations
        """
        # Convert to DataFrame if dict
        if isinstance(event_data, dict):
            df = pd.DataFrame([event_data])
            single_event = True
        else:
            df = event_data.copy()
            single_event = False

        # Extract features
        X = self.feature_pipeline.transform(df)

        # Use ensemble or legacy prediction
        if self.ensemble_available:
            results = self._predict_ensemble(X, df)
        else:
            results = self._predict_legacy(X, df)

        return results[0] if single_event else results

    def _predict_ensemble(self, X, df):
        """Predict using ensemble models"""
        X_np = X.values if isinstance(X, pd.DataFrame) else X

        # Get ensemble predictions
        ensemble_proba = self.ensemble.predict_proba(X_np)
        ensemble_pred = self.ensemble.predict(X_np)

        # Get individual model contributions
        contributions = self.ensemble.get_model_contributions(X_np)

        # Get feature importance from best available model
        if self.ensemble.xgboost_model:
            feature_importance = self.ensemble.xgboost_model.feature_importances_
        elif self.ensemble.catboost_model:
            feature_importance = self.ensemble.catboost_model.model.get_feature_importance()
        else:
            feature_importance = np.zeros(len(self.feature_pipeline.feature_names))

        # Build results
        results = []
        for i in range(len(df)):
            # Get top features
            top_features = self._get_top_features_from_importance(
                X.iloc[i] if isinstance(X, pd.DataFrame) else X[i],
                feature_importance
            )

            # Calculate severity
            threat_score = float(ensemble_proba[i])
            severity = self._calculate_severity(threat_score)

            # Extract technique if available
            technique = df.iloc[i].get('technique', 'unknown') if 'technique' in df.columns else 'unknown'

            result = {
                'is_threat': bool(ensemble_pred[i]),
                'threat_probability': threat_score,
                'threat_score': threat_score,
                'severity': severity,
                'top_features': top_features,
                'explanation': self._generate_explanation(top_features, threat_score),
                'recommended_action': self._recommend_action(threat_score),
                'predicted_technique': self._infer_technique(df.iloc[i]) if technique == 'unknown' else technique,
                'model_contributions': {
                    name: float(contrib[i])
                    for name, contrib in contributions.items()
                }
            }
            results.append(result)

        return results

    def _predict_legacy(self, X, df):
        """Predict using legacy models (IF + XGBoost)"""
        # Isolation Forest prediction
        if_pred = self.isolation_forest.predict(X)
        if_score = self.isolation_forest.decision_function(X)

        # XGBoost prediction
        xgb_pred = self.xgboost_model.predict(X)
        xgb_proba = self.xgboost_model.predict_proba(X)[:, 1]

        # SHAP values for explanation
        shap_values = self.explainer.shap_values(X)

        # Aggregate results
        results = []
        for i in range(len(df)):
            # Calculate combined threat score
            threat_score = self._calculate_threat_score(if_score[i], xgb_proba[i])

            # Get top contributing features
            top_features = self._get_top_features(X.iloc[i], shap_values[i])

            result = {
                'is_threat': bool(xgb_pred[i] == 1 or if_pred[i] == -1),
                'threat_probability': float(xgb_proba[i]),
                'anomaly_score': float(-if_score[i]),
                'threat_score': float(threat_score),
                'severity': self._calculate_severity(threat_score),
                'top_features': top_features,
                'explanation': self._generate_explanation(top_features, xgb_proba[i]),
                'recommended_action': self._recommend_action(threat_score)
            }
            results.append(result)

        return results

    def _calculate_threat_score(self, if_score, xgb_proba):
        """Combine IF and XGBoost scores (legacy)"""
        if_normalized = 1 / (1 + np.exp(if_score))
        threat_score = 0.6 * xgb_proba + 0.4 * if_normalized
        return threat_score

    def _calculate_severity(self, threat_score):
        """Calculate severity level"""
        if threat_score >= 0.9:
            return 'CRITICAL'
        elif threat_score >= 0.7:
            return 'HIGH'
        elif threat_score >= 0.5:
            return 'MEDIUM'
        elif threat_score >= 0.3:
            return 'LOW'
        else:
            return 'INFO'

    def _get_top_features(self, X_row, shap_row, top_n=5):
        """Get top contributing features with SHAP values (legacy)"""
        feature_names = self.feature_pipeline.feature_names

        top_indices = np.argsort(np.abs(shap_row))[-top_n:][::-1]

        top_features = []
        for idx in top_indices:
            top_features.append({
                'feature': feature_names[idx],
                'value': float(X_row.iloc[idx] if isinstance(X_row, pd.Series) else X_row[idx]),
                'shap_value': float(shap_row[idx]),
                'contribution': 'increases' if shap_row[idx] > 0 else 'decreases'
            })

        return top_features

    def _get_top_features_from_importance(self, X_row, importance, top_n=5):
        """Get top features from feature importance (ensemble)"""
        feature_names = self.feature_pipeline.feature_names

        top_indices = np.argsort(importance)[-top_n:][::-1]

        top_features = []
        for idx in top_indices:
            top_features.append({
                'feature': feature_names[idx],
                'value': float(X_row.iloc[idx] if isinstance(X_row, pd.Series) else X_row[idx]),
                'importance': float(importance[idx]),
                'contribution': 'high_importance'
            })

        return top_features

    def _generate_explanation(self, top_features, threat_proba):
        """Generate human-readable explanation"""
        if threat_proba < 0.3:
            return "Behavior appears normal based on historical patterns."

        explanations = []
        for feat in top_features[:3]:
            feature_name = feat['feature']
            if 'contribution' in feat and feat['contribution'] == 'increases':
                explanations.append(f"{feature_name} is suspicious")
            elif 'importance' in feat:
                explanations.append(f"{feature_name} indicates threat")

        if explanations:
            return "Alert triggered due to: " + ", ".join(explanations)
        else:
            return "Multiple weak indicators suggest potential threat."

    def _recommend_action(self, threat_score):
        """Recommend action based on threat score"""
        if threat_score >= 0.9:
            return "IMMEDIATE: Isolate host, kill process, investigate"
        elif threat_score >= 0.7:
            return "URGENT: Review alert, validate with analyst, contain if confirmed"
        elif threat_score >= 0.5:
            return "INVESTIGATE: Analyst review recommended within 24 hours"
        elif threat_score >= 0.3:
            return "MONITOR: Log for future correlation"
        else:
            return "No action required"

    def _infer_technique(self, event):
        """Infer MITRE ATT&CK technique from event characteristics"""
        cmd = str(event.get('command_line', '')).lower()
        process = str(event.get('process_name', '')).lower()

        # Simple rule-based inference
        if 'powershell' in process and any(x in cmd for x in ['-enc', '-w hidden', 'downloadstring']):
            return 'T1059.001'  # PowerShell
        elif 'mimikatz' in cmd or 'lsass' in cmd:
            return 'T1003'  # Credential Dumping
        elif 'wmic' in cmd:
            return 'T1047'  # WMI
        elif any(x in cmd for x in ['schtasks', 'at.exe']):
            return 'T1053'  # Scheduled Task
        elif 'certutil' in cmd or 'bitsadmin' in cmd:
            return 'T1105'  # Ingress Tool Transfer
        else:
            return 'unknown'

    def predict_batch(self, events_df):
        """Batch prediction for multiple events"""
        return self.predict(events_df)

    def get_model_info(self):
        """Get information about loaded models"""
        info = {
            'model_type': 'ensemble' if self.ensemble_available else 'legacy',
            'feature_count': len(self.feature_pipeline.feature_names),
            'features': self.feature_pipeline.feature_names
        }

        if self.ensemble_available:
            info['models'] = {
                'isolation_forest': self.ensemble.use_isolation_forest,
                'xgboost': self.ensemble.use_xgboost,
                'catboost': self.ensemble.use_catboost,
                'tabnet': self.ensemble.use_tabnet,
                'meta_learner': self.ensemble.meta_learner is not None
            }
        else:
            info['models'] = {
                'isolation_forest': self.isolation_forest is not None,
                'xgboost': self.xgboost_model is not None
            }

        return info

if __name__ == "__main__":
    # Test enhanced detector
    detector = EnhancedThreatDetector()

    # Test event
    test_event = {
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
    }

    result = detector.predict(test_event)
    print("\nPrediction Result:")
    print(f"Is Threat: {result['is_threat']}")
    print(f"Threat Score: {result['threat_score']:.4f}")
    print(f"Severity: {result['severity']}")
    print(f"Explanation: {result['explanation']}")
    print(f"Action: {result['recommended_action']}")
    print(f"\nTop Features:")
    for feat in result['top_features']:
        print(f"  - {feat['feature']}: {feat['value']:.4f}")

    # Model info
    print(f"\nModel Info:")
    print(detector.get_model_info())

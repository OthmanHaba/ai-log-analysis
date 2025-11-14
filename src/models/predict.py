"""
Inference module for threat detection
"""
import pandas as pd
import numpy as np
import joblib
from pathlib import Path
import shap

class ThreatDetector:
    """Production inference for threat detection"""

    def __init__(self, model_dir='models'):
        self.model_dir = Path(model_dir)
        self.load_models()

    def load_models(self):
        """Load all trained models"""
        print(f"Loading models from {self.model_dir}...")

        # Load feature pipeline using the class method
        from src.features.feature_engineering import FeaturePipeline
        self.feature_pipeline = FeaturePipeline.load(self.model_dir / 'feature_pipeline.joblib')
        self.isolation_forest = joblib.load(self.model_dir / 'isolation_forest.joblib')
        self.xgb_model = joblib.load(self.model_dir / 'xgboost_model.joblib')

        # Initialize SHAP explainer
        print("Initializing SHAP explainer...")
        self.explainer = shap.TreeExplainer(self.xgb_model)

        print("Models loaded successfully")

    def predict(self, event_data):
        """
        Predict threat for a single event or batch

        Args:
            event_data: dict or DataFrame

        Returns:
            dict with predictions and explanations
        """
        # Convert to DataFrame if dict
        if isinstance(event_data, dict):
            df = pd.DataFrame([event_data])
        else:
            df = event_data.copy()

        # Extract features
        X = self.feature_pipeline.transform(df)

        # Isolation Forest prediction
        if_pred = self.isolation_forest.predict(X)
        if_score = self.isolation_forest.decision_function(X)

        # XGBoost prediction
        xgb_pred = self.xgb_model.predict(X)
        xgb_proba = self.xgb_model.predict_proba(X)[:, 1]

        # SHAP values for explanation
        shap_values = self.explainer.shap_values(X)

        # Aggregate results
        results = []
        for i in range(len(df)):
            # Calculate combined threat score
            threat_score = self._calculate_threat_score(
                if_score[i], xgb_proba[i]
            )

            # Get top contributing features
            top_features = self._get_top_features(X.iloc[i], shap_values[i])

            result = {
                'is_threat': bool(xgb_pred[i] == 1 or if_pred[i] == -1),
                'threat_probability': float(xgb_proba[i]),
                'anomaly_score': float(-if_score[i]),  # Negative for interpretability
                'threat_score': float(threat_score),
                'severity': self._calculate_severity(threat_score),
                'top_features': top_features,
                'explanation': self._generate_explanation(top_features, xgb_proba[i]),
                'recommended_action': self._recommend_action(threat_score)
            }
            results.append(result)

        return results[0] if isinstance(event_data, dict) else results

    def _calculate_threat_score(self, if_score, xgb_proba):
        """Combine both model scores"""
        # Normalize IF score to 0-1 (lower is more anomalous)
        if_normalized = 1 / (1 + np.exp(if_score))  # Sigmoid

        # Weighted average (60% supervised, 40% unsupervised)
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
        """Get top contributing features with SHAP values"""
        feature_names = self.feature_pipeline.feature_names

        # Get indices of top absolute SHAP values
        top_indices = np.argsort(np.abs(shap_row))[-top_n:][::-1]

        top_features = []
        for idx in top_indices:
            top_features.append({
                'feature': feature_names[idx],
                'value': float(X_row.iloc[idx]),
                'shap_value': float(shap_row[idx]),
                'contribution': 'increases' if shap_row[idx] > 0 else 'decreases'
            })

        return top_features

    def _generate_explanation(self, top_features, threat_proba):
        """Generate human-readable explanation"""
        if threat_proba < 0.3:
            return "Behavior appears normal based on historical patterns."

        explanations = []
        for feat in top_features[:3]:
            if feat['contribution'] == 'increases':
                explanations.append(f"{feat['feature']} is suspicious")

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

    def predict_batch(self, events_df):
        """Batch prediction for multiple events"""
        return self.predict(events_df)

if __name__ == "__main__":
    # Test inference
    detector = ThreatDetector()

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
        print(f"  - {feat['feature']}: {feat['value']:.4f} ({feat['contribution']} threat)")

"""
Train threat detection models
"""
import sys
sys.path.append('.')

import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, roc_auc_score, average_precision_score, confusion_matrix
import xgboost as xgb
import joblib
import json
from pathlib import Path
from datetime import datetime

from src.features.feature_engineering import FeaturePipeline
from src.utils.config import ensure_dirs

class ThreatDetectionTrainer:
    """Train and evaluate threat detection models"""

    def __init__(self, config=None):
        self.config = config or {}
        self.feature_pipeline = None
        self.isolation_forest = None
        self.xgb_model = None

    def load_data(self, data_path):
        """Load training data"""
        print(f"Loading data from {data_path}...")
        df = pd.read_parquet(data_path)
        print(f"Loaded {len(df)} events")
        print(f"Malicious events: {df['is_malicious'].sum()} ({df['is_malicious'].mean()*100:.2f}%)")
        return df

    def prepare_data(self, df, test_size=0.3):
        """Prepare train/test splits with time-aware splitting"""
        # Sort by time
        df = df.sort_values('timestamp').reset_index(drop=True)

        # Time-based split (last 30% as test)
        split_idx = int(len(df) * (1 - test_size))
        train_df = df.iloc[:split_idx].copy()
        test_df = df.iloc[split_idx:].copy()

        print(f"\nTrain set: {len(train_df)} events ({train_df['is_malicious'].sum()} malicious)")
        print(f"Test set: {len(test_df)} events ({test_df['is_malicious'].sum()} malicious)")

        return train_df, test_df

    def train_feature_pipeline(self, train_df):
        """Train feature engineering pipeline"""
        print("\nTraining feature pipeline...")
        self.feature_pipeline = FeaturePipeline()
        self.feature_pipeline.fit(train_df)
        print(f"Extracted {len(self.feature_pipeline.feature_names)} features")
        return self.feature_pipeline

    def train_isolation_forest(self, X_train, contamination=0.01):
        """Train Isolation Forest for anomaly detection"""
        print(f"\nTraining Isolation Forest (contamination={contamination})...")

        self.isolation_forest = IsolationForest(
            contamination=contamination,
            n_estimators=200,
            random_state=42,
            n_jobs=-1,
            verbose=1
        )

        self.isolation_forest.fit(X_train)
        print("Isolation Forest training complete")
        return self.isolation_forest

    def train_xgboost(self, X_train, y_train, X_test, y_test):
        """Train XGBoost classifier"""
        print("\nTraining XGBoost classifier...")

        # Calculate scale_pos_weight for imbalanced data
        scale_pos_weight = (y_train == 0).sum() / (y_train == 1).sum()
        print(f"Scale pos weight: {scale_pos_weight:.2f}")

        self.xgb_model = xgb.XGBClassifier(
            max_depth=6,
            learning_rate=0.1,
            n_estimators=100,
            objective='binary:logistic',
            scale_pos_weight=scale_pos_weight,
            random_state=42,
            n_jobs=-1,
            eval_metric='aucpr'
        )

        self.xgb_model.fit(
            X_train, y_train,
            eval_set=[(X_test, y_test)],
            verbose=True
        )

        print("XGBoost training complete")
        return self.xgb_model

    def evaluate_models(self, X_test, y_test, test_df):
        """Evaluate both models"""
        print("\n" + "="*80)
        print("MODEL EVALUATION")
        print("="*80)

        results = {}

        # Isolation Forest evaluation
        print("\n--- Isolation Forest (Unsupervised Anomaly Detection) ---")
        if_preds = self.isolation_forest.predict(X_test)  # 1 for inlier, -1 for outlier
        if_preds_binary = (if_preds == -1).astype(int)  # Convert to 0/1
        if_scores = self.isolation_forest.decision_function(X_test)

        print("\nClassification Report:")
        print(classification_report(y_test, if_preds_binary, target_names=['Benign', 'Malicious']))

        print("\nConfusion Matrix:")
        cm = confusion_matrix(y_test, if_preds_binary)
        print(f"TN: {cm[0][0]}, FP: {cm[0][1]}")
        print(f"FN: {cm[1][0]}, TP: {cm[1][1]}")

        try:
            if_auc = roc_auc_score(y_test, -if_scores)  # Negative because lower score = more anomalous
            if_ap = average_precision_score(y_test, -if_scores)
            print(f"\nAUC-ROC: {if_auc:.4f}")
            print(f"Average Precision: {if_ap:.4f}")
            results['isolation_forest'] = {
                'auc_roc': float(if_auc),
                'avg_precision': float(if_ap)
            }
        except:
            results['isolation_forest'] = {}

        # XGBoost evaluation
        print("\n--- XGBoost (Supervised Classifier) ---")
        xgb_preds = self.xgb_model.predict(X_test)
        xgb_proba = self.xgb_model.predict_proba(X_test)[:, 1]

        print("\nClassification Report:")
        print(classification_report(y_test, xgb_preds, target_names=['Benign', 'Malicious']))

        print("\nConfusion Matrix:")
        cm = confusion_matrix(y_test, xgb_preds)
        print(f"TN: {cm[0][0]}, FP: {cm[0][1]}")
        print(f"FN: {cm[1][0]}, TP: {cm[1][1]}")

        xgb_auc = roc_auc_score(y_test, xgb_proba)
        xgb_ap = average_precision_score(y_test, xgb_proba)
        print(f"\nAUC-ROC: {xgb_auc:.4f}")
        print(f"Average Precision: {xgb_ap:.4f}")

        results['xgboost'] = {
            'auc_roc': float(xgb_auc),
            'avg_precision': float(xgb_ap)
        }

        # Feature importance
        print("\n--- Top 10 Most Important Features (XGBoost) ---")
        feature_importance = pd.DataFrame({
            'feature': self.feature_pipeline.feature_names,
            'importance': self.xgb_model.feature_importances_
        }).sort_values('importance', ascending=False)

        print(feature_importance.head(10).to_string(index=False))
        results['feature_importance'] = feature_importance.to_dict('records')

        # Precision at K analysis
        print("\n--- Precision @ K (Operational Metrics) ---")
        for k in [10, 50, 100]:
            top_k_idx = np.argsort(xgb_proba)[-k:]
            precision_at_k = y_test[top_k_idx].mean()
            print(f"Precision @ {k}: {precision_at_k:.4f}")

        return results

    def save_models(self, output_dir='models'):
        """Save all trained models and pipeline"""
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        print(f"\nSaving models to {output_dir}/...")

        # Save feature pipeline
        self.feature_pipeline.save(output_dir / 'feature_pipeline.joblib')

        # Save Isolation Forest
        joblib.dump(self.isolation_forest, output_dir / 'isolation_forest.joblib')

        # Save XGBoost
        joblib.dump(self.xgb_model, output_dir / 'xgboost_model.joblib')

        print("Models saved successfully")

    def train_pipeline(self, data_path, output_dir='models'):
        """Complete training pipeline"""
        ensure_dirs()

        # Load data
        df = self.load_data(data_path)

        # Prepare splits
        train_df, test_df = self.prepare_data(df)

        # Train feature pipeline
        self.train_feature_pipeline(train_df)

        # Transform data
        print("\nTransforming train data...")
        X_train = self.feature_pipeline.transform(train_df)
        y_train = train_df['is_malicious'].values

        print("Transforming test data...")
        X_test = self.feature_pipeline.transform(test_df)
        y_test = test_df['is_malicious'].values

        # Train models
        self.train_isolation_forest(X_train, contamination=0.05)
        self.train_xgboost(X_train, y_train, X_test, y_test)

        # Evaluate
        results = self.evaluate_models(X_test, y_test, test_df)

        # Save models
        self.save_models(output_dir)

        # Save metrics
        metrics_path = Path(output_dir) / 'metrics.json'
        with open(metrics_path, 'w') as f:
            json.dump({
                'timestamp': datetime.now().isoformat(),
                'train_size': len(train_df),
                'test_size': len(test_df),
                'results': results
            }, f, indent=2)

        print(f"\nMetrics saved to {metrics_path}")
        print("\n" + "="*80)
        print("TRAINING COMPLETE")
        print("="*80)

        return results

def main():
    """Main training script"""
    import argparse
    parser = argparse.ArgumentParser(description='Train threat detection models')
    parser.add_argument('--data', default='data/raw/security_logs.parquet', help='Path to training data')
    parser.add_argument('--output', default='models', help='Output directory for models')
    args = parser.parse_args()

    trainer = ThreatDetectionTrainer()
    trainer.train_pipeline(args.data, args.output)

if __name__ == "__main__":
    main()

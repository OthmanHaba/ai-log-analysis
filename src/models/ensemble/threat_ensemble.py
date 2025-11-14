"""
Comprehensive Threat Detection Ensemble
Combines multiple models for superior detection performance:
- Isolation Forest (unsupervised anomaly detection)
- XGBoost (classical supervised)
- CatBoost (categorical handling)
- TabNet (neural tabular)
- CommandLineTransformer (BERT for commands)
- LSTM (sequence modeling)
"""
import numpy as np
import pandas as pd
from pathlib import Path
import joblib
import torch
from sklearn.ensemble import IsolationForest
import xgboost as xgb
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    classification_report,
    roc_auc_score,
    average_precision_score,
    roc_curve
)
import sys
sys.path.append('.')

from src.models.ensemble.tabular_models import CatBoostThreatDetector, TabNetThreatDetector
from src.models.transformers.command_line_transformer import CommandLineTransformer
from src.models.sequence.lstm_sequence_detector import LSTMSequenceTrainer

class ThreatEnsemble:
    """
    Multi-model ensemble for comprehensive threat detection
    Uses stacking with meta-learner for optimal combination
    """

    def __init__(
        self,
        use_isolation_forest=True,
        use_xgboost=True,
        use_catboost=True,
        use_tabnet=True,
        use_transformer=False,  # Disabled by default (needs fine-tuning)
        use_lstm=False,  # Disabled by default (needs sequences)
        meta_learner='logistic'  # 'logistic' or 'xgboost'
    ):
        """
        Args:
            use_*: Flags to enable/disable specific models
            meta_learner: Type of meta-learner for stacking
        """
        self.use_isolation_forest = use_isolation_forest
        self.use_xgboost = use_xgboost
        self.use_catboost = use_catboost
        self.use_tabnet = use_tabnet
        self.use_transformer = use_transformer
        self.use_lstm = use_lstm
        self.meta_learner_type = meta_learner

        # Initialize models
        self.isolation_forest = None
        self.xgboost_model = None
        self.catboost_model = None
        self.tabnet_model = None
        self.transformer_model = None
        self.lstm_model = None

        # Meta-learner
        self.meta_learner = None

        # Model weights for simple averaging (if meta-learner not trained)
        self.model_weights = None

        self.feature_names = None
        self.is_trained = False

    def train(
        self,
        X_train,
        y_train,
        X_val=None,
        y_val=None,
        feature_names=None,
        cat_feature_names=None,
        command_col='command_line',
        train_meta_learner=True
    ):
        """
        Train all models in the ensemble

        Args:
            X_train: Training features (DataFrame)
            y_train: Training labels
            X_val: Validation features
            y_val: Validation labels
            feature_names: List of feature names
            cat_feature_names: List of categorical feature names
            command_col: Column name for command-line text
            train_meta_learner: Whether to train meta-learner for stacking

        Returns:
            Training metrics
        """
        print(f"\n{'='*80}")
        print("TRAINING THREAT DETECTION ENSEMBLE")
        print(f"{'='*80}\n")

        print(f"Training samples: {len(X_train)}")
        if X_val is not None:
            print(f"Validation samples: {len(X_val)}")

        self.feature_names = feature_names if feature_names else X_train.columns.tolist()

        # Convert to numpy for models that need it
        X_train_np = X_train.values if isinstance(X_train, pd.DataFrame) else X_train
        X_val_np = X_val.values if X_val is not None and isinstance(X_val, pd.DataFrame) else X_val
        y_train_np = y_train.values if isinstance(y_train, pd.Series) else y_train
        y_val_np = y_val.values if y_val is not None and isinstance(y_val, pd.Series) else y_val

        results = {}

        # 1. Train Isolation Forest (Unsupervised)
        if self.use_isolation_forest:
            print(f"\n{'='*80}")
            print("1. Training Isolation Forest")
            print(f"{'='*80}")

            contamination = y_train_np.sum() / len(y_train_np)
            self.isolation_forest = IsolationForest(
                contamination=max(0.01, min(contamination, 0.5)),
                n_estimators=200,
                random_state=42,
                n_jobs=-1,
                verbose=1
            )
            self.isolation_forest.fit(X_train_np)
            print("✅ Isolation Forest trained")

        # 2. Train XGBoost (Classical Supervised)
        if self.use_xgboost:
            print(f"\n{'='*80}")
            print("2. Training XGBoost")
            print(f"{'='*80}")

            scale_pos_weight = (y_train_np == 0).sum() / (y_train_np == 1).sum()

            self.xgboost_model = xgb.XGBClassifier(
                max_depth=6,
                learning_rate=0.1,
                n_estimators=100,
                objective='binary:logistic',
                scale_pos_weight=scale_pos_weight,
                random_state=42,
                n_jobs=-1,
                eval_metric='aucpr'
            )

            eval_set = [(X_val_np, y_val_np)] if X_val is not None else None
            self.xgboost_model.fit(
                X_train_np,
                y_train_np,
                eval_set=eval_set,
                verbose=True
            )
            print("✅ XGBoost trained")

        # 3. Train CatBoost
        if self.use_catboost:
            print(f"\n{'='*80}")
            print("3. Training CatBoost")
            print(f"{'='*80}")

            self.catboost_model = CatBoostThreatDetector(iterations=200)
            results['catboost'] = self.catboost_model.train(
                X_train_np,
                y_train_np,
                X_val_np,
                y_val_np,
                feature_names=self.feature_names,
                cat_feature_names=cat_feature_names
            )

        # 4. Train TabNet
        if self.use_tabnet:
            print(f"\n{'='*80}")
            print("4. Training TabNet")
            print(f"{'='*80}")

            self.tabnet_model = TabNetThreatDetector()
            results['tabnet'] = self.tabnet_model.train(
                X_train_np,
                y_train_np,
                X_val_np,
                y_val_np,
                feature_names=self.feature_names,
                max_epochs=50
            )

        # 5. Train CommandLineTransformer (if enabled)
        if self.use_transformer and command_col:
            print(f"\n{'='*80}")
            print("5. Training CommandLineTransformer")
            print(f"{'='*80}")

            # This would require command-line text data
            # For now, we'll skip automatic training
            print("⚠️  CommandLineTransformer requires separate fine-tuning")
            print("   Please fine-tune separately with command-line corpus")
            self.use_transformer = False  # Disable for now

        # 6. Train LSTM Sequence Model (if enabled)
        if self.use_lstm:
            print(f"\n{'='*80}")
            print("6. Training LSTM Sequence Model")
            print(f"{'='*80}")

            # This would require sequence data
            # For now, we'll skip automatic training
            print("⚠️  LSTM requires sequence data (not available in current format)")
            print("   Please train separately with temporal event sequences")
            self.use_lstm = False  # Disable for now

        # 7. Train Meta-Learner (Stacking)
        if train_meta_learner and X_val is not None:
            print(f"\n{'='*80}")
            print("7. Training Meta-Learner (Stacking)")
            print(f"{'='*80}")

            # Get predictions from all models on validation set
            meta_features_val = self._get_meta_features(X_val_np, return_numpy=True)

            if self.meta_learner_type == 'logistic':
                self.meta_learner = LogisticRegression(random_state=42, max_iter=1000)
            else:  # xgboost
                self.meta_learner = xgb.XGBClassifier(
                    max_depth=3,
                    learning_rate=0.1,
                    n_estimators=50,
                    random_state=42
                )

            self.meta_learner.fit(meta_features_val, y_val_np)
            print("✅ Meta-learner trained")

        else:
            # Use simple weighted averaging
            print("\n⚠️  Meta-learner not trained (no validation set)")
            print("   Using equal weights for model combination")
            num_models = sum([
                self.use_isolation_forest,
                self.use_xgboost,
                self.use_catboost,
                self.use_tabnet,
                self.use_transformer,
                self.use_lstm
            ])
            self.model_weights = np.ones(num_models) / num_models

        self.is_trained = True

        # Final evaluation
        if X_val is not None:
            print(f"\n{'='*80}")
            print("ENSEMBLE EVALUATION")
            print(f"{'='*80}\n")

            y_pred_ensemble = self.predict(X_val_np)
            y_proba_ensemble = self.predict_proba(X_val_np)

            print(classification_report(y_val_np, y_pred_ensemble, target_names=['Benign', 'Malicious']))

            auc = roc_auc_score(y_val_np, y_proba_ensemble)
            ap = average_precision_score(y_val_np, y_proba_ensemble)

            print(f"\nEnsemble Performance:")
            print(f"  AUC-ROC: {auc:.4f}")
            print(f"  Average Precision: {ap:.4f}")

            results['ensemble'] = {
                'auc_roc': auc,
                'avg_precision': ap
            }

        print(f"\n{'='*80}")
        print("✅ ENSEMBLE TRAINING COMPLETE")
        print(f"{'='*80}\n")

        return results

    def _get_meta_features(self, X, return_numpy=True):
        """
        Get predictions from all models as meta-features

        Args:
            X: Input features
            return_numpy: Return as numpy array

        Returns:
            meta_features: Predictions from all models
        """
        meta_preds = []

        if self.use_isolation_forest and self.isolation_forest:
            if_score = -self.isolation_forest.decision_function(X)  # Higher = more anomalous
            # Normalize to 0-1
            if_score = 1 / (1 + np.exp(-if_score))
            meta_preds.append(if_score.reshape(-1, 1))

        if self.use_xgboost and self.xgboost_model:
            xgb_proba = self.xgboost_model.predict_proba(X)[:, 1]
            meta_preds.append(xgb_proba.reshape(-1, 1))

        if self.use_catboost and self.catboost_model:
            cb_proba = self.catboost_model.predict_proba(X)
            meta_preds.append(cb_proba.reshape(-1, 1))

        if self.use_tabnet and self.tabnet_model:
            tn_proba = self.tabnet_model.predict_proba(X)
            meta_preds.append(tn_proba.reshape(-1, 1))

        if len(meta_preds) == 0:
            raise ValueError("No models available in ensemble!")

        meta_features = np.hstack(meta_preds)

        if return_numpy:
            return meta_features
        else:
            return pd.DataFrame(meta_features, columns=[f'model_{i}' for i in range(len(meta_preds))])

    def predict_proba(self, X):
        """
        Predict probabilities using ensemble

        Args:
            X: Input features

        Returns:
            proba: Probability of malicious class
        """
        if not self.is_trained:
            raise ValueError("Ensemble not trained yet!")

        meta_features = self._get_meta_features(X, return_numpy=True)

        if self.meta_learner:
            # Use meta-learner
            proba = self.meta_learner.predict_proba(meta_features)[:, 1]
        else:
            # Simple weighted average
            proba = np.average(meta_features, axis=1, weights=self.model_weights)

        return proba

    def predict(self, X, threshold=0.5):
        """
        Predict class labels

        Args:
            X: Input features
            threshold: Classification threshold

        Returns:
            predictions: Predicted labels
        """
        proba = self.predict_proba(X)
        return (proba >= threshold).astype(int)

    def get_model_contributions(self, X):
        """
        Get individual model contributions for interpretability

        Args:
            X: Input features

        Returns:
            contributions: Dict of model predictions
        """
        contributions = {}

        if self.use_isolation_forest and self.isolation_forest:
            if_score = -self.isolation_forest.decision_function(X)
            contributions['isolation_forest'] = 1 / (1 + np.exp(-if_score))

        if self.use_xgboost and self.xgboost_model:
            contributions['xgboost'] = self.xgboost_model.predict_proba(X)[:, 1]

        if self.use_catboost and self.catboost_model:
            contributions['catboost'] = self.catboost_model.predict_proba(X)

        if self.use_tabnet and self.tabnet_model:
            contributions['tabnet'] = self.tabnet_model.predict_proba(X)

        return contributions

    def save(self, path):
        """Save entire ensemble"""
        path = Path(path)
        path.mkdir(parents=True, exist_ok=True)

        print(f"Saving ensemble to {path}...")

        # Save individual models
        if self.isolation_forest:
            joblib.dump(self.isolation_forest, path / 'isolation_forest.joblib')

        if self.xgboost_model:
            joblib.dump(self.xgboost_model, path / 'xgboost_model.joblib')

        if self.catboost_model:
            self.catboost_model.save(path / 'catboost')

        if self.tabnet_model:
            self.tabnet_model.save(path / 'tabnet')

        if self.transformer_model:
            self.transformer_model.save(path / 'transformer')

        if self.lstm_model:
            self.lstm_model.save(path / 'lstm')

        # Save meta-learner
        if self.meta_learner:
            joblib.dump(self.meta_learner, path / 'meta_learner.joblib')

        # Save configuration
        config = {
            'use_isolation_forest': self.use_isolation_forest,
            'use_xgboost': self.use_xgboost,
            'use_catboost': self.use_catboost,
            'use_tabnet': self.use_tabnet,
            'use_transformer': self.use_transformer,
            'use_lstm': self.use_lstm,
            'meta_learner_type': self.meta_learner_type,
            'model_weights': self.model_weights,
            'feature_names': self.feature_names,
            'is_trained': self.is_trained
        }
        joblib.dump(config, path / 'ensemble_config.joblib')

        print(f"✅ Ensemble saved to {path}")

    @classmethod
    def load(cls, path):
        """Load saved ensemble"""
        path = Path(path)

        print(f"Loading ensemble from {path}...")

        # Load configuration
        config = joblib.load(path / 'ensemble_config.joblib')

        # Create instance
        instance = cls(
            use_isolation_forest=config['use_isolation_forest'],
            use_xgboost=config['use_xgboost'],
            use_catboost=config['use_catboost'],
            use_tabnet=config['use_tabnet'],
            use_transformer=config['use_transformer'],
            use_lstm=config['use_lstm'],
            meta_learner=config['meta_learner_type']
        )

        # Load models
        if config['use_isolation_forest'] and (path / 'isolation_forest.joblib').exists():
            instance.isolation_forest = joblib.load(path / 'isolation_forest.joblib')

        if config['use_xgboost'] and (path / 'xgboost_model.joblib').exists():
            instance.xgboost_model = joblib.load(path / 'xgboost_model.joblib')

        if config['use_catboost'] and (path / 'catboost').exists():
            instance.catboost_model = CatBoostThreatDetector.load(path / 'catboost')

        if config['use_tabnet'] and (path / 'tabnet').exists():
            instance.tabnet_model = TabNetThreatDetector.load(path / 'tabnet')

        # Load meta-learner
        if (path / 'meta_learner.joblib').exists():
            instance.meta_learner = joblib.load(path / 'meta_learner.joblib')

        instance.model_weights = config['model_weights']
        instance.feature_names = config['feature_names']
        instance.is_trained = config['is_trained']

        print(f"✅ Ensemble loaded from {path}")

        return instance

def main():
    """Test ensemble"""
    from sklearn.datasets import make_classification
    from sklearn.model_selection import train_test_split

    print("Testing Threat Ensemble...")

    # Create synthetic data
    X, y = make_classification(
        n_samples=2000,
        n_features=30,
        n_informative=20,
        n_redundant=5,
        n_classes=2,
        weights=[0.95, 0.05],  # Highly imbalanced
        random_state=42
    )

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )
    X_train, X_val, y_train, y_val = train_test_split(
        X_train, y_train, test_size=0.2, stratify=y_train, random_state=42
    )

    # Test ensemble
    ensemble = ThreatEnsemble(
        use_isolation_forest=True,
        use_xgboost=True,
        use_catboost=True,
        use_tabnet=True
    )

    # Train
    results = ensemble.train(X_train, y_train, X_val, y_val)

    # Predict
    y_pred = ensemble.predict(X_test)
    y_proba = ensemble.predict_proba(X_test)

    print(f"\nTest predictions: {y_proba[:10]}")

    # Get model contributions
    contributions = ensemble.get_model_contributions(X_test[:5])
    print(f"\nModel contributions for first 5 samples:")
    for model_name, preds in contributions.items():
        print(f"  {model_name}: {preds}")

    print("\n✅ Ensemble test complete!")

if __name__ == "__main__":
    main()

"""
Advanced tabular models for threat detection
- CatBoost: Better categorical feature handling
- TabNet: Pre-trainable neural network for tabular data
"""
import numpy as np
import pandas as pd
from pathlib import Path
import joblib
from catboost import CatBoostClassifier, Pool
from pytorch_tabnet.tab_model import TabNetClassifier
from sklearn.metrics import (
    classification_report,
    roc_auc_score,
    average_precision_score,
    confusion_matrix
)
import torch
import sys
sys.path.append('.')

from src.utils.device_config import get_device

class CatBoostThreatDetector:
    """
    CatBoost model for threat detection
    Excellent for categorical features like process names, users
    """

    def __init__(
        self,
        iterations=500,
        learning_rate=0.1,
        depth=6,
        l2_leaf_reg=3,
        cat_features=None,
        auto_class_weights=True
    ):
        """
        Args:
            iterations: Number of boosting iterations
            learning_rate: Learning rate
            depth: Tree depth
            l2_leaf_reg: L2 regularization
            cat_features: List of categorical feature indices
            auto_class_weights: Automatically handle class imbalance
        """
        self.cat_features = cat_features
        self.auto_class_weights = auto_class_weights

        self.model = CatBoostClassifier(
            iterations=iterations,
            learning_rate=learning_rate,
            depth=depth,
            l2_leaf_reg=l2_leaf_reg,
            loss_function='Logloss',
            eval_metric='AUC',
            random_seed=42,
            verbose=100,
            auto_class_weights='Balanced' if auto_class_weights else None,
            task_type='CPU',  # Use CPU for now (CatBoost GPU support varies)
            bootstrap_type='Bayesian'
        )

        self.feature_names = None
        self.is_trained = False

    def train(
        self,
        X_train,
        y_train,
        X_val=None,
        y_val=None,
        feature_names=None,
        cat_feature_names=None
    ):
        """
        Train CatBoost model

        Args:
            X_train: Training features
            y_train: Training labels
            X_val: Validation features
            y_val: Validation labels
            feature_names: List of feature names
            cat_feature_names: List of categorical feature names

        Returns:
            Training metrics
        """
        print(f"\n{'='*80}")
        print("TRAINING CATBOOST THREAT DETECTOR")
        print(f"{'='*80}\n")

        print(f"Training samples: {len(X_train)}")
        if X_val is not None:
            print(f"Validation samples: {len(X_val)}")

        self.feature_names = feature_names

        # Identify categorical feature indices
        if cat_feature_names and feature_names:
            self.cat_features = [feature_names.index(name) for name in cat_feature_names
                                if name in feature_names]
            print(f"Categorical features ({len(self.cat_features)}): {cat_feature_names}")

        # Create Pool objects (CatBoost's data structure)
        train_pool = Pool(
            data=X_train,
            label=y_train,
            cat_features=self.cat_features,
            feature_names=self.feature_names
        )

        eval_pool = None
        if X_val is not None and y_val is not None:
            eval_pool = Pool(
                data=X_val,
                label=y_val,
                cat_features=self.cat_features,
                feature_names=self.feature_names
            )

        # Train
        self.model.fit(
            train_pool,
            eval_set=eval_pool,
            use_best_model=True if eval_pool else False,
            plot=False
        )

        self.is_trained = True

        # Evaluate
        if eval_pool:
            y_pred = self.model.predict(eval_pool)
            y_proba = self.model.predict_proba(eval_pool)[:, 1]

            print(f"\n{'='*80}")
            print("VALIDATION RESULTS")
            print(f"{'='*80}\n")

            print(classification_report(y_val, y_pred, target_names=['Benign', 'Malicious']))

            auc = roc_auc_score(y_val, y_proba)
            ap = average_precision_score(y_val, y_proba)

            print(f"\nAUC-ROC: {auc:.4f}")
            print(f"Average Precision: {ap:.4f}")

            # Feature importance
            feature_importance = self.model.get_feature_importance()
            if self.feature_names:
                importance_df = pd.DataFrame({
                    'feature': self.feature_names,
                    'importance': feature_importance
                }).sort_values('importance', ascending=False)

                print(f"\nTop 10 Most Important Features:")
                print(importance_df.head(10).to_string(index=False))

            return {
                'auc_roc': auc,
                'avg_precision': ap
            }

        print(f"\n✅ CatBoost training complete!")
        return {}

    def predict(self, X):
        """Predict class labels"""
        if not self.is_trained:
            raise ValueError("Model not trained yet!")

        return self.model.predict(X)

    def predict_proba(self, X):
        """Predict class probabilities"""
        if not self.is_trained:
            raise ValueError("Model not trained yet!")

        return self.model.predict_proba(X)[:, 1]  # Probability of malicious class

    def save(self, path):
        """Save model"""
        path = Path(path)
        path.mkdir(parents=True, exist_ok=True)

        # Save CatBoost model
        self.model.save_model(str(path / 'catboost_model.cbm'))

        # Save metadata
        metadata = {
            'feature_names': self.feature_names,
            'cat_features': self.cat_features,
            'is_trained': self.is_trained
        }
        joblib.dump(metadata, path / 'metadata.joblib')

        print(f"✅ CatBoost model saved to {path}")

    @classmethod
    def load(cls, path):
        """Load saved model"""
        path = Path(path)

        # Load metadata
        metadata = joblib.load(path / 'metadata.joblib')

        # Create instance
        instance = cls()

        # Load model
        instance.model = CatBoostClassifier()
        instance.model.load_model(str(path / 'catboost_model.cbm'))

        instance.feature_names = metadata['feature_names']
        instance.cat_features = metadata['cat_features']
        instance.is_trained = metadata['is_trained']

        print(f"✅ CatBoost model loaded from {path}")

        return instance

class TabNetThreatDetector:
    """
    TabNet model for threat detection
    Pre-trainable neural network for tabular data with attention
    """

    def __init__(
        self,
        n_d=64,
        n_a=64,
        n_steps=5,
        gamma=1.5,
        n_independent=2,
        n_shared=2,
        device=None
    ):
        """
        Args:
            n_d: Width of the decision prediction layer
            n_a: Width of the attention embedding
            n_steps: Number of sequential attention steps
            gamma: Relaxation factor for feature reuse
            n_independent: Number of independent GLU layers
            n_shared: Number of shared GLU layers
            device: Device for training
        """
        # Get device
        if device is None:
            device = get_device()
            # TabNet uses string device names
            if str(device) == 'mps':
                device = 'cpu'  # TabNet doesn't support MPS yet, use CPU
            else:
                device = str(device)

        self.model = TabNetClassifier(
            n_d=n_d,
            n_a=n_a,
            n_steps=n_steps,
            gamma=gamma,
            n_independent=n_independent,
            n_shared=n_shared,
            cat_idxs=[],  # Will be set during training
            cat_dims=[],  # Will be set during training
            optimizer_fn=torch.optim.Adam,
            optimizer_params=dict(lr=2e-2),
            scheduler_params={"step_size": 50, "gamma": 0.9},
            scheduler_fn=torch.optim.lr_scheduler.StepLR,
            mask_type='entmax',
            device_name=device,
            verbose=10
        )

        self.feature_names = None
        self.is_trained = False

    def train(
        self,
        X_train,
        y_train,
        X_val=None,
        y_val=None,
        feature_names=None,
        max_epochs=100,
        patience=15,
        batch_size=1024
    ):
        """
        Train TabNet model

        Args:
            X_train: Training features (numpy array)
            y_train: Training labels
            X_val: Validation features
            y_val: Validation labels
            feature_names: List of feature names
            max_epochs: Maximum epochs
            patience: Early stopping patience
            batch_size: Batch size

        Returns:
            Training metrics
        """
        print(f"\n{'='*80}")
        print("TRAINING TABNET THREAT DETECTOR")
        print(f"{'='*80}\n")

        print(f"Training samples: {len(X_train)}")
        if X_val is not None:
            print(f"Validation samples: {len(X_val)}")

        self.feature_names = feature_names

        # Convert to numpy if needed
        if isinstance(X_train, pd.DataFrame):
            X_train = X_train.values
        if isinstance(y_train, pd.Series):
            y_train = y_train.values

        if X_val is not None:
            if isinstance(X_val, pd.DataFrame):
                X_val = X_val.values
            if isinstance(y_val, pd.Series):
                y_val = y_val.values

        # Calculate class weights for imbalanced data
        from sklearn.utils.class_weight import compute_class_weight
        classes = np.unique(y_train)
        class_weights = compute_class_weight('balanced', classes=classes, y=y_train)
        weights = {i: class_weights[i] for i in range(len(class_weights))}

        # Train
        eval_set = [(X_val, y_val)] if X_val is not None else None

        self.model.fit(
            X_train=X_train,
            y_train=y_train,
            eval_set=eval_set,
            eval_metric=['auc', 'accuracy'],
            max_epochs=max_epochs,
            patience=patience,
            batch_size=batch_size,
            virtual_batch_size=128,
            num_workers=0,  # Avoid multiprocessing issues
            drop_last=False,
            weights=weights[1] / weights[0]  # Weight for positive class
        )

        self.is_trained = True

        # Evaluate
        if eval_set:
            y_pred = self.model.predict(X_val)
            y_proba = self.model.predict_proba(X_val)[:, 1]

            print(f"\n{'='*80}")
            print("VALIDATION RESULTS")
            print(f"{'='*80}\n")

            print(classification_report(y_val, y_pred, target_names=['Benign', 'Malicious']))

            auc = roc_auc_score(y_val, y_proba)
            ap = average_precision_score(y_val, y_proba)

            print(f"\nAUC-ROC: {auc:.4f}")
            print(f"Average Precision: {ap:.4f}")

            # Feature importance
            feature_importance = self.model.feature_importances_
            if self.feature_names and len(feature_importance) == len(self.feature_names):
                importance_df = pd.DataFrame({
                    'feature': self.feature_names,
                    'importance': feature_importance
                }).sort_values('importance', ascending=False)

                print(f"\nTop 10 Most Important Features:")
                print(importance_df.head(10).to_string(index=False))

            return {
                'auc_roc': auc,
                'avg_precision': ap
            }

        print(f"\n✅ TabNet training complete!")
        return {}

    def predict(self, X):
        """Predict class labels"""
        if not self.is_trained:
            raise ValueError("Model not trained yet!")

        if isinstance(X, pd.DataFrame):
            X = X.values

        return self.model.predict(X)

    def predict_proba(self, X):
        """Predict class probabilities"""
        if not self.is_trained:
            raise ValueError("Model not trained yet!")

        if isinstance(X, pd.DataFrame):
            X = X.values

        return self.model.predict_proba(X)[:, 1]  # Probability of malicious class

    def save(self, path):
        """Save model"""
        path = Path(path)
        path.mkdir(parents=True, exist_ok=True)

        # Save TabNet model
        self.model.save_model(str(path / 'tabnet_model'))

        # Save metadata
        metadata = {
            'feature_names': self.feature_names,
            'is_trained': self.is_trained
        }
        joblib.dump(metadata, path / 'metadata.joblib')

        print(f"✅ TabNet model saved to {path}")

    @classmethod
    def load(cls, path):
        """Load saved model"""
        path = Path(path)

        # Load metadata
        metadata = joblib.load(path / 'metadata.joblib')

        # Create instance
        instance = cls()

        # Load model
        instance.model = TabNetClassifier()
        instance.model.load_model(str(path / 'tabnet_model.zip'))

        instance.feature_names = metadata['feature_names']
        instance.is_trained = metadata['is_trained']

        print(f"✅ TabNet model loaded from {path}")

        return instance

def main():
    """Test tabular models"""
    from sklearn.datasets import make_classification
    from sklearn.model_selection import train_test_split

    print("Testing Tabular Models...")

    # Create synthetic data
    X, y = make_classification(
        n_samples=1000,
        n_features=20,
        n_informative=15,
        n_redundant=5,
        n_classes=2,
        weights=[0.9, 0.1],  # Imbalanced
        random_state=42
    )

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    # Test CatBoost
    print("\n" + "="*80)
    print("Testing CatBoost")
    print("="*80)

    catboost = CatBoostThreatDetector(iterations=100)
    catboost.train(X_train, y_train, X_test, y_test)
    probs = catboost.predict_proba(X_test[:5])
    print(f"\nTest predictions: {probs}")

    # Test TabNet
    print("\n" + "="*80)
    print("Testing TabNet")
    print("="*80)

    tabnet = TabNetThreatDetector()
    tabnet.train(X_train, y_train, X_test, y_test, max_epochs=20)
    probs = tabnet.predict_proba(X_test[:5])
    print(f"\nTest predictions: {probs}")

    print("\n✅ Tabular models test complete!")

if __name__ == "__main__":
    main()

"""
Comprehensive Training Script for Enhanced Threat Detection System
Trains all models including ensemble, transformers, and sequence models
Supports transfer learning from Mordor datasets
"""
import sys
sys.path.append('.')

import pandas as pd
import numpy as np
from pathlib import Path
import json
from datetime import datetime
from sklearn.model_selection import train_test_split
import argparse

from src.features.feature_engineering import FeaturePipeline
from src.models.ensemble.threat_ensemble import ThreatEnsemble
from src.models.transformers.command_line_transformer import CommandLineTransformer
from src.ingestion.mordor_parser import MordorDatasetParser
from src.utils.config import ensure_dirs

class ComprehensiveTrainer:
    """Train all models in the enhanced threat detection system"""

    def __init__(self, config=None):
        self.config = config or {}
        self.feature_pipeline = None
        self.ensemble = None
        self.command_transformer = None

    def load_data(
        self,
        synthetic_path='data/raw/security_logs.parquet',
        mordor_path=None,
        use_mordor=True,
        mordor_ratio=0.3
    ):
        """
        Load training data (synthetic + optionally Mordor)

        Args:
            synthetic_path: Path to synthetic data
            mordor_path: Path to parsed Mordor data
            use_mordor: Whether to include Mordor data
            mordor_ratio: Ratio of Mordor to synthetic data

        Returns:
            Combined DataFrame
        """
        print(f"\n{'='*80}")
        print("LOADING TRAINING DATA")
        print(f"{'='*80}\n")

        dfs = []

        # Load synthetic data
        if Path(synthetic_path).exists():
            print(f"Loading synthetic data from {synthetic_path}...")
            df_synthetic = pd.read_parquet(synthetic_path)
            print(f"  Loaded {len(df_synthetic)} synthetic events")
            dfs.append(df_synthetic)
        else:
            print(f"⚠️  Synthetic data not found at {synthetic_path}")

        # Load Mordor data for transfer learning
        if use_mordor:
            if mordor_path and Path(mordor_path).exists():
                print(f"Loading Mordor data from {mordor_path}...")
                df_mordor = pd.read_parquet(mordor_path)
                print(f"  Loaded {len(df_mordor)} Mordor events")

                # Sample Mordor data based on ratio
                if mordor_ratio < 1.0 and len(dfs) > 0:
                    target_size = int(len(dfs[0]) * mordor_ratio)
                    if len(df_mordor) > target_size:
                        df_mordor = df_mordor.sample(n=target_size, random_state=42)
                        print(f"  Sampled {len(df_mordor)} Mordor events")

                dfs.append(df_mordor)
            else:
                print(f"⚠️  Mordor data not found. Attempting to parse...")

                # Try to parse Mordor datasets
                parser = MordorDatasetParser()
                df_mordor = parser.parse_all_files(max_files=10)

                if not df_mordor.empty:
                    parser.save_parsed_data(df_mordor)
                    dfs.append(df_mordor)
                else:
                    print(f"⚠️  Could not load Mordor data. Using synthetic only.")

        # Combine datasets
        if not dfs:
            raise ValueError("No data loaded!")

        df_combined = pd.concat(dfs, ignore_index=True)
        df_combined = df_combined.sort_values('timestamp').reset_index(drop=True)

        print(f"\n✅ Total events: {len(df_combined)}")
        print(f"   Malicious: {df_combined['is_malicious'].sum()} ({df_combined['is_malicious'].mean()*100:.2f}%)")

        if 'technique' in df_combined.columns:
            print(f"\n   Top MITRE Techniques:")
            print(df_combined[df_combined['is_malicious']==1]['technique'].value_counts().head())

        return df_combined

    def prepare_data(self, df, test_size=0.2, val_size=0.1):
        """
        Prepare train/val/test splits

        Args:
            df: DataFrame with all data
            test_size: Test set ratio
            val_size: Validation set ratio (from training data)

        Returns:
            train_df, val_df, test_df
        """
        print(f"\n{'='*80}")
        print("PREPARING DATA SPLITS")
        print(f"{'='*80}\n")

        # Time-based split (most realistic for time-series security data)
        df = df.sort_values('timestamp').reset_index(drop=True)

        # Calculate split indices
        test_idx = int(len(df) * (1 - test_size))
        val_idx = int(test_idx * (1 - val_size))

        train_df = df.iloc[:val_idx].copy()
        val_df = df.iloc[val_idx:test_idx].copy()
        test_df = df.iloc[test_idx:].copy()

        print(f"Train set: {len(train_df)} events ({train_df['is_malicious'].sum()} malicious)")
        print(f"Val set:   {len(val_df)} events ({val_df['is_malicious'].sum()} malicious)")
        print(f"Test set:  {len(test_df)} events ({test_df['is_malicious'].sum()} malicious)")

        return train_df, val_df, test_df

    def train_feature_pipeline(self, train_df):
        """Train feature engineering pipeline"""
        print(f"\n{'='*80}")
        print("TRAINING FEATURE PIPELINE")
        print(f"{'='*80}\n")

        self.feature_pipeline = FeaturePipeline()
        self.feature_pipeline.fit(train_df)

        print(f"✅ Extracted {len(self.feature_pipeline.feature_names)} features")
        print(f"   Features: {', '.join(self.feature_pipeline.feature_names[:10])}...")

        return self.feature_pipeline

    def train_command_transformer(
        self,
        train_df,
        val_df,
        epochs=3,
        batch_size=16
    ):
        """
        Fine-tune command-line transformer

        Args:
            train_df: Training DataFrame
            val_df: Validation DataFrame
            epochs: Number of epochs
            batch_size: Batch size

        Returns:
            Trained transformer
        """
        print(f"\n{'='*80}")
        print("FINE-TUNING COMMAND-LINE TRANSFORMER")
        print(f"{'='*80}\n")

        # Load PowerShell corpus for additional training data
        corpus_path = Path('data/real_datasets/powershell_malware/powershell_corpus.csv')

        if corpus_path.exists():
            print(f"Loading PowerShell malware corpus...")
            corpus_df = pd.read_csv(corpus_path)
            print(f"  Loaded {len(corpus_df)} command samples")

            # Combine with actual data
            combined_commands = pd.concat([
                train_df[['command_line', 'is_malicious']].rename(columns={'command_line': 'command'}),
                corpus_df[['command', 'is_malicious']]
            ], ignore_index=True)
        else:
            print(f"⚠️  PowerShell corpus not found. Using command data from main dataset only.")
            combined_commands = train_df[['command_line', 'is_malicious']].rename(columns={'command_line': 'command'})

        # Split for transformer training
        cmd_train, cmd_val = train_test_split(
            combined_commands,
            test_size=0.2,
            stratify=combined_commands['is_malicious'],
            random_state=42
        )

        # Initialize and train transformer
        self.command_transformer = CommandLineTransformer()

        self.command_transformer.fine_tune(
            cmd_train,
            cmd_val,
            output_dir='models/pretrained/distilbert',
            epochs=epochs,
            batch_size=batch_size
        )

        return self.command_transformer

    def train_ensemble(
        self,
        train_df,
        val_df,
        use_transformer_embeddings=False
    ):
        """
        Train threat detection ensemble

        Args:
            train_df: Training DataFrame
            val_df: Validation DataFrame
            use_transformer_embeddings: Add transformer embeddings as features

        Returns:
            Trained ensemble
        """
        print(f"\n{'='*80}")
        print("TRAINING THREAT DETECTION ENSEMBLE")
        print(f"{'='*80}\n")

        # Extract features
        print("Extracting features...")
        X_train = self.feature_pipeline.transform(train_df)
        y_train = train_df['is_malicious'].values

        X_val = self.feature_pipeline.transform(val_df)
        y_val = val_df['is_malicious'].values

        # Optionally add transformer embeddings as features
        if use_transformer_embeddings and self.command_transformer:
            print("Adding transformer embeddings to features...")

            train_embeds = self.command_transformer.get_embeddings(train_df['command_line'].tolist())
            val_embeds = self.command_transformer.get_embeddings(val_df['command_line'].tolist())

            # Concatenate with existing features
            X_train = np.hstack([X_train.values, train_embeds])
            X_val = np.hstack([X_val.values, val_embeds])

            # Update feature names
            embed_names = [f'bert_embed_{i}' for i in range(train_embeds.shape[1])]
            feature_names = self.feature_pipeline.feature_names + embed_names
        else:
            feature_names = self.feature_pipeline.feature_names

        # Identify categorical features
        cat_feature_names = ['event_type', 'process_name', 'parent_process', 'user']
        cat_feature_names = [f for f in cat_feature_names if f in feature_names]

        # Initialize ensemble
        self.ensemble = ThreatEnsemble(
            use_isolation_forest=True,
            use_xgboost=True,
            use_catboost=True,
            use_tabnet=True,
            use_transformer=False,  # Embeddings already added if enabled
            use_lstm=False,  # Would need sequence data
            meta_learner='logistic'
        )

        # Train
        results = self.ensemble.train(
            X_train,
            y_train,
            X_val,
            y_val,
            feature_names=feature_names,
            cat_feature_names=cat_feature_names
        )

        return results

    def evaluate(self, test_df):
        """
        Evaluate trained models

        Args:
            test_df: Test DataFrame

        Returns:
            Evaluation metrics
        """
        print(f"\n{'='*80}")
        print("FINAL EVALUATION ON TEST SET")
        print(f"{'='*80}\n")

        # Extract features
        X_test = self.feature_pipeline.transform(test_df)
        y_test = test_df['is_malicious'].values

        # Predict
        y_pred = self.ensemble.predict(X_test.values)
        y_proba = self.ensemble.predict_proba(X_test.values)

        # Metrics
        from sklearn.metrics import classification_report, roc_auc_score, average_precision_score

        print("Classification Report:")
        print(classification_report(y_test, y_pred, target_names=['Benign', 'Malicious']))

        auc = roc_auc_score(y_test, y_proba)
        ap = average_precision_score(y_test, y_proba)

        print(f"\nTest Set Performance:")
        print(f"  AUC-ROC: {auc:.4f}")
        print(f"  Average Precision: {ap:.4f}")

        # Get model contributions
        print(f"\nIndividual Model Contributions (first 5 test samples):")
        contributions = self.ensemble.get_model_contributions(X_test.values[:5])
        for model_name, preds in contributions.items():
            print(f"  {model_name}: {preds}")

        return {
            'auc_roc': auc,
            'avg_precision': ap
        }

    def save_models(self, output_dir='models'):
        """Save all models"""
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        print(f"\n{'='*80}")
        print(f"SAVING MODELS TO {output_dir}")
        print(f"{'='*80}\n")

        # Save feature pipeline
        self.feature_pipeline.save(output_dir / 'feature_pipeline.joblib')
        print(f"✅ Feature pipeline saved")

        # Save ensemble
        self.ensemble.save(output_dir / 'ensemble')
        print(f"✅ Ensemble saved")

        # Save transformer if trained
        if self.command_transformer:
            self.command_transformer.save(output_dir / 'pretrained' / 'distilbert')
            print(f"✅ Command transformer saved")

        print(f"\n✅ All models saved to {output_dir}")

    def train_pipeline(
        self,
        synthetic_path='data/raw/security_logs.parquet',
        mordor_path='data/real_datasets/mordor_parsed.parquet',
        output_dir='models',
        use_mordor=True,
        train_transformer=True,
        use_transformer_embeddings=False
    ):
        """
        Complete training pipeline

        Args:
            synthetic_path: Path to synthetic data
            mordor_path: Path to Mordor data
            output_dir: Output directory
            use_mordor: Use Mordor data for transfer learning
            train_transformer: Fine-tune transformer model
            use_transformer_embeddings: Add BERT embeddings to features

        Returns:
            Training results
        """
        ensure_dirs()

        # Load data
        df = self.load_data(synthetic_path, mordor_path, use_mordor=use_mordor)

        # Prepare splits
        train_df, val_df, test_df = self.prepare_data(df)

        # Train feature pipeline
        self.train_feature_pipeline(train_df)

        # Train command transformer (optional)
        if train_transformer:
            try:
                self.train_command_transformer(train_df, val_df, epochs=2)
            except Exception as e:
                print(f"⚠️  Transformer training failed: {e}")
                print(f"   Continuing without transformer...")
                self.command_transformer = None

        # Train ensemble
        ensemble_results = self.train_ensemble(
            train_df,
            val_df,
            use_transformer_embeddings=use_transformer_embeddings and self.command_transformer is not None
        )

        # Evaluate
        test_results = self.evaluate(test_df)

        # Save models
        self.save_models(output_dir)

        # Save metrics
        metrics = {
            'timestamp': datetime.now().isoformat(),
            'train_size': len(train_df),
            'val_size': len(val_df),
            'test_size': len(test_df),
            'ensemble_results': ensemble_results,
            'test_results': test_results
        }

        metrics_path = Path(output_dir) / 'training_metrics.json'
        with open(metrics_path, 'w') as f:
            json.dump(metrics, f, indent=2)

        print(f"\n✅ Training metrics saved to {metrics_path}")
        print(f"\n{'='*80}")
        print("✅ COMPREHENSIVE TRAINING COMPLETE!")
        print(f"{'='*80}\n")

        return metrics

def main():
    """Main training script"""
    parser = argparse.ArgumentParser(description='Train comprehensive threat detection system')
    parser.add_argument('--synthetic', default='data/raw/security_logs.parquet', help='Path to synthetic data')
    parser.add_argument('--mordor', default='data/real_datasets/mordor_parsed.parquet', help='Path to Mordor data')
    parser.add_argument('--output', default='models', help='Output directory')
    parser.add_argument('--no-mordor', action='store_true', help='Skip Mordor transfer learning')
    parser.add_argument('--no-transformer', action='store_true', help='Skip transformer training')
    parser.add_argument('--transformer-embeddings', action='store_true', help='Use transformer embeddings as features')
    args = parser.parse_args()

    trainer = ComprehensiveTrainer()
    trainer.train_pipeline(
        synthetic_path=args.synthetic,
        mordor_path=args.mordor,
        output_dir=args.output,
        use_mordor=not args.no_mordor,
        train_transformer=not args.no_transformer,
        use_transformer_embeddings=args.transformer_embeddings
    )

if __name__ == "__main__":
    main()

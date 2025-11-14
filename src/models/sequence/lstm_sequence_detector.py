"""
LSTM Sequence Model for temporal threat detection
Detects multi-stage attacks and process chains over time
"""
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import Dataset, DataLoader
import numpy as np
import pandas as pd
from pathlib import Path
import joblib
from sklearn.preprocessing import LabelEncoder
from tqdm import tqdm
import sys
sys.path.append('.')

from src.utils.device_config import get_device

class EventSequenceDataset(Dataset):
    """Dataset for event sequences"""

    def __init__(self, sequences, labels, max_seq_length=50):
        """
        Args:
            sequences: List of event sequences (each sequence is list of event dicts)
            labels: List of labels (0=benign, 1=malicious)
            max_seq_length: Maximum sequence length (pad/truncate)
        """
        self.sequences = sequences
        self.labels = labels
        self.max_seq_length = max_seq_length

    def __len__(self):
        return len(self.sequences)

    def __getitem__(self, idx):
        seq = self.sequences[idx]
        label = self.labels[idx]

        # Pad or truncate
        if len(seq) > self.max_seq_length:
            seq = seq[-self.max_seq_length:]  # Take most recent events
        elif len(seq) < self.max_seq_length:
            # Pad with zeros
            padding = [np.zeros_like(seq[0])] * (self.max_seq_length - len(seq))
            seq = padding + seq

        return {
            'sequence': torch.FloatTensor(np.array(seq)),
            'label': torch.LongTensor([label])[0],
            'seq_length': min(len(self.sequences[idx]), self.max_seq_length)
        }

class LSTMSequenceDetector(nn.Module):
    """
    LSTM-based sequence model for threat detection
    Processes temporal sequences of security events
    """

    def __init__(
        self,
        input_size,
        hidden_size=128,
        num_layers=2,
        num_classes=2,
        dropout=0.3,
        bidirectional=True,
        attention=True
    ):
        """
        Args:
            input_size: Size of input features per event
            hidden_size: LSTM hidden size
            num_layers: Number of LSTM layers
            num_classes: Number of output classes
            dropout: Dropout rate
            bidirectional: Use bidirectional LSTM
            attention: Use attention mechanism
        """
        super(LSTMSequenceDetector, self).__init__()

        self.input_size = input_size
        self.hidden_size = hidden_size
        self.num_layers = num_layers
        self.num_classes = num_classes
        self.bidirectional = bidirectional
        self.use_attention = attention

        # LSTM layer
        self.lstm = nn.LSTM(
            input_size=input_size,
            hidden_size=hidden_size,
            num_layers=num_layers,
            dropout=dropout if num_layers > 1 else 0,
            bidirectional=bidirectional,
            batch_first=True
        )

        # Attention layer
        if attention:
            lstm_output_size = hidden_size * 2 if bidirectional else hidden_size
            self.attention = nn.Linear(lstm_output_size, 1)

        # Fully connected layers
        fc_input_size = hidden_size * 2 if bidirectional else hidden_size
        self.fc1 = nn.Linear(fc_input_size, fc_input_size // 2)
        self.fc2 = nn.Linear(fc_input_size // 2, num_classes)
        self.dropout = nn.Dropout(dropout)

    def attention_layer(self, lstm_output):
        """
        Apply attention mechanism

        Args:
            lstm_output: LSTM output (batch_size, seq_len, hidden_size)

        Returns:
            context: Weighted sum of lstm_output
            attention_weights: Attention weights for interpretability
        """
        # Calculate attention scores
        attention_scores = self.attention(lstm_output)  # (batch_size, seq_len, 1)
        attention_weights = F.softmax(attention_scores, dim=1)  # (batch_size, seq_len, 1)

        # Weighted sum
        context = torch.sum(attention_weights * lstm_output, dim=1)  # (batch_size, hidden_size)

        return context, attention_weights.squeeze(-1)

    def forward(self, x, seq_lengths=None):
        """
        Forward pass

        Args:
            x: Input sequences (batch_size, seq_len, input_size)
            seq_lengths: Actual sequence lengths (for packing)

        Returns:
            logits: Class logits
            attention_weights: Optional attention weights
        """
        batch_size = x.size(0)

        # LSTM forward
        if seq_lengths is not None:
            # Pack padded sequence for efficiency
            packed_input = nn.utils.rnn.pack_padded_sequence(
                x, seq_lengths.cpu(), batch_first=True, enforce_sorted=False
            )
            packed_output, (hidden, cell) = self.lstm(packed_input)
            lstm_output, _ = nn.utils.rnn.pad_packed_sequence(packed_output, batch_first=True)
        else:
            lstm_output, (hidden, cell) = self.lstm(x)

        # Apply attention or use last hidden state
        if self.use_attention:
            context, attention_weights = self.attention_layer(lstm_output)
        else:
            # Use last hidden state from last layer
            if self.bidirectional:
                # Concatenate forward and backward hidden states
                context = torch.cat((hidden[-2, :, :], hidden[-1, :, :]), dim=1)
            else:
                context = hidden[-1, :, :]
            attention_weights = None

        # Fully connected layers
        out = F.relu(self.fc1(self.dropout(context)))
        logits = self.fc2(self.dropout(out))

        if attention_weights is not None:
            return logits, attention_weights
        else:
            return logits, None

class LSTMSequenceTrainer:
    """Trainer for LSTM sequence model"""

    def __init__(
        self,
        model=None,
        device=None,
        input_size=None,
        **model_kwargs
    ):
        """
        Args:
            model: Pre-initialized model (optional)
            device: Device for training
            input_size: Input feature size (required if model is None)
            **model_kwargs: Arguments for LSTMSequenceDetector
        """
        self.device = device if device else get_device()

        if model is None:
            if input_size is None:
                raise ValueError("input_size must be provided if model is None")
            self.model = LSTMSequenceDetector(input_size=input_size, **model_kwargs)
        else:
            self.model = model

        self.model.to(self.device)

    def create_sequences_from_events(self, df, window_size=10, stride=5, user_col='user'):
        """
        Create sequences from event DataFrame

        Args:
            df: DataFrame with events sorted by timestamp
            window_size: Number of events per sequence
            stride: Sliding window stride
            user_col: Column for grouping events by user/session

        Returns:
            sequences: List of sequences
            labels: List of labels for each sequence
        """
        sequences = []
        labels = []

        # Group by user to create user-specific sequences
        if user_col in df.columns:
            grouped = df.groupby(user_col)
        else:
            grouped = [(None, df)]

        for group_name, group_df in grouped:
            group_df = group_df.sort_values('timestamp').reset_index(drop=True)

            # Extract features (exclude timestamp and labels)
            feature_cols = [col for col in group_df.columns
                          if col not in ['timestamp', 'is_malicious', 'technique', user_col]]

            features = group_df[feature_cols].values

            # Create sliding window sequences
            for i in range(0, len(group_df) - window_size + 1, stride):
                seq = features[i:i+window_size]

                # Label sequence as malicious if any event is malicious
                if 'is_malicious' in group_df.columns:
                    label = int(group_df.iloc[i:i+window_size]['is_malicious'].max())
                else:
                    label = 0

                sequences.append(seq)
                labels.append(label)

        print(f"Created {len(sequences)} sequences")
        print(f"Malicious sequences: {sum(labels)} ({sum(labels)/len(labels)*100:.2f}%)")

        return sequences, labels

    def train(
        self,
        train_sequences,
        train_labels,
        val_sequences=None,
        val_labels=None,
        epochs=10,
        batch_size=32,
        learning_rate=0.001,
        max_seq_length=50
    ):
        """
        Train the LSTM model

        Args:
            train_sequences: Training sequences
            train_labels: Training labels
            val_sequences: Validation sequences (optional)
            val_labels: Validation labels (optional)
            epochs: Number of epochs
            batch_size: Batch size
            learning_rate: Learning rate
            max_seq_length: Maximum sequence length

        Returns:
            Training history
        """
        print(f"\n{'='*80}")
        print("TRAINING LSTM SEQUENCE DETECTOR")
        print(f"{'='*80}\n")

        # Create datasets
        train_dataset = EventSequenceDataset(train_sequences, train_labels, max_seq_length)
        train_loader = DataLoader(train_dataset, batch_size=batch_size, shuffle=True)

        if val_sequences is not None:
            val_dataset = EventSequenceDataset(val_sequences, val_labels, max_seq_length)
            val_loader = DataLoader(val_dataset, batch_size=batch_size, shuffle=False)

        # Loss and optimizer
        criterion = nn.CrossEntropyLoss()
        optimizer = torch.optim.Adam(self.model.parameters(), lr=learning_rate)

        # Training loop
        history = {'train_loss': [], 'train_acc': [], 'val_loss': [], 'val_acc': []}

        for epoch in range(epochs):
            # Training
            self.model.train()
            train_loss = 0
            train_correct = 0
            train_total = 0

            pbar = tqdm(train_loader, desc=f"Epoch {epoch+1}/{epochs}")
            for batch in pbar:
                sequences = batch['sequence'].to(self.device)
                labels = batch['label'].to(self.device)
                seq_lengths = batch['seq_length']

                # Forward pass
                optimizer.zero_grad()
                logits, attention_weights = self.model(sequences, seq_lengths)
                loss = criterion(logits, labels)

                # Backward pass
                loss.backward()
                optimizer.step()

                # Metrics
                train_loss += loss.item()
                _, predicted = torch.max(logits, 1)
                train_total += labels.size(0)
                train_correct += (predicted == labels).sum().item()

                pbar.set_postfix({'loss': loss.item(), 'acc': train_correct/train_total})

            train_loss /= len(train_loader)
            train_acc = train_correct / train_total

            history['train_loss'].append(train_loss)
            history['train_acc'].append(train_acc)

            # Validation
            if val_sequences is not None:
                self.model.eval()
                val_loss = 0
                val_correct = 0
                val_total = 0

                with torch.no_grad():
                    for batch in val_loader:
                        sequences = batch['sequence'].to(self.device)
                        labels = batch['label'].to(self.device)
                        seq_lengths = batch['seq_length']

                        logits, _ = self.model(sequences, seq_lengths)
                        loss = criterion(logits, labels)

                        val_loss += loss.item()
                        _, predicted = torch.max(logits, 1)
                        val_total += labels.size(0)
                        val_correct += (predicted == labels).sum().item()

                val_loss /= len(val_loader)
                val_acc = val_correct / val_total

                history['val_loss'].append(val_loss)
                history['val_acc'].append(val_acc)

                print(f"Epoch {epoch+1}: Train Loss={train_loss:.4f}, Train Acc={train_acc:.4f}, "
                      f"Val Loss={val_loss:.4f}, Val Acc={val_acc:.4f}")
            else:
                print(f"Epoch {epoch+1}: Train Loss={train_loss:.4f}, Train Acc={train_acc:.4f}")

        print(f"\n✅ Training complete!")
        return history

    def predict(self, sequences, max_seq_length=50, batch_size=32):
        """
        Predict on sequences

        Args:
            sequences: List of sequences
            max_seq_length: Maximum sequence length
            batch_size: Batch size

        Returns:
            predictions: Predicted probabilities
            attention_weights: Attention weights for interpretability
        """
        self.model.eval()

        # Create dummy labels for dataset
        labels = [0] * len(sequences)
        dataset = EventSequenceDataset(sequences, labels, max_seq_length)
        loader = DataLoader(dataset, batch_size=batch_size, shuffle=False)

        all_probs = []
        all_attention = []

        with torch.no_grad():
            for batch in loader:
                sequences_batch = batch['sequence'].to(self.device)
                seq_lengths = batch['seq_length']

                logits, attention_weights = self.model(sequences_batch, seq_lengths)
                probs = F.softmax(logits, dim=1)[:, 1].cpu().numpy()  # Probability of malicious

                all_probs.extend(probs)

                if attention_weights is not None:
                    all_attention.extend(attention_weights.cpu().numpy())

        return np.array(all_probs), all_attention if all_attention else None

    def save(self, path):
        """Save model"""
        path = Path(path)
        path.mkdir(parents=True, exist_ok=True)

        # Save model state
        torch.save(self.model.state_dict(), path / 'model.pt')

        # Save configuration
        config = {
            'input_size': self.model.input_size,
            'hidden_size': self.model.hidden_size,
            'num_layers': self.model.num_layers,
            'num_classes': self.model.num_classes,
            'bidirectional': self.model.bidirectional,
            'attention': self.model.use_attention
        }
        joblib.dump(config, path / 'config.joblib')

        print(f"✅ LSTM model saved to {path}")

    @classmethod
    def load(cls, path, device=None):
        """Load saved model"""
        path = Path(path)

        # Load configuration
        config = joblib.load(path / 'config.joblib')

        # Create model
        model = LSTMSequenceDetector(**config)
        model.load_state_dict(torch.load(path / 'model.pt', map_location='cpu'))

        # Create trainer
        trainer = cls(model=model, device=device)

        print(f"✅ LSTM model loaded from {path}")

        return trainer

def main():
    """Test LSTM sequence detector"""
    print("Testing LSTM Sequence Detector...")

    # Create dummy data
    input_size = 20
    num_sequences = 100
    seq_length = 10

    sequences = [np.random.randn(seq_length, input_size).tolist() for _ in range(num_sequences)]
    labels = np.random.randint(0, 2, num_sequences).tolist()

    # Initialize trainer
    trainer = LSTMSequenceTrainer(input_size=input_size, hidden_size=64, num_layers=2)

    # Train
    history = trainer.train(
        sequences[:80], labels[:80],
        sequences[80:], labels[80:],
        epochs=3,
        batch_size=16
    )

    # Predict
    probs, attention = trainer.predict(sequences[:10])
    print(f"\nPredictions: {probs}")
    print(f"Attention weights shape: {attention[0].shape if attention else None}")

    print("\n✅ LSTM Sequence Detector test complete!")

if __name__ == "__main__":
    main()

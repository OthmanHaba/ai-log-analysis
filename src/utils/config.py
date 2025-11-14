import yaml
import os
from pathlib import Path

class Config:
    def __init__(self, config_path="config/config.yaml"):
        self.config_path = config_path
        self.config = self._load_config()

    def _load_config(self):
        with open(self.config_path, 'r') as f:
            return yaml.safe_load(f)

    def get(self, key_path, default=None):
        """Get nested config value using dot notation"""
        keys = key_path.split('.')
        value = self.config
        for key in keys:
            if isinstance(value, dict):
                value = value.get(key)
            else:
                return default
        return value if value is not None else default

def ensure_dirs():
    """Ensure all required directories exist"""
    dirs = [
        'data/raw',
        'data/processed',
        'data/labels',
        'models',
        'logs',
        'notebooks'
    ]
    for d in dirs:
        Path(d).mkdir(parents=True, exist_ok=True)

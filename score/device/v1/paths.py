"""File locations for the ported v1 model: model files in the repo, synthetic data under DATA_DIR."""

import os
from pathlib import Path

from device_research.settings import read_env_file


# PATHS ------

V1_DIR = Path(__file__).resolve().parent
MODEL_DIR = V1_DIR / "models"
REPO_ROOT = V1_DIR.parents[2]
RESULTS_DIR = REPO_ROOT / "device_research" / "results" / "v1"

# Synthetic events from the published repo stay out of Git, under DATA_DIR/prior-model-v1
DATA_ROOT = Path(os.getenv("DATA_DIR") or read_env_file().get("DATA_DIR") or ".") / "prior-model-v1"
SYNTHETIC_DIR = DATA_ROOT / "synthetic_events"
RISK_SCORES_DIR = DATA_ROOT / "risk_scores"

# Same files the published evaluate_layers.py pointed at
DEFAULT_ATTACK_FILE = SYNTHETIC_DIR / "synthetic_deviceAttack_scenarios.json"
DEFAULT_BASELINE_FILE = SYNTHETIC_DIR / "synthetic_device_baseline.json"

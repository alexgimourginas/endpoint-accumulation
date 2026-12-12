"""Reads DATA_DIR from the environment or .env, and the research config."""

import os
from pathlib import Path

import yaml


# PATHS ------

REPO_ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = REPO_ROOT / ".env"
CONFIG_FILE = REPO_ROOT / "config" / "research.yaml"


# ENV ------

def read_env_file(path=ENV_FILE):
    """Return KEY=VALUE pairs from a .env file, or an empty dict."""
    values = {}
    if not path.exists():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def data_dir():
    """Return DATA_DIR as a Path, from the environment first, then .env."""
    value = os.getenv("DATA_DIR") or read_env_file().get("DATA_DIR")
    if not value:
        raise RuntimeError("DATA_DIR is not set. Add DATA_DIR=<datasets folder> to .env")
    return Path(value)


# CONFIG ------

def load_config():
    """Read config/research.yaml."""
    with open(CONFIG_FILE, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)

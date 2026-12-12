"""Reads the v2 device model config."""

from pathlib import Path

import yaml


# PATHS ------

CONFIG_FILE = Path(__file__).resolve().parents[2] / "config" / "device.yaml"


# LOADING ------

def load():
    """Read config/device.yaml."""
    with open(CONFIG_FILE, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def tier(score, tiers):
    """Return the tier name for a composite score."""
    for name in ("critical", "high", "medium", "low"):
        if score >= tiers[name]:
            return name
    return "none"

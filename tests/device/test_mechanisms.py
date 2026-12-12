"""Runs the SYNTHETIC mechanism checks (each asserts its property) without the dataset."""

import numpy as np

from device_research.experiments import synthetic_mechanisms as sm


def test_mechanisms_hold(tmp_path, monkeypatch):
    """Delay invariance, isolation from benign activity, roots and masking all hold on the synthetic trees."""
    monkeypatch.setattr(sm, "FIG_DIR", tmp_path)
    rng = np.random.default_rng(sm.SEED)
    sm.check_delay(rng)
    sm.check_isolation(rng)
    sm.check_roots(rng)
    sm.check_masking(rng)

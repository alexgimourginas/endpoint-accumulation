"""Fuses per-source points for one event: bounded additive, max, or noisy-OR."""

import numpy as np


# FUSION ------

def fuse(points, method, cap):
    """Return fused evidence per row of an (events x sources) points array; each source is already capped."""
    points = np.asarray(points, dtype=float)
    if method == "additive":
        return np.minimum(points.sum(axis=1), cap)
    if method == "max":
        return points.max(axis=1)
    if method == "noisy_or":
        return cap * (1 - np.prod(1 - points / cap, axis=1))
    raise ValueError(f"unknown fusion method {method}")

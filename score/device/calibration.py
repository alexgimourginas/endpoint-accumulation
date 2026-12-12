"""Empirical benign calibration: raw score -> p-value against calibrate processes -> points."""

import math

import numpy as np


# CALIBRATOR ------

class Calibrator:
    """Holds the sorted calibrate-split raw scores of one evidence source."""

    def __init__(self, calibrate_scores):
        """Sort the benign calibrate scores once."""
        self.sorted = np.sort(np.asarray(calibrate_scores, dtype=float))
        self.n = len(self.sorted)

    def p_values(self, scores):
        """Return p = (1 + #calibrate scores >= s) / (n + 1) for each score."""
        scores = np.asarray(scores, dtype=float)
        at_least = self.n - np.searchsorted(self.sorted, scores, side="left")
        return (1 + at_least) / (self.n + 1)


def points(p, cap, p_floor, p_zero):
    """Return cap x min(1, -log10(p) / -log10(p_floor)), or 0 when p > p_zero."""
    p = np.asarray(p, dtype=float)
    pts = cap * np.minimum(1.0, -np.log10(p) / -math.log10(p_floor))
    return np.where(p > p_zero, 0.0, pts)


def surprise(p):
    """Return -log10(p), used to put accumulator scales on one footing."""
    return -np.log10(np.asarray(p, dtype=float))

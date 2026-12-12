"""Accumulators over fused evidence for one time-ordered stream of process creations."""

import numpy as np

from score.device import chain


# ACCUMULATORS ------

def none(times_s, evidence):
    """Event score only."""
    return np.asarray(evidence, dtype=float)


def v1_decay(times_s, evidence, cap):
    """v1: the event's own evidence plus v1 chain points from earlier events (600 s, prior only)."""
    e = np.asarray(evidence, dtype=float)
    return np.minimum(e + chain.chain_points(times_s, e), cap)


def fixed_window(times_s, evidence, window_s):
    """RBA style: sum of evidence over (t - window, t], including the current event."""
    t = np.asarray(times_s, dtype=float)
    c = np.cumsum(np.asarray(evidence, dtype=float))
    lo = np.searchsorted(t, t - window_s, side="right")
    before = np.where(lo > 0, c[np.maximum(lo - 1, 0)], 0.0)
    return c - before


def decayed(times_s, evidence, half_life_s):
    """Kitsune style: evidence summed with weight 2^(-age / half-life), including the current event."""
    t = np.asarray(times_s, dtype=float)
    e = np.asarray(evidence, dtype=float)
    out = np.zeros(len(e))
    state, last = 0.0, None
    for i in range(len(e)):
        if last is not None:
            state *= 2.0 ** (-(t[i] - last) / half_life_s)
        state += e[i]
        out[i] = state
        last = t[i]
    return out


def cusum(evidence, k):
    """CUSUM style: S = max(0, S + e - k), forgetting k per event rather than per second."""
    out = np.zeros(len(evidence))
    s = 0.0
    for i, e in enumerate(evidence):
        s = max(0.0, s + e - k)
        out[i] = s
    return out

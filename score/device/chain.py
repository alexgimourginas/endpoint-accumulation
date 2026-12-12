"""Layer 3: v1's Hawkes-inspired chain, computed from any per-event suspicion, prior events only."""

import math

import numpy as np

from score.device.v1.endpoint_model import C_MAX, CHAIN_CAP, DECAY_RATE, WINDOW_SECONDS


# CHAIN ------

def chain_points(times_s, suspicion):
    """Return v1 chain points per event: decayed sum of earlier events' suspicion within the window."""
    times_s = np.asarray(times_s, dtype=float)
    suspicion = np.asarray(suspicion, dtype=float)
    order = np.argsort(times_s, kind="stable")
    t, s = times_s[order], suspicion[order]
    active = np.flatnonzero(s > 0)
    out = np.zeros(len(t))
    lo = 0
    for i in range(len(t)):
        # earlier events with points: 0 < age <= window (same-time events do not count, as in v1)
        while lo < len(active) and t[i] - t[active[lo]] > WINDOW_SECONDS:
            lo += 1
        intensity = 0.0
        for j in active[lo:]:
            age = t[i] - t[j]
            if age <= 0:
                break
            intensity += s[j] * math.exp(-DECAY_RATE * age)
        out[i] = min(min(intensity / C_MAX, 1.0) * CHAIN_CAP, CHAIN_CAP)
    result = np.zeros(len(t))
    result[order] = out
    return result

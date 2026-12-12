"""Evaluation metrics shared by the device experiments."""

import numpy as np


# RANKING ------

def average_precision(scores, positives):
    """Return AP: sum over distinct score thresholds of (recall gain x precision), ties grouped."""
    scores = np.asarray(scores, dtype=float)
    positives = np.asarray(positives, dtype=bool)
    total = positives.sum()
    if total == 0:
        return None
    order = np.argsort(-scores, kind="stable")
    s, p = scores[order], positives[order]
    ap, tp, seen, prev_recall = 0.0, 0, 0, 0.0
    i = 0
    while i < len(s):
        j = i
        while j < len(s) and s[j] == s[i]:
            j += 1
        tp += p[i:j].sum()
        seen = j
        recall = tp / total
        ap += (recall - prev_recall) * (tp / seen)
        prev_recall = recall
        i = j
    return float(ap)


# ALERTS ------

def recall_at(scores, positives, threshold):
    """Return the share of positives scoring at or above the threshold."""
    scores = np.asarray(scores, dtype=float)
    positives = np.asarray(positives, dtype=bool)
    return float((scores[positives] >= threshold).mean()) if positives.any() else None


def alerts_per_week(scores, threshold, span_days, days_per_week):
    """Return benign alerts at or above the threshold, scaled to one week."""
    count = int((np.asarray(scores, dtype=float) >= threshold).sum())
    return count / span_days * days_per_week if span_days else None

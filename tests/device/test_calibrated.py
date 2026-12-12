"""Checks calibrated evidence, novelty, fusion, accumulators and budget thresholds without the dataset."""

import numpy as np
import pandas as pd

from score.device import accumulators, alerts, fusion, novelty
from score.device.calibration import Calibrator, points
from score.device.normalize import normalize


# CALIBRATION ------

def test_ordinary_scores_get_zero_points():
    """A score most benign processes reach has p > p_zero and gets 0."""
    cal = Calibrator([0] * 990 + list(range(1, 11)))
    pts = points(cal.p_values([0, 1]), 50, 1e-4, 0.01)
    assert list(pts) == [0.0, 0.0]


def test_rare_scores_grow_to_cap():
    """Scores beyond every calibrate score reach the floor p and get the full cap."""
    cal = Calibrator([0] * 99_999)
    pts = points(cal.p_values([5]), 50, 1e-4, 0.01)
    assert pts[0] == 50.0


# NORMALISATION AND NOVELTY ------

def test_normalize_hides_run_specific_values():
    """User names, temp files, GUIDs and numbers do not make a command line look new."""
    a = normalize(r'C:\Users\alice\AppData\Local\Temp\x1.tmp {12345678-1234-1234-1234-123456789abc} 42')
    b = normalize(r'C:\Users\bob\AppData\Local\Temp\y2.tmp {87654321-4321-4321-4321-cba987654321} 7')
    assert a == b


def test_novelty_counts_new_keys_and_learns_online():
    """A new exe is new on all three keys the first time and on none the second time."""
    train = pd.DataFrame({"host": ["h1"], "image": ["C:\\W\\cmd.exe"], "parent_image": ["C:\\W\\explorer.exe"],
                          "command_line": ["cmd.exe /c dir"]})
    test = pd.DataFrame({"image": ["C:\\W\\cmd.exe", "C:\\U\\p.exe", "C:\\U\\p.exe"],
                         "parent_image": ["C:\\W\\explorer.exe"] * 3,
                         "command_line": ["cmd.exe /c dir 5", "p.exe", "p.exe"]})
    memory = novelty.build_memory(train)
    assert novelty.score_stream(test, memory["h1"]) == [1, 3, 0]


# FUSION ------

def test_fusion_rules():
    """Additive is bounded, max takes the largest, noisy-OR sits between them."""
    pts = np.array([[30.0, 30.0, 0.0], [50.0, 30.0, 30.0]])
    add = fusion.fuse(pts, "additive", 100)
    mx = fusion.fuse(pts, "max", 100)
    nor = fusion.fuse(pts, "noisy_or", 100)
    assert list(add) == [60.0, 100.0] and list(mx) == [30.0, 50.0]
    assert (mx <= nor).all() and (nor <= add).all()


# ACCUMULATORS ------

def test_fixed_window_includes_current_and_drops_old():
    """Sum over (t - W, t]."""
    assert list(accumulators.fixed_window([0, 5, 20], [1, 2, 4], 10)) == [1, 3, 4]


def test_decayed_sum_halves_each_half_life():
    """After one half-life the earlier evidence counts half."""
    assert list(accumulators.decayed([0, 60], [8, 0], 60)) == [8, 4]


def test_cusum_forgets_per_event():
    """S = max(0, S + e - k) moves per event, not per second."""
    assert list(accumulators.cusum([10, 0, 0, 0], 4)) == [6, 2, 0, 0]


# BUDGETS ------

def test_episodes_merge_alerts_within_dedup():
    """Alerts closer than the dedup window are one episode."""
    assert alerts.episodes([0, 100, 5000], 3600) == 2


def test_budget_threshold_allows_the_requested_count():
    """With 1 allowed episode the threshold sits above the second highest separated score."""
    times = [[0, 4000, 8000]]
    scores = [[5.0, 9.0, 7.0]]
    thr = alerts.budget_threshold(times, scores, allowed=1, dedup_s=3600)
    assert thr > 7.0 and thr <= 9.0
    assert alerts.budget_threshold(times, scores, allowed=0, dedup_s=3600) > 9.0

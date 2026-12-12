"""Checks state alert episodes, their budget thresholds and the score-level attack placement without the dataset."""

import numpy as np

from device_research.placement import place_steps, place_time
from score.device import alerts


# STATE EPISODES ------

def test_sustained_high_score_is_one_episode():
    """A score that stays above threshold for a day is one alert, not one per hour."""
    t = np.arange(0, 86400, 60.0)
    s = np.full(len(t), 10.0)
    assert len(alerts.state_episode_starts(t, s, 5.0, 600)) == 1


def test_episode_closes_after_cooldown_below_threshold():
    """Two hits split by a long quiet spell are two episodes; a short dip inside the cool-down is not."""
    t = np.array([0, 100, 200, 5000, 5100], dtype=float)
    s = np.array([9, 0, 9, 0, 9], dtype=float)
    assert list(alerts.state_episode_starts(t, s, 5.0, 600)) == [0.0, 5100.0]
    assert len(alerts.state_episode_starts(t, s, 5.0, 50)) == 3


def test_consecutive_hits_without_a_miss_stay_one_episode():
    """With no event below threshold in between, hits far apart are still the same episode."""
    t = np.array([0, 10000], dtype=float)
    s = np.array([9, 9], dtype=float)
    assert len(alerts.state_episode_starts(t, s, 5.0, 600)) == 1


def test_state_budget_threshold_fits_budget():
    """The chosen threshold allows at most the given number of episodes."""
    rng = np.random.default_rng(0)
    t = np.sort(rng.uniform(0, 86400, 2000))
    s = rng.exponential(1.0, 2000)
    for allowed in (0, 1, 3):
        thr = alerts.state_budget_threshold([t], [s], allowed, 600)
        assert alerts.count_state_episodes([t], [s], thr, 600) <= allowed
    assert alerts.state_budget_threshold([t], [s], 0, 600) > s.max()


# PLACEMENT ------

def test_place_steps_sets_gaps_and_keeps_offsets():
    """Fixed gaps run from one step's end to the next start; offsets inside a step are kept."""
    steps = [np.array([100.0, 110.0]), np.array([500.0]), np.array([900.0, 905.0])]
    placed = place_steps(steps, 1000.0, 3600.0)
    assert [list(p) for p in placed] == [[1000.0, 1010.0], [4610.0], [8210.0, 8215.0]]
    orig = place_steps(steps, 1000.0, None)
    assert [list(p) for p in orig] == [[1000.0, 1010.0], [1400.0], [1800.0, 1805.0]]
    # a first action 20 s before the second step keeps that lead
    assert place_time(480.0, steps, placed) == 4590.0
    # a first action before the first step keeps its lead
    assert place_time(90.0, steps, placed) == 990.0

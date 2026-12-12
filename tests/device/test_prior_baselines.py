"""RBA (CATS-style) and NODLINK-style baselines on small hand-checked streams."""

import math

import numpy as np

from device_research import prior_baselines as pb

CFG = {"level_scores": {"informational": 0.0, "low": 0.25, "medium": 0.5, "high": 0.75, "critical": 1.0},
       "unlevelled_score": 0.5, "accumulation_window_s": 60, "variety_window_s": 3600,
       "weights": {"level": 0.15, "accumulation": 0.30, "variety": 0.55}}


def params(alerts, total_rate=0.0, type_rates=None):
    """RBA parameters for one stream (rows 0..n-1, test day)."""
    return {"alerts": alerts, "rates_by_day": {}, "rates_all": (total_rate, type_rates or {}),
            "row_day": np.array([None] * len(alerts)), "cfg": CFG}


def test_nodlink_decays_by_eps_per_ten_second_window():
    """Two events in one window add; each later window multiplies by eps."""
    s = pb.nodlink(np.array([0.0, 5.0, 12.0, 45.0]), np.array([10.0, 10.0, 0.0, 1.0]), 10, 0.8)
    assert np.allclose(s, [10, 20, 20 * 0.8, 20 * 0.8 ** 4 + 1])


def test_single_alert_without_background_scores_half_on_each_rate_module():
    """With no expected alerts, one alert gives accumulation = variety = 1 - 0.5 = 0.5; level adds its own."""
    s = pb.rba(np.array([100.0]), np.array([0]), params([[("sigma:r1", 0.75)]]), centered=False)
    assert math.isclose(s[0], 0.15 * 0.75 + 0.30 * 0.5 + 0.55 * 0.5)


def test_accumulation_and_variety_rise_with_count_and_types():
    """More alerts raise accumulation; more distinct types raise variety; a process without alerts scores 0."""
    t = np.array([0.0, 10.0, 20.0, 30.0])
    same = pb.rba(t, np.arange(4), params([[("sigma:a", 0.5)]] * 3 + [[]]), centered=False)
    mixed = pb.rba(t, np.arange(4), params([[("sigma:a", 0.5)], [("sigma:b", 0.5)], [("novelty", 0.5)], []]),
                   centered=False)
    assert same[0] < same[1] < same[2] and same[3] == 0
    assert mixed[2] > same[2]
    # three alerts, no background: accumulation 1 - 0.5^3, variety 1 - 0.5^3 for three types
    assert math.isclose(mixed[2], 0.15 * 0.5 + 0.30 * (1 - 0.5 ** 3) + 0.55 * (1 - 0.5 ** 3))


def test_expected_rates_normalise_the_counts():
    """A host that normally sees alerts every second needs many more to score as high."""
    t = np.array([0.0, 10.0, 20.0])
    al = [[("sigma:a", 0.5)]] * 3
    quiet = pb.rba(t, np.arange(3), params(al), centered=False)
    busy = pb.rba(t, np.arange(3), params(al, total_rate=1.0, type_rates={"sigma:a": 1.0, "sigma:b": 1.0}),
                  centered=False)
    assert busy[2] < quiet[2]
    # accumulation window 60 s clipped to the 20 s since the stream started: 1 + 20 expected others
    eff = 20.0
    acc = 1 - 0.5 ** (3 / (1 + 1.0 * eff))
    var = 1 - 0.5 ** (1 / (1 + (1 - math.exp(-1.0 * eff))))
    assert math.isclose(busy[2], 0.15 * 0.5 + 0.30 * acc + 0.55 * var)


def test_trailing_is_causal_and_centered_sees_the_future():
    """The trailing score of the first alert ignores later alerts; the centred one counts them."""
    t = np.array([0.0, 20.0])
    al = [[("sigma:a", 0.5)], [("sigma:b", 0.5)]]
    trailing = pb.rba(t, np.arange(2), params(al), centered=False)
    centered = pb.rba(t, np.arange(2), params(al), centered=True)
    assert math.isclose(trailing[0], 0.15 * 0.5 + 0.30 * 0.5 + 0.55 * 0.5)
    assert centered[0] > trailing[0]
    assert pb.delay_s("rba_centered", CFG) == 1800 and pb.delay_s("rba", CFG) == 0


def test_alerts_per_row_and_attacker_ablation():
    """Sigma hits become typed, levelled alerts; novelty/autoencoder points become undecided alerts; an ablation
    removes one source's alerts on attack rows only."""
    hits = {"r1": [0, 2]}
    pts = {"novelty": np.array([0.0, 3.0, 2.0]), "autoencoder": np.array([1.0, 0.0, 0.0])}
    al = pb.alerts_per_row(3, hits, {"r1": "high"}, pts, CFG)
    assert al == [[("sigma:r1", 0.75), ("autoencoder", 0.5)], [("novelty", 0.5)], [("sigma:r1", 0.75), ("novelty", 0.5)]]
    att = np.array([False, False, True])
    dropped = pb.alerts_per_row(3, hits, {"r1": "high"}, pts, CFG, drop="sigma", attack=att)
    assert dropped[0][0] == ("sigma:r1", 0.75) and dropped[2] == [("novelty", 0.5)]

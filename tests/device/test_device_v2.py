"""Checks the v2 device pieces that do not need the dataset or TensorFlow."""

from datetime import datetime, timedelta, timezone

import pandas as pd

from device_research.metrics import average_precision, recall_at
from score.device import baselines, chain, features
from score.device.v1.endpoint_model import compute_chain_scores


# FEATURES ------

def test_tokens_split_paths_and_prefix_parts():
    """Command-line tokens, image and parent image are kept apart."""
    toks = features.tokens('"C:\\Users\\a\\payload.exe" -p 8443', "C:\\Users\\a\\payload.exe",
                           "C:\\Windows\\explorer.exe")
    assert "cmd:payload.exe" in toks and "cmd:<num>" in toks
    assert toks[-2:] == ["img:payload.exe", "par:explorer.exe"]


def test_vector_is_stable_and_normalised():
    """Same tokens give the same vector across runs, summing to 1."""
    a = features.vector(["cmd:x", "img:y.exe"], 64)
    b = features.vector(["cmd:x", "img:y.exe"], 64)
    assert (a == b).all() and abs(a.sum() - 1.0) < 1e-6


# CHAIN ------

def test_chain_matches_v1_on_its_own_sanity_events():
    """v2 chain on v1 rule scores gives v1's chain points (R3 then R6, 30 s and 700 s apart)."""
    t0 = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
    events = [
        {"event_id": "a", "device_id": "d", "event_type": "usb_event", "new_executable_started": True,
         "timestamp": t0.isoformat()},
        {"event_id": "b", "device_id": "d", "event_type": "security_change", "new_status": "disabled",
         "timestamp": (t0 + timedelta(seconds=30)).isoformat()},
        {"event_id": "c", "device_id": "d", "event_type": "security_change", "new_status": "disabled",
         "timestamp": (t0 + timedelta(seconds=730)).isoformat()},
    ]
    v1 = {r["event_id"]: r["layer3_chain_points"] for r in compute_chain_scores([dict(e) for e in events])}
    v2 = chain.chain_points([0, 30, 730], [45, 50, 50])
    assert [round(x, 2) for x in v2] == [v1["a"], v1["b"], v1["c"]]


def test_chain_ignores_same_time_and_later_events():
    """Only strictly earlier events count."""
    assert list(chain.chain_points([10, 10, 5], [0, 50, 0])) == [0.0, 0.0, 0.0]


# BASELINES ------

def test_allowlists_flag_unseen_names_and_pairs():
    """A known name under a new parent passes the name list but not the pair list."""
    train = pd.DataFrame({"image": ["C:\\W\\cmd.exe"], "parent_image": ["C:\\W\\explorer.exe"]})
    test = pd.DataFrame({"image": ["C:\\W\\cmd.exe", "C:\\U\\payload.exe"],
                         "parent_image": ["C:\\O\\winword.exe", "C:\\W\\explorer.exe"]})
    names = baselines.build(train, baselines.name_key)
    pairs = baselines.build(train, baselines.pair_key)
    assert baselines.alerts(test, names, baselines.name_key) == [False, True]
    assert baselines.alerts(test, pairs, baselines.pair_key) == [True, True]


# METRICS ------

def test_average_precision_groups_ties():
    """Perfect ranking is 1; a tie between one positive and one negative halves precision."""
    assert average_precision([3, 2, 1], [1, 0, 0]) == 1.0
    assert average_precision([1, 1, 0], [1, 0, 0]) == 0.5
    assert recall_at([40, 10], [1, 1], 35) == 0.5

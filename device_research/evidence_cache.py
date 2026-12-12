"""Caches raw leave-one-day-out evidence per process under DATA_DIR, so experiments reuse it instead of retraining.

Files are keyed by (capture_id, record_id) and carry a fingerprint of every config value that changes the scores;
a mismatch recomputes. The seedless file holds Sigma and novelty, one file per seed holds the autoencoder.
"""

import hashlib
import json

import numpy as np
import pandas as pd

from device_research import evidence as ev
from device_research.loaders import atlasv2

# SETTINGS ------

KEY = ["capture_id", "record_id"]


# PATHS ------

def cache_dir(root=None):
    """Return the evidence cache folder under a dataset's cache (ATLASv2 by default)."""
    return (root or atlasv2.cache_root()) / "evidence"


def fingerprint(dcfg, days, part, tag=""):
    """Return a short hash of the config that the cached scores depend on (tag names the feature set)."""
    ccfg = dcfg["calibrated"]
    relevant = {"days": days, "part": part, "sigma_rules": dcfg["layer1_sigma"]["rules"],
                "sources": ccfg["sources"]}
    if part != "seedless":
        relevant["layer2"] = dcfg["layer2_windows"]
    if tag:
        relevant["tag"] = tag
    return hashlib.sha256(json.dumps(relevant, sort_keys=True, default=str).encode()).hexdigest()[:16]


def path(part, root=None):
    """Return the cache file for `seedless` or `seed<N>`."""
    return cache_dir(root) / f"{part}.parquet"


# READ AND WRITE ------

def save(procs, part, scores, fp, root=None):
    """Write {name: score per process} keyed by (capture_id, record_id)."""
    df = procs[KEY].reset_index(drop=True).copy()
    for name, s in scores.items():
        df[name] = s
    df["fingerprint"] = fp
    cache_dir(root).mkdir(parents=True, exist_ok=True)
    df.to_parquet(path(part, root), index=False)


def load(procs, part, names, fp, root=None):
    """Return {name: score per process} aligned to procs, or None if missing, stale or not covering every row."""
    if not path(part, root).exists():
        return None
    df = pd.read_parquet(path(part, root))
    if len(df) == 0 or df["fingerprint"].iloc[0] != fp:
        return None
    merged = procs[KEY].reset_index(drop=True).merge(df, on=KEY, how="left")
    if merged[names].isna().any().any():
        return None
    return {n: merged[n].to_numpy(dtype=float) for n in names}


# EVIDENCE ------

def seedless(procs, days, dcfg, days_per_week, root=None):
    """Return ({sigma, novelty: raw}, info), from the cache when it is current."""
    fp = fingerprint(dcfg, days, "seedless")
    hit = load(procs, "seedless", ["sigma", "novelty"], fp, root)
    if hit is not None:
        return hit, {"rules_fired": None, "cached": True}
    raw, info = ev.seedless_raw(procs, days, dcfg, days_per_week)
    save(procs, "seedless", raw, fp, root)
    return raw, dict(info, cached=False)


def autoencoder(procs, days, dcfg, seed, root=None, matrix=None, tag=""):
    """Return raw autoencoder errors for one seed, from the cache when it is current.

    matrix and tag select another feature set (the tag goes into the cache fingerprint).
    """
    part = f"seed{seed}"
    fp = fingerprint(dcfg, days, part, tag)
    hit = load(procs, part, ["autoencoder"], fp, root)
    if hit is not None:
        return hit["autoencoder"]
    raw = ev.autoencoder_lodo(procs, days, dcfg, seed, matrix)
    save(procs, part, {"autoencoder": raw}, fp, root)
    return np.asarray(raw, dtype=float)

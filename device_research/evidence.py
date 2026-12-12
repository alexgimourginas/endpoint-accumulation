"""Leave-one-day-out evidence, accumulators and alert budgets for the device experiments.

Calibration days are the benign days before test. For each held-out day, every detector is trained on the
other days and scores the held-out day, so each calibration day gets out-of-fold (OOF) scores from a model
that never saw it. The OOF scores give the raw-score calibrators, the CUSUM drift and the multi-timescale
calibrators, and the alert thresholds for each budget are set on the pooled OOF accumulator streams.
For test and attack streams the detectors are refit on all calibration days (the usual refit after
cross-validation), and the OOF calibrators and thresholds are applied unchanged.
"""

import math

import numpy as np

from device_research import prior_baselines
from device_research.settings import data_dir
from score.device import accumulators, alerts, autoencoder, features, fusion, lineage, novelty, sigma_layer
from score.device.calibration import Calibrator, points, surprise


# SETTINGS ------

SOURCES = ["sigma", "novelty", "autoencoder"]
FINAL_PARTS = ["test_background", "attack"]


# DAYS AND STREAMS ------

def add_lodo_columns(procs, days):
    """Add `day` (benign calibration rows only) and `lodo_stream` (host-day for those, else `stream`)."""
    procs = procs.copy()
    date = procs["timestamp"].dt.strftime("%Y-%m-%d")
    is_day = procs["part"].isin(["train", "calibrate"]) & date.isin(days)
    procs["day"] = np.where(is_day, date, None)
    procs["lodo_stream"] = np.where(is_day, procs["host"] + "-" + date, procs["stream"])
    return procs


def stream_indices(procs, mask):
    """Return [(stream name, positions)] for rows under the mask, positions in time order."""
    sub = np.flatnonzero(mask)
    groups = procs.iloc[sub].groupby("lodo_stream", sort=True).indices
    return [(name, sub[idx]) for name, idx in groups.items()]


def host_weeks(procs, mask, days_per_week):
    """Return the summed span of the streams under the mask, in host-weeks."""
    t = procs["t"].to_numpy()
    return sum(t[i].max() - t[i].min() for _, i in stream_indices(procs, mask)) / 86400 / days_per_week


def folds(procs, days):
    """Yield (held-out day, train mask, eval mask) for each calibration day."""
    day = procs["day"].to_numpy()
    for d in days:
        yield d, np.isin(day, [x for x in days if x != d]), day == d


def final_masks(procs, days):
    """Return (train mask, eval mask) for the refit on every calibration day."""
    return np.isin(procs["day"].to_numpy(), days), procs["part"].isin(FINAL_PARTS).to_numpy()


# RAW EVIDENCE ------

def sigma_hits(procs, dcfg):
    """Return (rules, {rule id: matched row keys}) for every process; matching does not depend on training."""
    rcfg = dcfg["layer1_sigma"]["rules"]
    rules = sigma_layer.load_rules(data_dir() / rcfg["checkout_dir"] / rcfg["rules_subdir"], rcfg["statuses"])
    return rules, sigma_layer.match_rules(sigma_layer.build_db(procs), rules)


def sigma_raw(procs, rules, hits, train, scfg, train_host_weeks):
    """Return raw Sigma scores per process with rule weights from fire rates on the train rows only."""
    train_keys = set(procs.index[train])
    train_fires = {rid: sum(1 for k in keys if k in train_keys) for rid, keys in hits.items()}
    weights = sigma_layer.rule_weights(rules, train_fires, scfg["level_weights"], train_host_weeks,
                                       scfg["noisy_fires_per_host_week"])
    raw = sigma_layer.raw_scores(procs.index, hits, weights)
    return np.array([raw[k] for k in procs.index])


def novelty_raw(procs, train, evaluate):
    """Return raw novelty on the eval rows against the train rows' memory, learned online per stream."""
    memory = novelty.build_memory(procs[train])
    raw = np.zeros(len(procs))
    for _, idx in stream_indices(procs, evaluate):
        g = procs.iloc[idx]
        # a host with no train rows in this fold (OpTC 0501 when Sep 19 is held out) has seen nothing yet
        raw[idx] = novelty.score_stream(g, memory.get(g["host"].iloc[0], (set(), set(), set())))
    return raw


def autoencoder_raw(procs, train, evaluate, acfg, l2cfg, seed, matrix=None):
    """Return reconstruction errors on the eval rows from a model trained on the train rows.

    matrix(events, size) builds the feature rows; the default is the hashed command-line tokens.
    """
    size = acfg["feature_size"]
    matrix = matrix or features.ae_matrix
    model = autoencoder.train(matrix(procs[train], size), seed, l2cfg)
    raw = np.zeros(len(procs))
    raw[evaluate] = autoencoder.errors(model, matrix(procs[evaluate], size))
    return raw


def seedless_raw(procs, days, dcfg, days_per_week):
    """Return {sigma, novelty: raw scores} with OOF values on calibration days and refit values elsewhere."""
    ccfg = dcfg["calibrated"]
    rules, hits = sigma_hits(procs, dcfg)
    out = {"sigma": np.zeros(len(procs)), "novelty": np.zeros(len(procs))}
    splits = [(train, ev) for _, train, ev in folds(procs, days)] + [final_masks(procs, days)]
    for train, ev in splits:
        s = sigma_raw(procs, rules, hits, train, ccfg["sources"]["sigma"], host_weeks(procs, train, days_per_week))
        out["sigma"][ev] = s[ev]
        out["novelty"][ev] = novelty_raw(procs, train, ev)[ev]
    return out, {"rules_fired": len(hits)}


def autoencoder_lodo(procs, days, dcfg, seed, matrix=None):
    """Return raw autoencoder errors, OOF on calibration days and from the refit model elsewhere."""
    acfg, l2cfg = dcfg["calibrated"]["sources"]["autoencoder"], dcfg["layer2_windows"]
    out = np.zeros(len(procs))
    splits = [(train, ev) for _, train, ev in folds(procs, days)] + [final_masks(procs, days)]
    for train, ev in splits:
        out[ev] = autoencoder_raw(procs, train, ev, acfg, l2cfg, seed, matrix)[ev]
    return out


def lodo_points(raw, procs, days, ccfg):
    """Return {source: points per process} calibrated against the pooled OOF raw scores."""
    oof = np.isin(procs["day"].to_numpy(), days)
    return {src: points(Calibrator(r[oof]).p_values(r), ccfg["sources"][src]["cap"], ccfg["p_floor"], ccfg["p_zero"])
            for src, r in raw.items()}


def fuse_points(pts, method, cap, drop=None):
    """Return fused evidence per process, with the `drop` source zeroed if given."""
    stacked = np.column_stack([np.zeros_like(pts[s]) if s == drop else pts[s] for s in SOURCES])
    return fusion.fuse(stacked, method, cap)


# ACCUMULATORS ------

def accumulator_names(acfg):
    """Return the accumulator names in report order."""
    return ["none", "v1_600s"] + [f"fixed_{w}s" for w in acfg["fixed_windows_s"]] + ["cusum", "multiscale"]


def run_stream(name, t, e, params, parent=None, ids=None):
    """Return one accumulator's scores over one time-ordered stream.

    `parent` (local parent position or -1 per event) is only used by the lineage accumulators; `ids` (global row
    position per event) only by RBA, whose alerts are looked up per process.
    """
    if name in prior_baselines.RBA_NAMES:
        return prior_baselines.rba(t, ids, params["rba"], name == "rba_centered")
    if name == "nodlink":
        return prior_baselines.nodlink(t, e, params["nodlink"]["window_s"], params["nodlink"]["eps"])
    if name == "lineage":
        return lineage.path_sum(e, parent)
    if name == "lineage_tree":
        return lineage.tree_sum(e, parent)
    if name == "none":
        return accumulators.none(t, e)
    if name == "v1_600s":
        return accumulators.v1_decay(t, e, params["fcap"])
    if name.startswith("fixed_"):
        return accumulators.fixed_window(t, e, int(name[len("fixed_"):-1]))
    if name == "cusum":
        return accumulators.cusum(e, params["k"])
    if name == "multiscale":
        scales = [accumulators.decayed(t, e, h) for h in params["half_lives_s"]]
        return np.max([surprise(cal.p_values(s)) for cal, s in zip(params["scale_cals"], scales)], axis=0)
    raise ValueError(f"unknown accumulator {name}")


def fit_params(procs, evidence, oof_mask, acfg, fcap):
    """Return accumulator parameters set on OOF rows: CUSUM drift and multi-timescale calibrators."""
    k = max(acfg["cusum"]["k_min"], acfg["cusum"]["k_mult"] * float(evidence[oof_mask].mean()))
    t = procs["t"].to_numpy()
    scale_cals = []
    for h in acfg["half_lives_s"]:
        vals = [accumulators.decayed(t[idx], evidence[idx], h) for _, idx in stream_indices(procs, oof_mask)]
        scale_cals.append(Calibrator(np.concatenate(vals)))
    return {"k": k, "fcap": fcap, "half_lives_s": acfg["half_lives_s"], "scale_cals": scale_cals}


def local_parents(parent, idx):
    """Map global parent positions to positions inside the stream `idx` (-1 when outside it)."""
    if parent is None:
        return None
    where = {g: i for i, g in enumerate(idx)}
    return np.array([where.get(p, -1) if p >= 0 else -1 for p in parent[idx]], dtype=int)


def accumulate(procs, evidence, mask, names, params, parent=None):
    """Return {accumulator: scores per process} over the streams under the mask (0 elsewhere)."""
    t = procs["t"].to_numpy()
    out = {n: np.zeros(len(procs)) for n in names}
    for _, idx in stream_indices(procs, mask):
        local = local_parents(parent, idx)
        for n in names:
            out[n][idx] = run_stream(n, t[idx], evidence[idx], params, local, idx)
    return out


# BUDGETS ------

def budget_thresholds(procs, scores, oof_mask, budgets, oof_host_weeks, cooldown_s):
    """Return {budget: (threshold, allowed OOF episodes)} from the pooled held-out host-day streams."""
    t = procs["t"].to_numpy()
    streams = stream_indices(procs, oof_mask)
    st, ss = [t[i] for _, i in streams], [scores[i] for _, i in streams]
    out = {}
    for b in budgets:
        allowed = math.floor(b * oof_host_weeks)
        out[b] = (alerts.state_budget_threshold(st, ss, allowed, cooldown_s), allowed)
    return out

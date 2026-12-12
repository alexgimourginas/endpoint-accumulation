"""Shared pieces of the hybrid experiments: datasets, lineage parents and variants, cross-host links, budgets.

Experiments importing this module must import tensorflow first (pyarrow before TensorFlow fails on Windows).
"""

import math
from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from device_research import evidence as ev
from device_research import evidence_cache
from device_research import lineage as rl
from device_research import placement as pl
from device_research.experiments import optc_eval
from device_research.experiments.optc_crosshost import host_addresses
from device_research.experiments.v2_evidence_1x import load_events as atlas_events
from device_research.loaders import atlasv2, optc_ecar
from device_research.settings import load_config
from score.device import alerts, config, lineage


# DATASETS ------

@dataclass
class Dataset:
    """Everything an experiment needs from one dataset, in positions of `procs` (process creations)."""
    name: str
    events: pd.DataFrame
    procs: pd.DataFrame
    days: list
    rule_roots: list
    units: dict
    homes: dict
    first: dict
    x1_rows: dict
    fa_rows: dict
    sens: dict
    seed_points: object
    cross_groups: np.ndarray = None
    lateral: pd.DataFrame = None
    addresses: dict = field(default_factory=dict)


def load_atlasv2():
    """Return the ATLASv2 dataset: attack captures are separate streams, h1 and h2 benign test streams."""
    dcfg, rcfg = config.load(), load_config()
    days = rcfg["atlasv2"]["lodo_days"]
    events = ev.add_lodo_columns(atlas_events(), days)
    procs = events[events["event_id"] == 1].sort_values(["stream", "t", "record_id"], kind="stable")
    t = procs["t"].to_numpy()
    lab = procs["label"].to_numpy() == "attack"
    cap = procs["capture_id"].to_numpy()
    units, x1 = {}, {}
    for c in sorted(set(cap[lab])):
        u = np.flatnonzero(lab & (cap == c))
        units[c] = u[np.argsort(t[u], kind="stable")]
        rows = np.flatnonzero(cap == c)
        x1[c] = rows[np.argsort(t[rows], kind="stable")]
    fa = atlasv2.load_first_actions()
    first = {r.capture_id: r.first_action.timestamp() for r in fa.itertuples() if pd.notna(r.first_action)}
    first = {u: first.get(u, t[units[u][0]]) for u in units}
    scfg = rcfg["experiments"]["score_sensitivity"]

    def points(seed):
        raw, _ = evidence_cache.seedless(procs, days, dcfg, 7)
        raw = dict(raw, autoencoder=evidence_cache.autoencoder(procs, days, dcfg, seed))
        return ev.lodo_points(raw, procs, days, dcfg["calibrated"])

    return Dataset("atlasv2", events, procs, days, dcfg["lineage"]["roots"], units,
                   {u: u.split("-")[0] for u in units}, first, x1,
                   {h: pl.background(procs, h) for h in ("h1", "h2")},
                   {"gaps_s": scfg["gaps_s"], "step_merge_s": scfg["step_merge_s"],
                    "anchor_date": scfg["anchor_date"], "tile_period_s": scfg["tile_period_s"],
                    "spreads": scfg["spreads"]}, points)


def load_optc():
    """Return the OpTC dataset: one test stream per host with the attacks in place, plus lateral flows."""
    dcfg, rcfg = config.load(), load_config()
    ocfg = optc_ecar.cfg()
    events, procs = optc_eval.frame()
    units = optc_eval.units(procs)
    streams = optc_eval.host_streams(procs)
    lab = procs["label"].to_numpy() == "attack"
    homes = {u: u.split("@")[1] for u in units}
    ecfg = rcfg["experiments"]["optc_eval"]
    # lineage with cross-host links runs over every host at once: per day on train days, one group for test
    date = procs["timestamp"].dt.strftime("%Y-%m-%d").to_numpy()
    groups = np.where(procs["split"].to_numpy() == "train", date, "test")
    return Dataset("optc", events, procs, ocfg["lodo_days"], ocfg["lineage_roots"], units, homes,
                   optc_eval.first_actions(units), {u: streams[homes[u]] for u in units},
                   {h: s[~lab[s]] for h, s in streams.items()},
                   {"gaps_s": ecfg["gaps_s"], "step_merge_s": ecfg["step_merge_s"],
                    "anchor_date": ecfg["anchor_date"], "tile_period_s": None, "spreads": ["single"]},
                   lambda seed: optc_eval.seed_points(procs, dcfg, seed), groups,
                   optc_ecar.load_lateral(), host_addresses(optc_ecar.load_flows()))


# LINEAGE PARENTS ------

def raw_parents(ds):
    """Return each process's resolved parent position (whole capture, before any cut)."""
    return rl.stream_links(ds.events, ds.procs, "capture_id")[0]


def local_parents(ds, raw, roots):
    """Return parents kept inside the same evaluation stream and cut at the given roots."""
    stream = ds.procs["lodo_stream"].to_numpy()
    same = np.array([p >= 0 and stream[p] == stream[i] for i, p in enumerate(raw)])
    return lineage.cut_at_roots(np.where(same, raw, -1), ds.procs["image"].to_numpy(), roots)


def cross_parents(ds, ccfg):
    """Return, per process on host B, the process on another host A whose lateral-port flow to B came within
    window_s before it started (or up to clock_slack_s after); -1 when there is none. The latest such flow wins.
    Only for datasets with flows (OpTC); the parent must sit in the same lineage group (day or test).
    """
    out = np.full(len(ds.procs), -1, dtype=int)
    if ds.lateral is None or len(ds.lateral) == 0:
        return out
    addr_to_host = {a: h for h, addrs in ds.addresses.items() for a in addrs}
    procs = ds.procs
    guid_pos = {(h, g): i for i, (h, g) in enumerate(zip(procs["host"], procs["process_guid"]))}
    lat = ds.lateral.copy()
    lat["to_host"] = lat["dest_ip"].map(addr_to_host)
    lat = lat[lat["to_host"].notna() & (lat["to_host"] != lat["host"])]
    lat["actor_pos"] = [guid_pos.get((h, a), -1) for h, a in zip(lat["host"], lat["actor_id"])]
    lat = lat[lat["actor_pos"] >= 0].sort_values("t", kind="stable")
    t = procs["t"].to_numpy()
    host = procs["host"].to_numpy()
    for b, g in lat.groupby("to_host"):
        ft = g["t"].to_numpy()
        actor = g["actor_pos"].to_numpy()
        rows = np.flatnonzero(host == b)
        # latest flow at or before t_B + slack, kept if it is no older than t_B - window
        k = np.searchsorted(ft, t[rows] + ccfg["clock_slack_s"], side="right") - 1
        ok = (k >= 0) & (ft[np.maximum(k, 0)] >= t[rows] - ccfg["window_s"])
        cand = np.where(ok, actor[np.maximum(k, 0)], -1)
        same_group = cand >= 0
        same_group[same_group] = ds.cross_groups[cand[same_group]] == ds.cross_groups[rows[same_group]]
        out[rows[same_group]] = cand[same_group]
    return out


# LINEAGE SCORES ------

def groups(ds, mask, cross):
    """Return time-ordered position arrays to score together: per stream, or per cross-host group."""
    t = ds.procs["t"].to_numpy()
    if cross and ds.cross_groups is not None:
        key = ds.cross_groups
    else:
        key = ds.procs["lodo_stream"].to_numpy()
    out = []
    for g in np.unique(key[mask]):
        idx = np.flatnonzero(mask & (key == g))
        out.append(idx[np.argsort(t[idx], kind="stable")])
    return out


def lineage_scores(spec, evidence, points, parents, group_rows):
    """Return lineage scores per process for spec = (variant, m) over the given groups (0 elsewhere).

    parents: list of global parent arrays; within a group only parents inside it count.
    """
    variant, m = spec
    out = np.zeros(len(evidence))
    for idx in group_rows:
        loc = [ev.local_parents(p, idx) for p in parents]
        out[idx] = lineage.variant_scores(variant, evidence[idx], points[idx], loc, m)
    return out


def specs(lcfg):
    """Return every (variant, m) candidate from config."""
    out = []
    for v in lcfg["variants"]:
        out += [(v, m) for m in lcfg["top_m"]] if v == "top_m" else [(v, None)]
    return out


def spec_name(spec, roots):
    """Return a readable candidate name."""
    v, m = spec
    return f"{v}{m if m else ''}/{roots}"


# BUDGETS ------

def stream_arrays(procs, mask, scores):
    """Return per-stream (times, scores) lists for the streams under the mask."""
    t = procs["t"].to_numpy()
    st = ev.stream_indices(procs, mask)
    return [t[i] for _, i in st], [scores[i] for _, i in st]


def transfer_excess(ds, scores, budget, cooldown):
    """Sum over leave-one-day-out folds of held-out episodes minus budget x held-out host-weeks.

    Each fold's threshold is set on the other calibration days only.
    """
    day = ds.procs["day"].to_numpy()
    excess = 0.0
    for d in ds.days:
        other = np.isin(day, [x for x in ds.days if x != d])
        held = day == d
        allowed = math.floor(budget * ev.host_weeks(ds.procs, other, 7))
        st, ss = stream_arrays(ds.procs, other, scores)
        thr = alerts.state_budget_threshold(st, ss, allowed, cooldown)
        ht, hs = stream_arrays(ds.procs, held, scores)
        excess += alerts.count_state_episodes(ht, hs, thr, cooldown) - budget * ev.host_weeks(ds.procs, held, 7)
    return excess


def hybrid_thresholds(ds, s_event, s_lin, oof, budget, oof_hw, cooldown, share):
    """Return (event threshold, lineage threshold) so the OR of both meets the budget on calibration streams.

    The event-only detector gets floor(share x allowed) episodes and lineage the rest; lineage's threshold is
    then raised (and, if that is not enough, the event threshold) until the combined episodes fit.
    """
    allowed = math.floor(budget * oof_hw)
    a_event = math.floor(share * allowed)
    te, se = stream_arrays(ds.procs, oof, s_event)
    _, sl = stream_arrays(ds.procs, oof, s_lin)
    thr_e = alerts.state_budget_threshold(te, se, a_event, cooldown)
    thr_l = alerts.state_budget_threshold(te, sl, allowed - a_event, cooldown)

    def combined(thr_e, thr_l):
        hs = [np.maximum(a / thr_e, b / thr_l) for a, b in zip(se, sl)]
        return alerts.count_state_episodes(te, hs, 1.0, cooldown)

    def lowest_fitting(fits, current, values):
        """Return the lowest threshold from current upwards (among score values) that fits, or inf."""
        if fits(current):
            return current
        higher = np.unique(values[values > current])
        if len(higher) == 0 or not fits(higher[-1]):
            return np.inf
        lo, hi = -1, len(higher) - 1
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if fits(higher[mid]):
                hi = mid
            else:
                lo = mid
        return higher[hi]

    thr_l = lowest_fitting(lambda x: combined(thr_e, x) <= allowed, thr_l, np.concatenate(sl))
    if combined(thr_e, thr_l) > allowed:
        thr_e = lowest_fitting(lambda x: combined(x, thr_l) <= allowed, thr_e, np.concatenate(se))
    return float(thr_e), float(thr_l)


def hybrid_score(s_event, s_lin, thr_e, thr_l):
    """Return the hybrid score: the larger of each detector's score over its own threshold (alert at 1)."""
    return np.maximum(np.asarray(s_event) / thr_e, np.asarray(s_lin) / thr_l)

"""Named prior-work baselines on the same evidence: risk-based alerting (Uetz et al., CATS) and NODLINK-style decay.

Both run per host stream like every other accumulator (device_research/evidence.py run_stream); the settings are
pre-registered in config/device.yaml (prior_baselines).

RBA (Uetz, Boenninghausen, Hacklaender-Jansen, Henze, arXiv 2609.02465; CATS @ 628cf48). Alerts are every Sigma
rule a process matched (type = rule id, level from the rule) and a novelty or autoencoder alert when that source
gave the process points (CATS's undecided level 0.5). Each alert gets, within its host stream,
    level        CATS level mapping (critical 1, high 0.75, medium 0.5, low 0.25, informational 0)
    accumulation 1 - 0.5^(alerts in the window / (1 + expected other alerts in the window))
    variety      1 - 0.5^(alert types in the window / (1 + sum over other types of P(>= 1 alert of it)))
with box windows and expected counts from per-host-second alert rates (Poisson per type, as CATS) on the
calibration days, combined by the weighted arithmetic mean. A process scores the highest combined score among its
alerts. rba uses trailing windows (causal); rba_centered centres them on the alert, as CATS does by default, and its
detections are charged a delay of half the variety window (rba_delay_s).

Deviations from CATS, all because detection here is per process and online: alerts are scored per host stream
with rates from the calibration days, not from the whole dataset being prioritised (which would use test-time and
attack alerts); windows are boxes (CATS default: triangle); the trailing variant is causal (CATS default: centred);
novelty and autoencoder alerts have no level, so they get CATS's undecided 0.5; a process takes its best alert.

NODLINK-style decay (Li et al., NDSS 2024): per host stream, S = sum over 10 s windows w <= now of
eps^(now - w) x (fused evidence in w), eps = 0.8. NODLINK applies eps^age to the energy of hopsets (provenance
neighbourhoods) in its in-memory cache; no hopsets are built here.
"""

import math

import numpy as np


# SETTINGS ------

SOURCE_ALERTS = ["novelty", "autoencoder"]
RBA_NAMES = ["rba", "rba_centered"]
NAMES = RBA_NAMES + ["nodlink"]


# NODLINK ------

def nodlink(times_s, evidence, window_s, eps):
    """Return the decayed per-window sum at each event of one time-ordered stream."""
    out = np.zeros(len(evidence))
    s, last = 0.0, None
    for i, (t, e) in enumerate(zip(times_s, evidence)):
        w = math.floor(t / window_s)
        if last is not None and w > last:
            s *= eps ** (w - last)
        s += e
        last = w if last is None else max(last, w)
        out[i] = s
    return out


# RBA ALERTS ------

def alerts_per_row(n_rows, hits, rule_levels, points, cfg, drop=None, attack=None):
    """Return per process a list of (alert type, level score).

    hits: {rule id: [row positions]}; rule_levels: {rule id: level name}; points: {source: points per row}.
    drop and attack: an attacker-side ablation removes that source's alerts on the attack rows only.
    """
    levels = cfg["level_scores"]
    out = [[] for _ in range(n_rows)]
    for rid, rows in hits.items():
        lv = levels.get(rule_levels.get(rid), cfg["unlevelled_score"])
        for r in rows:
            if drop == "sigma" and attack[r]:
                continue
            out[r].append((f"sigma:{rid}", lv))
    for src in SOURCE_ALERTS:
        for r in np.flatnonzero(points[src] > 0):
            if drop == src and attack[r]:
                continue
            out[r].append((src, cfg["unlevelled_score"]))
    return out


def rates(alerts, streams, t):
    """Return (alerts per host-second, {type: alerts per host-second}) over the given streams (position arrays)."""
    seconds = sum(float(t[idx].max() - t[idx].min()) for idx in streams if len(idx))
    total, by_type = 0, {}
    for idx in streams:
        for r in idx:
            for typ, _ in alerts[r]:
                total += 1
                by_type[typ] = by_type.get(typ, 0) + 1
    seconds = max(seconds, 1.0)
    return total / seconds, {k: v / seconds for k, v in by_type.items()}


def fit(procs, alerts, oof_mask, days, stream_indices, cfg):
    """Return the RBA parameters: alerts per row and rates for each held-out day and for all calibration days."""
    t = procs["t"].to_numpy()
    day = procs["day"].to_numpy()
    streams = stream_indices(procs, oof_mask)
    by_day = {}
    for d in days:
        by_day[d] = rates(alerts, [idx for _, idx in streams if day[idx[0]] != d], t)
    return {"alerts": alerts, "rates_by_day": by_day, "rates_all": rates(alerts, [idx for _, idx in streams], t),
            "row_day": day, "cfg": cfg}


# RBA SCORES ------

def expected_variety(type_rates, window_s):
    """Return (sum over types of P(>= 1 alert in window), {type: that probability})."""
    probs = {k: 1.0 - math.exp(-lam * window_s) for k, lam in type_rates.items()}
    return sum(probs.values()), probs


def rba(times_s, ids, params, centered):
    """Return each process's RBA score over one time-ordered host stream (ids: global row positions)."""
    cfg = params["cfg"]
    d = params["row_day"][ids[0]]
    total_rate, type_rates = params["rates_by_day"].get(d, params["rates_all"])
    wa, wv = cfg["accumulation_window_s"], cfg["variety_window_s"]
    w = cfg["weights"]
    # flatten the stream's alerts in stream order
    a_t, a_row, a_type, a_lv = [], [], [], []
    for i, r in enumerate(ids):
        for typ, lv in params["alerts"][r]:
            a_t.append(times_s[i])
            a_row.append(i)
            a_type.append(typ)
            a_lv.append(lv)
    out = np.zeros(len(ids))
    if not a_t:
        return out
    a_t = np.asarray(a_t, dtype=float)
    a_row = np.asarray(a_row)
    start, end = float(times_s[0]), float(times_s[-1])
    sum_all = {}
    # last alert index of each process row (trailing windows include the whole current process)
    row_last = {}
    for j, r in enumerate(a_row):
        row_last[r] = j
    # sliding count of alert types in the variety window (both window edges only move forward)
    counts, v_lo, v_hi = {}, 0, -1
    for j in range(len(a_t)):
        tj = a_t[j]
        if centered:
            lo_a, hi_a = tj - wa / 2, tj + wa / 2
            lo_v, hi_v = tj - wv / 2, tj + wv / 2
            last = len(a_t) - 1
        else:
            lo_a, hi_a, lo_v, hi_v = tj - wa, tj, tj - wv, tj
            last = row_last[a_row[j]]
        # accumulation: alerts of this stream in the window (CATS includes the current one)
        ia0 = np.searchsorted(a_t, lo_a, side="left")
        ia1 = np.searchsorted(a_t, hi_a, side="right") - 1
        ia1 = min(ia1, last)
        n = ia1 - ia0 + 1
        eff_a = min(hi_a, end) - max(lo_a, start)
        acc = 1.0 - 0.5 ** (n / (1.0 + total_rate * max(eff_a, 0.0)))
        # variety: distinct types in the window
        iv0 = np.searchsorted(a_t, lo_v, side="left")
        iv1 = min(np.searchsorted(a_t, hi_v, side="right") - 1, last)
        while v_hi < iv1:
            v_hi += 1
            counts[a_type[v_hi]] = counts.get(a_type[v_hi], 0) + 1
        while v_lo < iv0:
            c = counts[a_type[v_lo]] - 1
            if c:
                counts[a_type[v_lo]] = c
            else:
                del counts[a_type[v_lo]]
            v_lo += 1
        distinct = len(counts)
        eff_v = max(min(hi_v, end) - max(lo_v, start), 0.0)
        key = round(eff_v, 3)
        if key not in sum_all:
            sum_all[key] = expected_variety(type_rates, eff_v)
        total_p, probs = sum_all[key]
        exp_add = total_p - probs.get(a_type[j], 0.0)
        var = 1.0 - 0.5 ** (distinct / (1.0 + exp_add))
        combined = w["level"] * a_lv[j] + w["accumulation"] * acc + w["variety"] * var
        r = a_row[j]
        out[r] = max(out[r], combined)
    return out


def delay_s(name, cfg):
    """Return the decision delay of a detector: half the variety window for rba_centered, else 0."""
    return cfg["variety_window_s"] / 2 if name == "rba_centered" else 0.0


# SIGMA HITS ------

def sigma_inputs(ds, dcfg):
    """Return ({rule id: [row positions]}, {rule id: level}) for a dataset's processes, cached under DATA_DIR.

    Matching does not depend on training or seeds, so one run per process set and rule configuration is enough.
    """
    import gzip
    import hashlib
    import json

    from device_research import evidence as ev
    from device_research.settings import data_dir

    key = hashlib.sha256(json.dumps([ds.name, len(ds.procs), [str(x) for x in ds.procs.index[:: max(1, len(ds.procs) // 997)]],
                                     dcfg["layer1_sigma"]["rules"]], default=str).encode()).hexdigest()[:16]
    path = data_dir() / "derived" / f"sigma_hits_{ds.name}_{key}.json.gz"
    if path.exists():
        with gzip.open(path, "rt", encoding="utf-8") as f:
            saved = json.load(f)
        return {k: v for k, v in saved["hits"].items()}, saved["levels"]
    rules, hits = ev.sigma_hits(ds.procs, dcfg)
    pos = {k: i for i, k in enumerate(ds.procs.index)}
    out = {rid: [pos[k] for k in keys] for rid, keys in hits.items()}
    levels = {r["id"]: r["level"] for r in rules if not r["skipped"]}
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wt", encoding="utf-8") as f:
        json.dump({"hits": out, "levels": levels}, f)
    return out, levels

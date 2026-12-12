"""Eviction of streaming lineage state: derive the two limits from the train days, then check streaming = batch.

A streaming device keeps a lineage state per scored process. Two limits bound it (config/device.yaml,
lineage.online):
  exit_grace_s: an exited process's state is kept this long after its exit (EID 5), because both datasets log
                children whose parent already exited (the parent link names an exited process). Derived here as
                the longest delay between a parent's exit and a child's logged start on the train days, rounded
                up to the hour.
  stale_after_days: a state untouched (not created, not inherited by a child) for this long is dropped, for
                processes that never log an exit. The train-day value (longest gap between a parent's last touch
                and its next child's start, rounded up to whole days) is reported, but the train windows are 2-4
                days long, so it cannot see longer gaps; config uses one week instead, longer than any evaluation
                stream. Both settings are checked below.
Only links that survive the OS-root cut count (roots keep no state).

Then two checks:
  1. Streaming (score.device.online.Lineage with both limits) against the batch lineage scores the experiments
     use, per evaluation stream, both datasets, path and sources, both root sets, every seed.
  2. On each capture's full continuous stream (no restart per day, as a device runs), streaming with the limits
     against streaming that never forgets; counts how often each limit fires and whether a dropped state was
     needed later.

    python -m device_research.experiments.lineage_eviction derive    # print the train-day limits
    python -m device_research.experiments.lineage_eviction           # run both checks and write the results
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json
import math
import sys

import numpy as np
import pandas as pd

from device_research import evidence as ev
from device_research import hybrid as hy
from device_research.settings import REPO_ROOT
from score.device import config, online
from score.device.lineage import ZERO_GUID, norm_guid


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "lineage_eviction.json"
MD_FILE = RESULTS_DIR / "lineage_eviction.md"
VARIANTS = ["path", "sources"]


# STREAMS ------

def capture_events(ds):
    """Return {capture: list of event tuples} with EID 1 and 5 in time order; creations carry their procs row."""
    pos = {k: i for i, k in enumerate(ds.procs.index)}
    sub = ds.events[ds.events["event_id"].isin([1, 5])].sort_values(["capture_id", "t", "record_id"],
                                                                      kind="stable")
    out = {}
    for c, g in sub.groupby("capture_id", sort=False):
        rows = []
        for idx, eid, t, guid, pguid, pid, ppid, img in zip(
                g.index, g["event_id"], g["t"], g["process_guid"], g["parent_process_guid"], g["pid"],
                g["parent_pid"], g["image"]):
            row = pos.get(idx, -1) if eid == 1 else -1
            rows.append((int(eid), float(t), row, guid, pguid, None if pd.isna(pid) else int(pid),
                         None if pd.isna(ppid) else int(ppid), img))
        out[c] = rows
    return out


def replay_links(rows):
    """Mirror resolve_parents on one stream; return (parent row per creation, exit time per row, ended row per
    event: the process an EID 5 ends, or -1)."""
    by_guid, live, parent, exit_t = {}, {}, {}, {}
    ended = [-1] * len(rows)
    for n, (eid, t, row, guid, pguid, pid, ppid, _) in enumerate(rows):
        g = norm_guid(guid)
        if eid == 5:
            hit = by_guid.get(g) if g and g != ZERO_GUID else live.get(pid)
            if pid in live and (g is None or g == ZERO_GUID or by_guid.get(g) == live[pid]):
                del live[pid]
            if hit is not None:
                ended[n] = hit
                exit_t.setdefault(hit, t)
            continue
        pg = norm_guid(pguid)
        if pg and pg != ZERO_GUID and pg in by_guid:
            parent[row] = by_guid[pg]
        elif (pg is None or pg == ZERO_GUID) and ppid in live:
            parent[row] = live[ppid]
        if g and g != ZERO_GUID:
            by_guid[g] = row
        live[pid] = row
    return parent, exit_t, ended


# DERIVE ------

def train_limits(ds, roots):
    """Return the longest exit-to-child delay and last-touch-to-child gap (s) over train-day children."""
    images = [str(x).lower() for x in ds.procs["image"]]
    names = [x.replace("\\", "/").rsplit("/", 1)[-1] for x in images]
    roots = {r.lower() for r in roots}
    t = ds.procs["t"].to_numpy()
    train = ds.procs["split"].to_numpy() == "train"
    late, gap, n_links = [], [], 0
    for rows in capture_events(ds).values():
        parent, exit_t, _ = replay_links(rows)
        touch = {}
        for eid, tc, row, *_ in rows:
            if eid != 1 or row < 0:
                continue
            p = parent.get(row, -1)
            if p >= 0 and names[p] not in roots and names[row] not in roots:
                if train[row]:
                    n_links += 1
                    if p in exit_t and exit_t[p] <= tc:
                        late.append(tc - exit_t[p])
                    gap.append(tc - touch.get(p, t[p]))
                touch[p] = tc
            touch[row] = tc
    return {"train_links": n_links, "late_children": len(late),
            "max_exit_to_child_s": float(max(late)) if late else 0.0,
            "max_touch_gap_s": float(max(gap)) if gap else 0.0}


def derive(dsets, dcfg):
    """Return per-dataset train-day numbers and the limits they give (max over datasets, rounded up)."""
    per = {name: train_limits(ds, dcfg["lineage"]["os_roots"]) for name, ds in dsets.items()}
    grace = max(x["max_exit_to_child_s"] for x in per.values())
    gap = max(x["max_touch_gap_s"] for x in per.values())
    return {"datasets": per, "exit_grace_s": int(math.ceil(grace / 3600) * 3600),
            "stale_after_days": int(max(1, math.ceil(gap / 86400)))}


# CHECKS ------

def feed(acc, rows, seen=None):
    """Run one stream through a streaming lineage; return {procs row: score}."""
    out = {}
    for eid, t, row, guid, pguid, pid, ppid, img in rows:
        if eid == 5:
            acc.terminate(guid, t, pid=pid)
        elif row >= 0 and (seen is None or row in seen):
            out[row] = acc.create(t, seen[row][0] if seen else 0.0, guid=guid, parent_guid=pguid, image=img,
                                  points=seen[row][1] if seen else None, pid=pid, parent_pid=ppid)
    return out


def check_batch(ds, dcfg, lim):
    """Streaming vs batch per evaluation stream; return mismatch counts per (variant, roots, seed)."""
    roots = {"os": dcfg["lineage"]["os_roots"], "rule": ds.rule_roots}
    raw = hy.raw_parents(ds)
    every = np.ones(len(ds.procs), bool)
    grp = hy.groups(ds, every, cross=False)
    stream = ds.procs["lodo_stream"].to_numpy()
    # each EID 5 goes to the evaluation stream of the process it ends (exits of unknown processes change nothing)
    by_stream = {}
    for rows in capture_events(ds).values():
        _, _, ended = replay_links(rows)
        for r, e in zip(rows, ended):
            if r[0] == 1 and r[2] >= 0:
                by_stream.setdefault(stream[r[2]], []).append(r)
            elif r[0] == 5 and e >= 0:
                by_stream.setdefault(stream[e], []).append(r)
    out = {}
    ccfg = dcfg["calibrated"]
    for seed in dcfg["layer2_windows"]["seeds"]:
        pts = ds.seed_points(seed)
        full = ev.fuse_points(pts, "additive", ccfg["fusion"]["cap"])
        P = np.column_stack([pts[s] for s in ev.SOURCES])
        data = {i: (float(full[i]), tuple(P[i])) for i in range(len(full))}
        for rname, rl in roots.items():
            par = hy.local_parents(ds, raw, rl)
            for v in VARIANTS:
                batch = hy.lineage_scores((v, None), full, P, [par], grp)
                diff, worst = 0, 0.0
                for rows in by_stream.values():
                    got = feed(online.Lineage(v, rl, **lim), rows, data)
                    for row, s in got.items():
                        d = abs(s - batch[row])
                        if d > 1e-9:
                            diff += 1
                            worst = max(worst, d)
                out[f"{v}/{rname}/seed{seed}"] = {"processes": len(full), "differ": diff, "max_abs_diff": worst}
        print(f"  {ds.name} seed {seed} done", flush=True)
    return out


def check_continuous(ds, dcfg, lim):
    """Per capture, full stream: limits vs never forgetting (seed 1, os roots); count evictions and harm."""
    ccfg = dcfg["calibrated"]
    pts = ds.seed_points(1)
    full = ev.fuse_points(pts, "additive", ccfg["fusion"]["cap"])
    P = np.column_stack([pts[s] for s in ev.SOURCES])
    data = {i: (float(full[i]), tuple(P[i])) for i in range(len(full))}
    rl = dcfg["lineage"]["os_roots"]
    out = {}
    for v in VARIANTS:
        tot = {"captures": 0, "events": 0, "differ": 0, "grace_evictions": 0, "stale_evictions": 0,
               "peak_states_limited": 0, "peak_states_never": 0}
        for rows in capture_events(ds).values():
            lim_acc = online.Lineage(v, rl, **lim)
            never = online.Lineage(v, rl, exit_grace_s=math.inf, stale_after_days=math.inf)
            a, b = {}, {}
            pk_l = pk_n = 0
            for r in rows:
                a.update(feed(lim_acc, [r], data))
                b.update(feed(never, [r], data))
                pk_l, pk_n = max(pk_l, lim_acc.state_size()), max(pk_n, never.state_size())
            tot["captures"] += 1
            tot["events"] += len(rows)
            tot["differ"] += sum(1 for k in a if abs(a[k] - b[k]) > 1e-9)
            tot["grace_evictions"] += lim_acc.evicted["exit"]
            tot["stale_evictions"] += lim_acc.evicted["stale"]
            tot["peak_states_limited"] = max(tot["peak_states_limited"], pk_l)
            tot["peak_states_never"] = max(tot["peak_states_never"], pk_n)
        out[v] = tot
    return out


# MAIN ------

def main():
    """Derive the limits (or, with no argument, check them against the configured values) and write results."""
    dcfg = config.load()
    dsets = {"atlasv2": hy.load_atlasv2(), "optc": hy.load_optc()}
    lim_derived = derive(dsets, dcfg)
    print(json.dumps(lim_derived, indent=1), flush=True)
    if len(sys.argv) > 1 and sys.argv[1] == "derive":
        return
    ocfg = dcfg["lineage"]["online"]
    lim = {"exit_grace_s": ocfg["exit_grace_s"], "stale_after_days": ocfg["stale_after_days"]}
    assert lim["exit_grace_s"] == lim_derived["exit_grace_s"], f"config {lim} differs from the train days"
    train_stale = dict(lim, stale_after_days=lim_derived["stale_after_days"])
    report = {"limits": lim, "derivation": lim_derived, "batch": {}, "batch_train_stale": {}, "continuous": {}}
    for name, ds in dsets.items():
        report["batch"][name] = check_batch(ds, dcfg, lim)
        report["batch_train_stale"][name] = check_batch(ds, dcfg, train_stale)
        report["continuous"][name] = check_continuous(ds, dcfg, lim)
    JSON_FILE.write_text(json.dumps(report, indent=1), encoding="utf-8")
    lines = ["# Streaming lineage eviction", "",
             f"Limits (config/device.yaml, lineage.online): exit grace {lim['exit_grace_s']} s, derived on the "
             "train days only (ATLASv2 Jul 15-16, OpTC Sep 16-19) from links that survive the OS-root cut; stale "
             f"after {lim['stale_after_days']} days. The train days give a stale limit of "
             f"{lim_derived['stale_after_days']} days, but their windows are only 2-4 days long, so they cannot "
             "show longer gaps; that value changes some streaming scores on the OpTC test streams (second table), "
             "so config uses one week, longer than any evaluation stream. That choice was made after seeing the "
             "second table; it does not touch any detection result, which come from the batch scores.", "",
             "| Dataset | Train links | Children logged after the parent's exit | Longest exit-to-child (s) | "
             "Longest touch gap (s) |", "|---|---|---|---|---|"]
    for name, d in lim_derived["datasets"].items():
        lines.append(f"| {name} | {d['train_links']} | {d['late_children']} | {d['max_exit_to_child_s']:.0f} | "
                     f"{d['max_touch_gap_s']:.0f} |")
    for title, key in ((f"stale after {lim['stale_after_days']} days (config)", "batch"),
                       (f"stale after {lim_derived['stale_after_days']} days (train days, not used)",
                        "batch_train_stale")):
        lines += ["", f"## Streaming vs batch, per evaluation stream: {title}", "",
                  "Every process of every evaluation stream (as the experiments score them), five seeds.", "",
                  "| Dataset | Variant/roots | Processes x seeds | Differ | Max abs diff |", "|---|---|---|---|---|"]
        for name, res in report[key].items():
            keys = sorted({k.rsplit("/", 1)[0] for k in res})
            for k in keys:
                rows = [v for kk, v in res.items() if kk.startswith(k + "/")]
                lines.append(f"| {name} | {k} | {sum(r['processes'] for r in rows)} | "
                             f"{sum(r['differ'] for r in rows)} | {max(r['max_abs_diff'] for r in rows):.3g} |")
    lines += ["", "## Continuous streams: limits vs never forgetting", "",
              "Each capture's whole stream without daily restarts (as a device runs), seed 1, OS roots.", "",
              "| Dataset | Variant | Events | Scores that differ | Exit-grace evictions | Stale evictions | "
              "Peak states (limits) | Peak states (never forget) |", "|---|---|---|---|---|---|---|---|"]
    for name, res in report["continuous"].items():
        for v, x in res.items():
            lines.append(f"| {name} | {v} | {x['events']} | {x['differ']} | {x['grace_evictions']} | "
                         f"{x['stale_evictions']} | {x['peak_states_limited']} | {x['peak_states_never']} |")
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(MD_FILE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()

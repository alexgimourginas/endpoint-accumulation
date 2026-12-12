"""Cost of the accumulators on OpTC: per-event latency and state size over time, with the streaming versions.

Each OpTC host's full stream (config/research.yaml optc.hosts, Sep 16-25, process creations and terminations in
time order) is fed one event at a time to each streaming accumulator (score.device.online). Lineage runs with the
OS roots (path and sources) and with the OpTC rule roots (path, the variant selected on the 15-host set). Evidence per process (fused points,
seed 1) is precomputed: only the accumulator update is measured. Pass 1 times every update with perf_counter_ns;
pass 2 runs under tracemalloc and samples state size and traced memory. Pure Python 3.11, single thread, this
machine; absolute numbers are for this setup, the comparison between accumulators is the point.
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json
import sys
import time
import tracemalloc

import matplotlib
import numpy as np
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from device_research import evidence as ev  # noqa: E402
from device_research import hybrid as hy  # noqa: E402
from device_research.settings import REPO_ROOT  # noqa: E402
from score.device import config, online  # noqa: E402


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
FIG_DIR = RESULTS_DIR / "figures"
JSON_FILE = RESULTS_DIR / "cost.json"
MD_FILE = RESULTS_DIR / "cost.md"
SAMPLE_EVERY = 2000


def state_bytes(acc):
    """Return the bytes held by an accumulator's state: its container plus every key and value in it."""
    if isinstance(acc, online.Lineage):
        # lineage states plus the bookkeeping that bounds them: touch order, exit times and the live pid table
        held = (acc.state, acc.touched, acc.exited, acc.live)
        return sum(sys.getsizeof(d) + sum(sys.getsizeof(k) + sys.getsizeof(v) for k, v in d.items()) for d in held)
    if isinstance(acc, (online.FixedWindow, online.V1Chain)):
        held = acc.events if isinstance(acc, online.FixedWindow) else acc.active
        return sys.getsizeof(held) + sum(sys.getsizeof(x) + sum(sys.getsizeof(y) for y in x) for x in held)
    return sys.getsizeof(getattr(acc, "s", 0.0))


def make(name, k, roots, cap, lim):
    """Return a fresh streaming accumulator; roots: {"os": ..., "rule": ...}; lim: the lineage state limits."""
    return {"event-only": lambda: online.EventOnly(), "v1 chain": lambda: online.V1Chain(cap),
            "fixed 1 h": lambda: online.FixedWindow(3600), "CUSUM": lambda: online.Cusum(k),
            "lineage path": lambda: online.Lineage("path", roots["os"], **lim),
            "lineage sources": lambda: online.Lineage("sources", roots["os"], **lim),
            "lineage path, rule roots": lambda: online.Lineage("path", roots["rule"], **lim)}[name]()


NAMES = ["event-only", "v1 chain", "fixed 1 h", "CUSUM", "lineage path", "lineage sources",
         "lineage path, rule roots"]


# STREAMS ------

def host_streams(ds, full, P):
    """Return {host: list of event tuples} for creations (with evidence) and terminations, time-ordered."""
    ev_all = ds.events[ds.events["event_id"].isin([1, 5])].sort_values(["host", "t", "record_id"], kind="stable")
    pos = {k: i for i, k in enumerate(ds.procs.index)}
    out = {}
    for h, g in ev_all.groupby("host"):
        rows = []
        for idx, eid, t, guid, pguid, img, pid, ppid in zip(g.index, g["event_id"], g["t"], g["process_guid"],
                                                            g["parent_process_guid"], g["image"], g["pid"],
                                                            g["parent_pid"]):
            pid = None if pd.isna(pid) else int(pid)
            if eid == 1:
                i = pos[idx]
                rows.append((1, t, float(full[i]), tuple(P[i]), guid, pguid, img, pid,
                             None if pd.isna(ppid) else int(ppid)))
            else:
                rows.append((5, t, 0.0, None, guid, None, None, pid, None))
        out[h] = rows
    return out


def run(acc, rows, timed):
    """Feed a stream; return per-event latencies (ns) or state samples."""
    lat, samples = [], []
    is_lin = isinstance(acc, online.Lineage)
    base = tracemalloc.get_traced_memory()[0] if not timed else 0
    for n, (eid, t, e, pts, guid, pguid, img, pid, ppid) in enumerate(rows):
        if eid == 5 and not is_lin:
            continue
        t0 = time.perf_counter_ns() if timed else 0
        if eid == 1:
            acc.create(t, e, guid=guid, parent_guid=pguid, image=img, points=pts, pid=pid, parent_pid=ppid)
        else:
            acc.terminate(guid, t, pid=pid)
        if timed:
            lat.append(time.perf_counter_ns() - t0)
        elif n % SAMPLE_EVERY == 0:
            samples.append((t, acc.state_size(), state_bytes(acc)))
    return lat, samples


# MAIN ------

def main():
    """Measure latency and memory per accumulator on every OpTC host and write results and a figure."""
    dcfg = config.load()
    ccfg = dcfg["calibrated"]
    ds = hy.load_optc()
    pts = ds.seed_points(1)
    full = ev.fuse_points(pts, "additive", ccfg["fusion"]["cap"])
    P = np.column_stack([pts[s] for s in ev.SOURCES])
    oof = np.isin(ds.procs["day"].to_numpy(), ds.days)
    k = max(ccfg["accumulators"]["cusum"]["k_min"], ccfg["accumulators"]["cusum"]["k_mult"] * float(full[oof].mean()))
    roots = {"os": dcfg["lineage"]["os_roots"], "rule": ds.rule_roots}
    lim = dcfg["lineage"]["online"]
    streams = host_streams(ds, full, P)
    report = {"python": "3.11", "hosts": {}, "summary": {}}
    all_lat = {n: [] for n in NAMES}
    traces = {}
    for h, rows in streams.items():
        hr = {"events": len(rows), "creations": sum(r[0] == 1 for r in rows)}
        for n in NAMES:
            lat, _ = run(make(n, k, roots, ccfg["fusion"]["cap"], lim), rows, timed=True)
            all_lat[n] += lat
            tracemalloc.start()
            acc = make(n, k, roots, ccfg["fusion"]["cap"], lim)
            _, samples = run(acc, rows, timed=False)
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            lat = np.array(lat)
            hr[n] = {"p50_us": float(np.percentile(lat, 50) / 1e3), "p99_us": float(np.percentile(lat, 99) / 1e3),
                     "max_us": float(lat.max() / 1e3), "mean_us": float(lat.mean() / 1e3),
                     "peak_state_items": int(max(s[1] for s in samples)),
                     "final_state_items": int(acc.state_size()),
                     "peak_traced_kb": float(peak / 1024),
                     "max_sampled_kb": float(max(x[2] for x in samples) / 1024)}
            if isinstance(acc, online.Lineage):
                hr[n].update(evicted_exit=acc.evicted["exit"], evicted_stale=acc.evicted["stale"],
                             live_pids_at_end=len(acc.live))
            traces[(h, n)] = samples
        report["hosts"][h] = hr
        print(f"{h} done", flush=True)
    for n in NAMES:
        lat = np.array(all_lat[n])
        report["summary"][n] = {"events": int(len(lat)), "p50_us": float(np.percentile(lat, 50) / 1e3),
                                "p99_us": float(np.percentile(lat, 99) / 1e3),
                                "p999_us": float(np.percentile(lat, 99.9) / 1e3), "max_us": float(lat.max() / 1e3),
                                "peak_state_items": max(report["hosts"][h][n]["peak_state_items"] for h in streams),
                                "peak_traced_kb": max(report["hosts"][h][n]["peak_traced_kb"] for h in streams),
                                "max_sampled_kb": max(report["hosts"][h][n]["max_sampled_kb"] for h in streams)}
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    host = "sysclient0201"
    fig, axes = plt.subplots(1, 2, figsize=(10, 3.6))
    t0 = min(s[0] for s in traces[(host, NAMES[0])]) if traces[(host, NAMES[0])] else 0
    for n in NAMES:
        s = np.array(traces[(host, n)])
        if len(s):
            axes[0].plot((s[:, 0] - t0) / 86400, s[:, 1], label=n)
            axes[1].plot((s[:, 0] - t0) / 86400, s[:, 2] / 1024, label=n)
    axes[0].set_ylabel("state items")
    axes[1].set_ylabel("state size (KB)")
    for ax in axes:
        ax.set_xlabel(f"days ({host})")
    axes[0].legend(fontsize=7)
    fig.suptitle("Accumulator state over time on OpTC")
    fig.tight_layout()
    fig.savefig(FIG_DIR / "cost_state_over_time.png", dpi=150)
    plt.close(fig)
    JSON_FILE.write_text(json.dumps(report, indent=1), encoding="utf-8")
    lines = ["# Cost of the accumulators on OpTC", "",
             f"Streaming versions (score.device.online) on the {len(streams)} hosts' full streams (Sep 16-25, "
             f"{sum(len(r) for r in streams.values())} process creations and terminations). Lineage path and "
             "sources use the OS roots; `lineage path, rule roots` is the variant selected on OpTC (path/rule). "
             "Only the accumulator "
             "update is measured; evidence is precomputed. Pure Python 3.11, single thread, one laptop/desktop; "
             "compare accumulators, not absolute numbers. Lineage handles terminations and stores only non-zero, "
             "non-root lineage states, bounded by the config limits (lineage.online): an exited process's state is "
             f"kept {lim['exit_grace_s']} s after its exit and a state untouched for {lim['stale_after_days']} days "
             "is dropped (device_research/results/lineage_eviction.md); the others ignore terminations. State KB: the "
             "largest size of the accumulator's own state (container, keys and values; sys.getsizeof; for lineage "
             f"also the touch order, exit times and live pid table), sampled every "
             f"{SAMPLE_EVERY} events. Peak KB: tracemalloc's peak during the run, which also counts lazy imports "
             "and temporaries and varies between runs; treat it as an upper bound. Figure: "
             "figures/cost_state_over_time.png.", "",
             "| Accumulator | Updates | p50 us | p99 us | p99.9 us | max us | Peak state items (host) | "
             "State KB (host) | Peak KB (host) |", "|---|---|---|---|---|---|---|---|---|"]
    for n, s in report["summary"].items():
        lines.append(f"| {n} | {s['events']} | {s['p50_us']:.2f} | {s['p99_us']:.2f} | {s['p999_us']:.2f} | "
                     f"{s['max_us']:.0f} | {s['peak_state_items']} | {s['max_sampled_kb']:.0f} | "
                     f"{s['peak_traced_kb']:.0f} |")
    lines += ["", "## Per host", "", "Evictions (lineage only): states dropped after the exit grace / as stale.", "",
              "| Host | Accumulator | p50 us | p99 us | Peak items | Items at end | State KB | Evictions exit/stale |",
              "|---|---|---|---|---|---|---|---|"]
    for h, hr in report["hosts"].items():
        for n in NAMES:
            x = hr[n]
            evicted = f"{x['evicted_exit']}/{x['evicted_stale']}" if "evicted_exit" in x else "-"
            lines.append(f"| {h} | {n} | {x['p50_us']:.2f} | {x['p99_us']:.2f} | {x['peak_state_items']} | "
                         f"{x['final_state_items']} | {x['max_sampled_kb']:.0f} | {evicted} |")
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(MD_FILE.read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()

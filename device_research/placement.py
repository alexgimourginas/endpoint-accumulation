"""Puts attack evidence back on a timeline: steps, fixed gaps, time-of-day anchors, host spread, benign tiling."""

import numpy as np
import pandas as pd


# SETTINGS ------

HOSTS = ["h1", "h2"]


# ATTACK STEPS ------

def attack_steps(procs, capture, merge_s):
    """Return the capture's observable attack process positions, time-ordered and grouped into bursts."""
    m = (procs["capture_id"].to_numpy() == capture) & (procs["label"].to_numpy() == "attack")
    idx = np.flatnonzero(m)
    t = procs["t"].to_numpy()
    idx = idx[np.argsort(t[idx], kind="stable")]
    cuts = np.flatnonzero(np.diff(t[idx]) > merge_s) + 1
    return np.split(idx, cuts)


def place_steps(step_times, anchor, gap):
    """Return new times per step: offsets inside a step kept, `gap` s from one step's end to the next start.

    gap None keeps every step at its original offset from the first one.
    """
    first = step_times[0][0]
    if gap is None:
        return [anchor + (st - first) for st in step_times]
    out, start = [], anchor
    for st in step_times:
        out.append(start + (st - st[0]))
        start = out[-1][-1] + gap
    return out


def place_time(t0, step_times, placed):
    """Map an original time (the first malicious action) onto the placed timeline.

    Inside a step it keeps its offset from that step's start. In a gap it keeps its lead before the next
    step, cut to the new gap. Before the first step it keeps its lead; after the last, its offset from it.
    """
    starts = np.array([st[0] for st in step_times])
    j = int(np.searchsorted(starts, t0, side="right")) - 1
    if j < 0:
        return placed[0][0] - (starts[0] - t0)
    if t0 <= step_times[j][-1] or j == len(step_times) - 1:
        return placed[j][0] + (t0 - starts[j])
    lead = starts[j + 1] - t0
    room = placed[j + 1][0] - placed[j][-1]
    return placed[j + 1][0] - min(lead, room)


def anchor_time(first_t, anchor_date):
    """Return the anchor date at the original UTC time of day of first_t, in epoch seconds."""
    day = pd.Timestamp(anchor_date, tz="UTC").timestamp()
    return day + first_t % 86400


def assign_hosts(n_steps, home, spread):
    """Return the host of each step: all on home, or alternating home and the other host."""
    if spread == "single":
        return [home] * n_steps
    other = [h for h in HOSTS if h != home][0]
    return [home if i % 2 == 0 else other for i in range(n_steps)]


# BACKGROUND ------

def background(procs, host):
    """Return the time-ordered positions of one host's benign test stream."""
    m = (procs["part"].to_numpy() == "test_background") & (procs["host"].to_numpy() == host)
    idx = np.flatnonzero(m)
    return idx[np.argsort(procs["t"].to_numpy()[idx], kind="stable")]


def tiled(t_bg, e_bg, until, period, parent=None):
    """Return the benign stream repeated every `period` s until it reaches `until`, cut there.

    With `parent` (local parent positions, -1 for none), also return the parents of the tiled stream: each copy
    keeps its own links, shifted to its offset.
    """
    ts, es, ps, k, offset = [], [], [], 0, 0
    while True:
        tk = t_bg + k * period
        keep = tk <= until
        ts.append(tk[keep])
        es.append(e_bg[keep])
        if parent is not None:
            pk = parent[keep]
            ps.append(np.where(pk >= 0, pk + offset, -1))
        offset += int(keep.sum())
        if tk[-1] >= until:
            break
        k += 1
    if parent is None:
        return np.concatenate(ts), np.concatenate(es)
    return np.concatenate(ts), np.concatenate(es), np.concatenate(ps)

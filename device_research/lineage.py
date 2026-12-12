"""Builds process lineage for the ATLASv2 process frame, per stream, and profiles candidate lineage roots."""

import numpy as np
import pandas as pd

from score.device import lineage
from score.device.features import basename


# LINKS ------

def stream_links(events, procs, stream_col="lodo_stream"):
    """Return (parent position in procs or -1, link method) per process, resolved within each stream.

    `events` holds every event (EID 1 and EID 5 are used) with the same index as `procs` for process creations.
    Links never cross streams, so accumulators that use them restart on each stream like the others.
    """
    pos = pd.Series(np.arange(len(procs)), index=procs.index)
    parent = np.full(len(procs), -1, dtype=int)
    method = np.array(["none"] * len(procs), dtype=object)
    sub = events[events["event_id"].isin([1, 5])].sort_values([stream_col, "t", "record_id"], kind="stable")
    for _, g in sub.groupby(stream_col, sort=False):
        pids = [int(x) if pd.notna(x) else None for x in g["pid"]]
        ppids = [int(x) if pd.notna(x) else None for x in g["parent_pid"]]
        par, meth = lineage.resolve_parents(g["event_id"].to_numpy(), g["process_guid"].to_numpy(),
                                            g["parent_process_guid"].to_numpy(), pids, ppids)
        rows = g.index.to_numpy()
        is_create = g["event_id"].to_numpy() == 1
        for i in np.flatnonzero(is_create):
            if rows[i] not in pos.index:
                continue
            me = pos[rows[i]]
            method[me] = meth[i]
            if par[i] >= 0 and rows[par[i]] in pos.index:
                parent[me] = pos[rows[par[i]]]
    return parent, method


def lineage_parents(events, procs, roots):
    """Return (parents for accumulation, raw parents, link methods) per process.

    Links are resolved over the whole capture (a parent started on an earlier benign day is still found), then
    dropped where the parent sits in another evaluation stream (host-day or test stream), whose evidence the
    accumulator never sees, and where inheritance stops at a lineage root.
    """
    parent, method = stream_links(events, procs, "capture_id")
    stream = procs["lodo_stream"].to_numpy()
    same = np.array([p >= 0 and stream[p] == stream[i] for i, p in enumerate(parent)])
    local = np.where(same, parent, -1)
    return lineage.cut_at_roots(local, procs["image"].to_numpy(), roots), parent, method


# ROOT PROFILE ------

def descendants(parent):
    """Return the number of transitive descendants of each process."""
    count = np.zeros(len(parent), dtype=int)
    # children come after parents in time order, so a reverse pass adds each subtree once
    for i in range(len(parent) - 1, -1, -1):
        p = parent[i]
        if 0 <= p < i:
            count[p] += 1 + count[i]
    return count


def root_profile(procs, parent, mask):
    """Return per image, over the masked processes: count, children, distinct child images, and the share of
    masked processes with at least one ancestor of that image."""
    names = procs["image"].map(lambda i: basename(i).lower() if isinstance(i, str) else "").to_numpy()
    idx = np.flatnonzero(mask)
    desc = descendants(parent)
    total = len(idx)
    # images among each process's ancestors, so nested same-image chains count a descendant once
    ancestors = [frozenset()] * len(parent)
    for i, p in enumerate(parent):
        if 0 <= p < i:
            ancestors[i] = ancestors[p] | {names[p]}
    below = {}
    for i in idx:
        for a in ancestors[i]:
            below[a] = below.get(a, 0) + 1
    rows = {}
    for i in idx:
        r = rows.setdefault(names[i], {"processes": 0, "children": 0, "child_images": set(), "descendants": 0,
                                       "max_descendants": 0, "has_parent": 0})
        r["processes"] += 1
        r["descendants"] += desc[i]
        r["max_descendants"] = max(r["max_descendants"], int(desc[i]))
        r["has_parent"] += int(parent[i] >= 0)
    for i in idx:
        p = parent[i]
        if p >= 0 and mask[p]:
            rows[names[p]]["children"] += 1
            rows[names[p]]["child_images"].add(names[i])
    out = []
    for name, r in rows.items():
        out.append({"image": name, "processes": r["processes"], "children": r["children"],
                    "distinct_child_images": len(r["child_images"]),
                    "descendant_share": below.get(name, 0) / total if total else 0.0,
                    "max_descendants": r["max_descendants"], "with_parent_share": r["has_parent"] / r["processes"]})
    return sorted(out, key=lambda r: -r["descendant_share"])

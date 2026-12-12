"""Process lineage from Sysmon ProcessGuid / ParentProcessGuid and accumulation of evidence along it, with no time decay.

A process inherits the accumulated risk of its parent unless the parent is a lineage root (a session or service
host such as explorer.exe or services.exe), so long-lived benign trees do not pool everything below them.
"""

import numpy as np

from score.device.features import basename


# GRAPH ------

def norm_guid(guid):
    """Lowercase a Sysmon GUID and drop braces, or None."""
    if guid is None or (isinstance(guid, float) and np.isnan(guid)):
        return None
    g = str(guid).strip().strip("{}").lower()
    return g or None


ZERO_GUID = "00000000-0000-0000-0000-000000000000"


def resolve_parents(event_ids, guids, parent_guids, pids, parent_pids):
    """Return (parent row, method) per row of one time-ordered stream of Sysmon EID 1 and EID 5 events.

    The parent is the creating row of the ProcessGuid named in ParentProcessGuid when Sysmon recorded it. When
    Sysmon logged the zero GUID (it could not resolve the parent), the parent is the live process with that
    ParentProcessId: created earlier in the stream and not yet terminated (EID 5), which rules out reused pids.
    method is "guid", "pid" or "none"; rows that are not EID 1 get -1 and "".
    """
    by_guid, live = {}, {}
    parent = np.full(len(event_ids), -1, dtype=int)
    method = np.array([""] * len(event_ids), dtype=object)
    for i, (eid, g, pg, pid, ppid) in enumerate(zip(event_ids, guids, parent_guids, pids, parent_pids)):
        g = norm_guid(g)
        if eid == 5:
            if pid in live and (g is None or g == ZERO_GUID or by_guid.get(g) == live[pid]):
                del live[pid]
            continue
        if eid != 1:
            continue
        pg = norm_guid(pg)
        if pg and pg != ZERO_GUID and pg in by_guid:
            parent[i], method[i] = by_guid[pg], "guid"
        elif (pg is None or pg == ZERO_GUID) and ppid in live:
            parent[i], method[i] = live[ppid], "pid"
        else:
            method[i] = "none"
        if g and g != ZERO_GUID:
            by_guid[g] = i
        live[pid] = i
    return parent, method


def cut_at_roots(parent, images, roots):
    """Return parent links with -1 where the parent or the process itself is a lineage root."""
    roots = {r.lower() for r in roots}
    names = [basename(i).lower() if isinstance(i, str) else "" for i in images]
    out = np.array(parent, dtype=int).copy()
    for i, p in enumerate(out):
        if p >= 0 and (names[p] in roots or names[i] in roots):
            out[i] = -1
    return out


def components(parent):
    """Return the lineage component (topmost ancestor position) of each process."""
    comp = np.arange(len(parent))
    for i, p in enumerate(parent):
        if 0 <= p < i:
            comp[i] = comp[p]
    return comp


# ACCUMULATORS ------

def path_sum(evidence, parent):
    """Lineage risk: the process's own evidence plus its ancestors' accumulated risk, no decay."""
    e = np.asarray(evidence, dtype=float)
    out = np.zeros(len(e))
    for i, p in enumerate(parent):
        out[i] = e[i] + (out[p] if 0 <= p < i else 0.0)
    return out


def tree_sum(evidence, parent):
    """Lineage tree risk: evidence of every process created so far in the same component, siblings included."""
    e = np.asarray(evidence, dtype=float)
    comp = components(parent)
    totals = {}
    out = np.zeros(len(e))
    for i, c in enumerate(comp):
        totals[c] = totals.get(c, 0.0) + e[i]
        out[i] = totals[c]
    return out


# VARIANTS ------

def variant_scores(variant, evidence, points, parents, m=None):
    """Return lineage scores per process for one variant, with no time decay.

    evidence: fused evidence per process; points: (processes x sources) calibrated points; parents: a list of
    parent arrays (local, cross-host, ...), each holding an earlier position or -1.
    path: own evidence + the best parent's score. top_m: the m highest process scores on the best parent's ancestor
    path plus the process's own. sources: per source, the highest points on any parent's ancestor path or the
    process itself, summed over sources. The best parent is the one with the highest score.
    """
    e = np.asarray(evidence, dtype=float)
    n = len(e)
    out = np.zeros(n)
    if variant == "sources":
        state = np.array(points, dtype=float, copy=True)
        for i in range(n):
            for par in parents:
                p = par[i]
                if 0 <= p < i:
                    np.maximum(state[i], state[p], out=state[i])
        return state.sum(axis=1)
    tops = [None] * n if variant == "top_m" else None
    for i in range(n):
        best = -1
        for par in parents:
            p = par[i]
            if 0 <= p < i and (best < 0 or out[p] > out[best]):
                best = p
        if variant == "path":
            out[i] = e[i] + (out[best] if best >= 0 else 0.0)
        elif variant == "top_m":
            merged = sorted((tops[best] if best >= 0 else []) + [e[i]], reverse=True)[:m]
            tops[i] = merged
            out[i] = sum(merged)
        else:
            raise ValueError(f"unknown lineage variant {variant}")
    return out

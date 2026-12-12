"""Streaming (one event at a time) versions of the accumulators, as a device would run them.

Each class takes process creations in time order (and, for lineage, terminations) and returns the score of
each creation. They reproduce the batch functions in accumulators.py, chain.py and lineage.py, which the tests
check; the state each keeps is what an endpoint agent would hold in memory.
"""

import math
from collections import OrderedDict, deque

from score.device.features import basename
from score.device.lineage import ZERO_GUID, norm_guid
from score.device.v1.endpoint_model import C_MAX, CHAIN_CAP, DECAY_RATE, WINDOW_SECONDS


# STATELESS AND SCALAR ------

class EventOnly:
    """Score = the event's own evidence; no state."""

    def create(self, t, evidence, **_):
        """Return the event's score."""
        return evidence

    def state_size(self):
        """Return the number of stored items."""
        return 0


class Cusum:
    """S = max(0, S + e - k); one float of state."""

    def __init__(self, k):
        """Start at zero with drift k."""
        self.k, self.s = k, 0.0

    def create(self, t, evidence, **_):
        """Update and return S."""
        self.s = max(0.0, self.s + evidence - self.k)
        return self.s

    def state_size(self):
        """Return the number of stored items."""
        return 1


# WINDOWED ------

class FixedWindow:
    """Sum of evidence over (t - window, t]; keeps the events inside the window."""

    def __init__(self, window_s):
        """Start empty."""
        self.window, self.events, self.total = window_s, deque(), 0.0

    def create(self, t, evidence, **_):
        """Add the event (only if it has evidence: zeros do not change the sum), drop old ones, return the sum."""
        if evidence > 0:
            self.events.append((t, evidence))
            self.total += evidence
        while self.events and self.events[0][0] <= t - self.window:
            self.total -= self.events.popleft()[1]
        return self.total

    def state_size(self):
        """Return the number of stored items."""
        return len(self.events)


class V1Chain:
    """v1: own evidence plus decayed evidence of earlier events with points inside the v1 window, capped."""

    def __init__(self, cap):
        """Start empty."""
        self.cap, self.active = cap, deque()

    def create(self, t, evidence, **_):
        """Return min(e + chain points, cap); earlier same-time events do not count, as in v1."""
        while self.active and t - self.active[0][0] > WINDOW_SECONDS:
            self.active.popleft()
        intensity = sum(s * math.exp(-DECAY_RATE * (t - ts)) for ts, s in self.active if t - ts > 0)
        chain = min(min(intensity / C_MAX, 1.0) * CHAIN_CAP, CHAIN_CAP)
        if evidence > 0:
            self.active.append((t, evidence))
        return min(evidence + chain, self.cap)

    def state_size(self):
        """Return the number of stored items."""
        return len(self.active)


# LINEAGE ------

class Lineage:
    """Lineage score keyed by process GUID, with parents linked as in lineage.resolve_parents.

    path: score = evidence + parent's score. sources: per-source maxima along the path, summed.
    Inheritance stops at root images: a root keeps no state and a root's own score starts from zero. Processes
    with a zero score keep no state either (they would pass nothing on).
    Logs name parents that already exited (OpTC: up to 34 h later), so an exited process's state is kept for
    exit_grace_s after its exit; a state nothing has touched (created or inherited by a child) for
    stale_after_days is dropped, for processes that never log an exit. Both limits come from config
    (lineage.online). `live` maps each live pid to its process key, for parents logged with the zero GUID.
    """

    def __init__(self, variant, roots, exit_grace_s=math.inf, stale_after_days=math.inf):
        """Start with no tracked processes."""
        self.variant = variant
        self.roots = {r.lower() for r in roots}
        self.grace = exit_grace_s
        self.stale = stale_after_days * 86400
        # key -> state, oldest touch first; key -> exit time, oldest exit first; pid -> key of live process
        self.state, self.touched, self.exited, self.live = {}, OrderedDict(), OrderedDict(), {}
        self.evicted = {"exit": 0, "stale": 0}

    def evict(self, t):
        """Drop states whose grace after exit ran out, then states untouched for longer than the stale limit."""
        while self.exited:
            key, te = next(iter(self.exited.items()))
            if t - te <= self.grace:
                break
            self.exited.popitem(last=False)
            if self.state.pop(key, None) is not None:
                self.touched.pop(key, None)
                self.evicted["exit"] += 1
        while self.touched:
            key, tt = next(iter(self.touched.items()))
            if t - tt <= self.stale:
                break
            self.touched.popitem(last=False)
            self.state.pop(key, None)
            self.exited.pop(key, None)
            self.evicted["stale"] += 1

    def touch(self, key, t):
        """Mark a stored state as used now."""
        self.touched[key] = t
        self.touched.move_to_end(key)

    def create(self, t, evidence, guid=None, parent_guid=None, image=None, points=None, pid=None, parent_pid=None,
               **_):
        """Score a new process from its parent's state and store its own state."""
        self.evict(t)
        g, pg = norm_guid(guid), norm_guid(parent_guid)
        key = g if g and g != ZERO_GUID else ("pid", pid, t)
        parent_key = pg if pg and pg != ZERO_GUID else self.live.get(parent_pid)
        name = basename(image).lower() if image else ""
        is_root = name in self.roots
        parent = None if is_root else self.state.get(parent_key)
        if parent is not None:
            self.touch(parent_key, t)
        if self.variant == "path":
            score = evidence + (parent if parent is not None else 0.0)
            mine = score
        else:
            mine = tuple(points) if parent is None else tuple(max(a, b) for a, b in zip(points, parent))
            score = sum(mine)
        if pid is not None:
            self.live[pid] = key
        # a reused GUID now names this process, so an older state under it must not be inherited
        self.exited.pop(key, None)
        if score > 0 and not is_root:
            self.state[key] = mine
            self.touch(key, t)
        elif self.state.pop(key, None) is not None:
            self.touched.pop(key, None)
        return score

    def terminate(self, guid, t, pid=None):
        """Start the exit grace of a process that exited; free its pid."""
        g = norm_guid(guid)
        key = g if g and g != ZERO_GUID else self.live.get(pid)
        if pid in self.live and (g is None or g == ZERO_GUID or self.live[pid] == g):
            del self.live[pid]
        if key in self.state and key not in self.exited:
            self.exited[key] = t
        self.evict(t)

    def state_size(self):
        """Return the number of stored lineage states."""
        return len(self.state)

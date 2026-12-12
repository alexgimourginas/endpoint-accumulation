"""Alert episodes and alert-budget thresholds set on benign calibrate streams."""

import numpy as np


# EPISODES ------

def alert_times(times_s, scores, threshold):
    """Return the times of events at or above the threshold."""
    times_s, scores = np.asarray(times_s, dtype=float), np.asarray(scores, dtype=float)
    return times_s[scores >= threshold]


def episodes(times_s, dedup_s):
    """Count alerts after merging any that start within dedup_s of the last counted alert."""
    count, last = 0, None
    for t in sorted(times_s):
        if last is None or t - last >= dedup_s:
            count += 1
            last = t
    return count


def count_episodes(streams_t, streams_s, threshold, dedup_s):
    """Total alert episodes over several streams (one per host)."""
    return sum(episodes(alert_times(t, s, threshold), dedup_s) for t, s in zip(streams_t, streams_s))


# BUDGET ------

def budget_threshold(streams_t, streams_s, allowed, dedup_s):
    """Return the lowest threshold above 0 whose calibrate alert episodes are at most `allowed`."""
    values = np.unique(np.concatenate([np.asarray(s, dtype=float) for s in streams_s]))
    values = values[values > 0]
    if len(values) == 0:
        return np.inf
    # episode count never rises as the threshold rises, so binary search the sorted candidates
    lo, hi = 0, len(values)
    while lo < hi:
        mid = (lo + hi) // 2
        if count_episodes(streams_t, streams_s, values[mid], dedup_s) <= allowed:
            hi = mid
        else:
            lo = mid + 1
    return float(values[lo]) if lo < len(values) else float(np.nextafter(values[-1], np.inf))


# STATE EPISODES ------

def state_episode_starts(times_s, scores, threshold, cooldown_s):
    """Return the start times of alert episodes on one time-ordered host stream.

    An episode opens at an event at or above the threshold and stays open while the score stays there.
    It closes at the first event below the threshold that comes cooldown_s or more after the last event
    at or above it. So a new episode starts at a hit when the event just before it is a miss at least
    cooldown_s after the previous hit.
    """
    t = np.asarray(times_s, dtype=float)
    hit = np.flatnonzero(np.asarray(scores, dtype=float) >= threshold)
    if len(hit) == 0:
        return t[:0]
    prev = hit[:-1]
    cur = hit[1:]
    reopened = (cur - 1 > prev) & (t[cur - 1] - t[prev] >= cooldown_s)
    return np.concatenate([t[hit[:1]], t[cur[reopened]]])


def count_state_episodes(streams_t, streams_s, threshold, cooldown_s):
    """Total state episodes over several streams (one per host or host-day)."""
    return sum(len(state_episode_starts(t, s, threshold, cooldown_s)) for t, s in zip(streams_t, streams_s))


def state_budget_threshold(streams_t, streams_s, allowed, cooldown_s):
    """Return a low threshold above 0 whose state episodes over the streams are at most `allowed`.

    Episode counts are not strictly monotone in the threshold (a lower threshold can merge two episodes),
    so this gallops down from the highest score to the first failing candidate, then binary searches
    between the last passing and that failing candidate. The returned threshold always fits the budget.
    """
    values = np.unique(np.concatenate([np.asarray(s, dtype=float) for s in streams_s]))[::-1]
    values = values[values > 0]
    if len(values) == 0:
        return np.inf

    def fits(i):
        return count_state_episodes(streams_t, streams_s, values[i], cooldown_s) <= allowed

    if not fits(0):
        return float(np.nextafter(values[0], np.inf))
    good, step = 0, 1
    while good + step < len(values) and fits(good + step):
        good += step
        step *= 2
    bad = min(good + step, len(values))
    while bad - good > 1:
        mid = (good + bad) // 2
        if fits(mid):
            good = mid
        else:
            bad = mid
    return float(values[good])

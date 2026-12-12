"""Novelty evidence: first-seen executable, (parent, image) pair and command-line template, per host."""

from score.device.normalize import normalize


# KEYS ------

def keys(image, parent_image, command_line):
    """Return the three novelty keys of one process creation."""
    exe = normalize(image)
    return exe, (normalize(parent_image), exe), normalize(command_line)


# MEMORY ------

def build_memory(train_events):
    """Return {host: (exes, pairs, templates)} seen in that host's benign train process creations."""
    memory = {}
    for host, g in train_events.groupby("host"):
        exes, pairs, templates = set(), set(), set()
        for i, p, c in zip(g["image"], g["parent_image"], g["command_line"]):
            e, pr, t = keys(i, p, c)
            exes.add(e)
            pairs.add(pr)
            templates.add(t)
        memory[host] = (exes, pairs, templates)
    return memory


def score_stream(events, memory):
    """Return the raw novelty score (number of new keys, 0 to 3) per event, learning online within the stream."""
    exes, pairs, templates = (set(s) for s in memory)
    out = []
    for i, p, c in zip(events["image"], events["parent_image"], events["command_line"]):
        e, pr, t = keys(i, p, c)
        out.append((e not in exes) + (pr not in pairs) + (t not in templates))
        exes.add(e)
        pairs.add(pr)
        templates.add(t)
    return out

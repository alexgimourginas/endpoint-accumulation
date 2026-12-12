"""Allowlist baselines: alert on any process whose name, or image and parent pair, was never seen in train."""

from score.device.features import basename


# KEYS ------

def name_key(image, parent_image):
    """Executable name only."""
    return basename(image)


def pair_key(image, parent_image):
    """Full lowercase image and parent image paths."""
    return ((image or "").lower(), (parent_image or "").lower())


# ALLOWLIST ------

def build(train_events, key):
    """Return the set of keys seen in benign train process creations."""
    return {key(i, p) for i, p in zip(train_events["image"], train_events["parent_image"])}


def alerts(events, allowlist, key):
    """Return True for each process creation whose key is not on the allowlist."""
    return [key(i, p) not in allowlist for i, p in zip(events["image"], events["parent_image"])]

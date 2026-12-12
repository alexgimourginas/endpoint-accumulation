"""Layer 2 features: hashed term frequencies of command-line, image and parent image tokens."""

import hashlib
import re
from pathlib import PureWindowsPath

import numpy as np

from score.device.normalize import ae_tokens


# TOKENS ------

SPLIT = re.compile(r"[\s\"'\\/=,;|()<>]+")
NUMBER = re.compile(r"^\d+$")


def basename(path):
    """Return the lowercase file name of a Windows path, or empty."""
    return PureWindowsPath(path).name.lower() if path else ""


def tokens(command_line, image, parent_image):
    """Return prefixed tokens for one process: cmd: per command-line token, img: and par: per file name."""
    out = []
    for tok in SPLIT.split((command_line or "").lower()):
        if tok:
            out.append("cmd:<num>" if NUMBER.match(tok) else f"cmd:{tok}")
    out.append(f"img:{basename(image)}")
    out.append(f"par:{basename(parent_image)}")
    return out


# VECTORS ------

def bucket(token, size):
    """Map a token to a stable bucket (Python's hash() changes per run)."""
    return int.from_bytes(hashlib.md5(token.encode("utf-8")).digest()[:8], "little") % size


def vector(toks, size):
    """Return the term-frequency vector of a token list, normalised by token count as in v1."""
    vec = np.zeros(size, dtype=np.float32)
    for tok in toks:
        vec[bucket(tok, size)] += 1
    if toks:
        vec /= len(toks)
    return vec


def matrix(events, size):
    """Return one row per process creation event in a frame with command_line, image and parent_image."""
    rows = [vector(tokens(c, i, p), size)
            for c, i, p in zip(events["command_line"], events["image"], events["parent_image"])]
    return np.vstack(rows) if rows else np.zeros((0, size), dtype=np.float32)


def ae_matrix(events, size):
    """Return hashed vectors of namespaced, normalised tokens (img:, par:, cmd:) per process creation."""
    rows = [vector(ae_tokens(c, i, p), size)
            for c, i, p in zip(events["command_line"], events["image"], events["parent_image"])]
    return np.vstack(rows) if rows else np.zeros((0, size), dtype=np.float32)


def count_matrix(events, columns, cap):
    """Return per-process action counts scaled to [0, 1] as log(1 + n) / log(1 + cap), clipped at 1."""
    counts = events[columns].to_numpy(dtype=np.float32)
    return np.minimum(np.log1p(counts) / np.log1p(cap), 1.0).astype(np.float32)


def ae_matrix_with_counts(events, size, columns, cap):
    """Return the hashed token vectors with the scaled per-process action counts appended."""
    return np.hstack([ae_matrix(events, size), count_matrix(events, columns, cap)])

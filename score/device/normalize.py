"""Normalises paths and command lines so per-run values (numbers, GUIDs, temp names, user names) do not look new."""

import re


# PATTERNS ------

GUID = re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?")
USER_DIR = re.compile(r"(c:\\(?:users|documents and settings)\\)[^\\\"'\s]+")
TEMP_PATH = re.compile(r"(?:c:\\users\\<user>\\appdata\\local\\temp|c:\\windows\\temp)(?:\\[^\"'\s]*)?")
HEX = re.compile(r"\b0x[0-9a-f]+\b")
NUMBER = re.compile(r"\d+")
SPLIT = re.compile(r"[\s\"'\\/=,;|()]+")


# NORMALISE ------

def normalize(text):
    """Lowercase, then replace GUIDs, user folder names, temp paths, hex and digit runs with placeholders."""
    s = (text or "").lower()
    s = GUID.sub("<guid>", s)
    s = USER_DIR.sub(r"\1<user>", s)
    s = TEMP_PATH.sub("<temp>", s)
    s = HEX.sub("<hex>", s)
    return NUMBER.sub("<num>", s)


def template_tokens(command_line):
    """Split a normalised command line into tokens."""
    return [t for t in SPLIT.split(normalize(command_line)) if t]


def ae_tokens(command_line, image, parent_image):
    """Return namespaced tokens for Layer 2: img: and par: normalised paths, cmd: template tokens."""
    return ([f"img:{normalize(image)}", f"par:{normalize(parent_image)}"]
            + [f"cmd:{t}" for t in template_tokens(command_line)])

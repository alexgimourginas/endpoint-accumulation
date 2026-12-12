"""Evidence on OpTC: Sigma field coverage, rules that cannot fire, and how often each source scores.

eCAR process creations carry the image, parent image, command line, user, pid and parent pid; the parent's command
line and user are filled from the parent's own create event. Sysmon-only fields (hashes, original file name,
integrity level, PE metadata, current directory, logon id, terminal session) do not exist in eCAR.
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json
import re

import numpy as np

from device_research import evidence as ev
from device_research.experiments.optc_eval import frame, seed_points
from device_research.loaders import optc_ecar
from device_research.settings import REPO_ROOT
from score.device import config
from score.device.sigma_layer import FIELD_MAP


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "optc_evidence.json"
MD_FILE = RESULTS_DIR / "optc_evidence.md"
GROUPS = ["train", "test_background", "attack"]


# ANALYSIS ------

def main():
    """Write field coverage, rule usability, fired rules and per-source scoring rates (mean over seeds)."""
    dcfg = config.load()
    _, procs = frame()
    coverage = {f: float(procs[col].notna().mean()) for f, col in FIELD_MAP.items()}
    missing = {f for f, share in coverage.items() if share == 0}
    rules, hits = ev.sigma_hits(procs, dcfg)
    usable = [r for r in rules if not r["skipped"]]
    needs_missing = [r for r in usable
                     if any(re.search(rf"\b{f}\b", r["sql"]) for f in missing)]
    only_missing = [r for r in needs_missing
                    if not any(re.search(rf"\b{f}\b", r["sql"]) for f in set(FIELD_MAP) - missing)]
    pos = {k: i for i, k in enumerate(procs.index)}
    part = procs["part"].to_numpy()
    titles = {r["id"]: r["title"] for r in rules}
    fired = []
    for rid, keys in hits.items():
        p = part[[pos[k] for k in keys]]
        fired.append({"title": titles[rid], **{g: int((p == g).sum()) for g in GROUPS}})
    fired.sort(key=lambda x: -(x["attack"] * 1000 + x["test_background"]))

    rates = {}
    for seed in dcfg["layer2_windows"]["seeds"]:
        pts = seed_points(procs, dcfg, seed)
        for src, p in pts.items():
            for g in GROUPS:
                m = part == g
                rates.setdefault(src, {}).setdefault(g, []).append(
                    (float((p[m] > 0).mean()), float(p[m].mean())))
    rates = {src: {g: {"nonzero": float(np.mean([x[0] for x in v])), "mean_points": float(np.mean([x[1] for x in v]))}
                   for g, v in d.items()} for src, d in rates.items()}
    report = {"field_coverage": coverage, "missing_fields": sorted(missing),
              "rules_usable": len(usable), "rules_needing_missing_field": len(needs_missing),
              "rules_only_missing_fields": len(only_missing), "rules_fired": fired,
              "source_rates": rates, "count_features": optc_ecar.COUNT_COLUMNS}
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_FILE.write_text(json.dumps(report, indent=1), encoding="utf-8")
    write_markdown(report)
    print(MD_FILE.read_text(encoding="utf-8"))


# REPORT ------

def write_markdown(r):
    """Write coverage, rule counts, fired rules and source rates."""
    lines = ["# Evidence on OpTC", "",
             "## Sigma fields from eCAR", "",
             "Share of OpTC process creations with a value for each field the Sigma backend can query.", "",
             "| Sigma field | Share with a value |", "|---|---|"]
    lines += [f"| {f} | {s:.3f} |" for f, s in r["field_coverage"].items()]
    lines += ["", f"Missing entirely in eCAR: {', '.join(r['missing_fields'])}. Of {r['rules_usable']} converted "
              f"process_creation rules, {r['rules_needing_missing_field']} reference at least one missing field "
              f"(an OR branch on such a field can still match through another field), and "
              f"{r['rules_only_missing_fields']} reference only missing fields and can never fire on OpTC.", "",
              "## Rules that fired", "", "| Rule | Train | Test background | Attack |", "|---|---|---|---|"]
    lines += [f"| {x['title']} | {x['train']} | {x['test_background']} | {x['attack']} |" for x in r["rules_fired"]]
    lines += ["", "## How often each source scores (points above 0, mean over seeds)", "",
              "Autoencoder features: hashed command-line, image and parent tokens plus counts of the process's own "
              "actions in its first minute: " + ", ".join(r["count_features"]) + ".", "",
              "| Source | Train (OOF) | Test background | Attack | Mean points on attack |", "|---|---|---|---|---|"]
    for src, d in r["source_rates"].items():
        lines.append(f"| {src} | {d['train']['nonzero']:.4f} | {d['test_background']['nonzero']:.4f} | "
                     f"{d['attack']['nonzero']:.3f} | {d['attack']['mean_points']:.1f} |")
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

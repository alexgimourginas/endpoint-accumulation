"""Profiles process lineage on ATLASv2 and picks lineage roots from the train days only.

Reports how many process creations get a parent link (Sysmon GUID or live-pid fallback), then, on the train
split, how much of the process tree each image heads. The root rule from config/device.yaml is applied and the
result is checked against the configured root list.
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json

import pandas as pd

from device_research import evidence as ev
from device_research import lineage as rl
from device_research.experiments.v2_evidence_1x import load_events
from device_research.settings import REPO_ROOT, load_config
from score.device import config


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "lineage_roots.json"
MD_FILE = RESULTS_DIR / "lineage_roots.md"
TOP = 30


# PROFILE ------

def rule_roots(profile, rule):
    """Return the images that pass the root rule."""
    return sorted(r["image"] for r in profile
                  if r["descendant_share"] >= rule["min_descendant_share"]
                  or r["distinct_child_images"] >= rule["min_distinct_child_images"])


def main():
    """Write link coverage, the train root profile and the rule outcome."""
    lcfg = config.load()["lineage"]
    days = load_config()["atlasv2"]["lodo_days"]
    events = ev.add_lodo_columns(load_events(), days)
    procs = events[events["event_id"] == 1].sort_values(["stream", "t", "record_id"], kind="stable")
    parent, method = rl.stream_links(events, procs, "capture_id")
    procs = procs.assign(method=method)
    coverage = (procs.groupby(["host", "part"])["method"].value_counts(normalize=True).unstack(fill_value=0.0))
    attack = procs[procs["label"] == "attack"]["method"].value_counts().to_dict()
    train = (procs["part"] == "train").to_numpy()
    profile = rl.root_profile(procs, parent, train)
    chosen = rule_roots(profile, lcfg["root_rule"])
    report = {
        "link_coverage": {f"{h}/{p}": r.to_dict() for (h, p), r in coverage.iterrows()},
        "attack_process_links": attack,
        "train_processes": int(train.sum()),
        "rule": lcfg["root_rule"],
        "rule_roots": chosen,
        "configured_roots": sorted(lcfg["roots"]),
        "matches_config": chosen == sorted(lcfg["roots"]),
        "profile": profile[:TOP],
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_FILE.write_text(json.dumps(report, indent=1), encoding="utf-8")
    write_markdown(report, coverage)
    print(MD_FILE.read_text(encoding="utf-8"))


# REPORT ------

def write_markdown(r, coverage):
    """Write the coverage table, the train profile and the chosen roots."""
    rule = r["rule"]
    lines = [
        "# Process lineage on ATLASv2 and lineage roots", "",
        "## Parent links", "",
        "Sysmon in ATLASv2 often could not resolve a new process's parent: it logged the zero ParentProcessGuid "
        "and ParentImage `-` (98% of h1 benign process creations, 25% of h2). ParentProcessId is always present, "
        "so the parent is taken from the GUID when recorded, otherwise from the live process with that pid "
        "(created earlier in the capture and not yet terminated by EID 5). `none`: the parent was started "
        "before the capture began (on h2, almost all of these are children of the Carbon Black sensor "
        "repmgr.exe, itself a root).", "",
        "| Host / part | guid | pid | none |", "|---|---|---|---|"]
    for (h, p), row in coverage.iterrows():
        lines.append(f"| {h} / {p} | {row.get('guid', 0):.3f} | {row.get('pid', 0):.3f} | {row.get('none', 0):.3f} |")
    lines += ["", "Labeled attack process creations: "
              + ", ".join(f"{k} {v}" for k, v in r["attack_process_links"].items()) + ".", "",
              f"## Root profile on the train days ({r['train_processes']} process creations)", "",
              "descendant share: share of train process creations that descend from a process of this image. "
              "Links are those resolved above, before any root cut.", "",
              "| Image | Processes | Children | Distinct child images | Descendant share | Max descendants |",
              "|---|---|---|---|---|---|"]
    for p in r["profile"]:
        lines.append(f"| {p['image']} | {p['processes']} | {p['children']} | {p['distinct_child_images']} | "
                     f"{p['descendant_share']:.4f} | {p['max_descendants']} |")
    lines += ["", "## Roots", "",
              f"Rule: descendant share at least {rule['min_descendant_share']} or at least "
              f"{rule['min_distinct_child_images']} distinct child images. It selects: "
              + ", ".join(f"`{x}`" for x in r["rule_roots"]) + ".",
              "", "Configured roots (config/device.yaml `lineage.roots`): "
              + ", ".join(f"`{x}`" for x in r["configured_roots"])
              + (". They match the rule." if r["matches_config"] else ". They do NOT match the rule."), "",
              "userinit.exe and winlogon.exe sit above explorer.exe but start only one or two child images, so the "
              "rule leaves them out; explorer.exe being a root already stops inheritance below them."]
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

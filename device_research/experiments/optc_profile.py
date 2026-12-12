"""Profiles the OpTC hosts in the cache (config/research.yaml optc.hosts): event types, creations, labels, roots.

Lineage roots are picked on the OpTC train days with the same rule as ATLASv2 (config/device.yaml
lineage.root_rule), since OpTC runs Windows 10 with different service hosts.
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json

import pandas as pd

from device_research import evidence as ev
from device_research import lineage as rl
from device_research.experiments.lineage_roots import rule_roots
from device_research.loaders import optc_ecar
from device_research.settings import REPO_ROOT
from score.device import config


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "optc_profile.json"
MD_FILE = RESULTS_DIR / "optc_profile.md"
TOP_TYPES = 14


# PROFILE ------

def main():
    """Write per-host event counts, labels and the OpTC lineage roots."""
    c = optc_ecar.cfg()
    types = json.loads((optc_ecar.cache_root() / "event_types.json").read_text(encoding="utf-8"))
    per_host = {}
    for key, counts in types.items():
        host = key.split("/")[0]
        acc = per_host.setdefault(host, {})
        for t, n in counts.items():
            acc[t] = acc.get(t, 0) + n
    events = ev.add_lodo_columns(optc_ecar.load_events(), c["lodo_days"])
    procs = events[events["event_id"] == 1].sort_values(["stream", "t", "record_id"], kind="stable")
    labels = optc_ecar.load_labels()
    hosts = sorted(procs["host"].unique())
    creations = procs.groupby(["host", "split"]).size().unstack(fill_value=0)
    days = procs.groupby("host")["timestamp"].agg(["min", "max"])
    lab = labels[labels["host"].isin(hosts)].groupby(["host", "scenario", "status"]).size().unstack(fill_value=0)
    others = labels[~labels["host"].isin(hosts)].groupby("scenario").size().to_dict()

    parent, method = rl.stream_links(events, procs, "capture_id")
    train = (procs["part"] == "train").to_numpy()
    profile = rl.root_profile(procs, parent, train)
    roots = rule_roots(profile, config.load()["lineage"]["root_rule"])
    report = {
        "hosts": hosts,
        "event_types": per_host,
        "process_creations": {h: r.to_dict() for h, r in creations.iterrows()},
        "time_range": {h: [str(r["min"]), str(r["max"])] for h, r in days.iterrows()},
        "labels": {f"{h}/{s}": r.to_dict() for (h, s), r in lab.iterrows()},
        "labels_on_other_hosts": others,
        "link_methods": pd.Series(method).value_counts().to_dict(),
        "train_processes": int(train.sum()),
        "rule_roots": roots,
        "configured_roots": sorted(c["lineage_roots"]),
        "root_profile": profile[:25],
    }
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_FILE.write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    write_markdown(report)
    print(MD_FILE.read_text(encoding="utf-8"))


# REPORT ------

def write_markdown(r):
    """Write the profile tables."""
    hosts = r["hosts"]
    totals = {h: sum(r["event_types"][h].values()) for h in hosts}
    top = sorted({t for h in hosts for t in r["event_types"][h]},
                 key=lambda t: -sum(r["event_types"][h].get(t, 0) for h in hosts))
    lines = [f"# OpTC: the {len(hosts)} hosts in the cache", "",
             "Corrected release (doi:10.57745/UXCWOC), eCAR events, Sep 16-25 2019. Train: UTC Sep 16-19 "
             "(leave-one-day-out); test: Sep 20-25 (attacks Sep 23-25).", "",
             "## Events per type (all days, millions)", "",
             "| Object:action | " + " | ".join(hosts) + " |", "|---|" + "---|" * len(hosts)]
    for t in top[:TOP_TYPES]:
        lines.append(f"| {t} | " + " | ".join(f"{r['event_types'][h].get(t, 0) / 1e6:.3f}" for h in hosts) + " |")
    lines.append("| all | " + " | ".join(f"{totals[h] / 1e6:.1f}" for h in hosts) + " |")
    lines += ["", "## Process creations", "", "| Host | Train | Test | First | Last |", "|---|---|---|---|---|"]
    for h in hosts:
        pc = r["process_creations"][h]
        lines.append(f"| {h} | {pc.get('train', 0)} | {pc.get('test', 0)} | {r['time_range'][h][0][:16]} | "
                     f"{r['time_range'][h][1][:16]} |")
    lines += ["", "## Labeled malicious processes (corrected ground truth)", "",
              "observable: a PROCESS CREATE with that pid within the label tolerance of the labeled start. "
              "unobservable: the process was created before the host's data or its create event is missing.", "",
              "| Host / scenario | Observable | Unobservable |", "|---|---|---|"]
    for k, v in r["labels"].items():
        lines.append(f"| {k} | {v.get('observable', 0)} | {v.get('unobservable', 0)} |")
    lines += ["", "Labeled processes on hosts not downloaded: "
              + ", ".join(f"{k}: {v}" for k, v in r["labels_on_other_hosts"].items()) + ".", "",
              "## Lineage roots on OpTC train days", "",
              f"Parent links (all process creations): "
              + ", ".join(f"{k} {v}" for k, v in r["link_methods"].items()) + ".", "",
              "| Image | Processes | Children | Distinct child images | Descendant share |", "|---|---|---|---|---|"]
    for p in r["root_profile"][:15]:
        lines.append(f"| {p['image']} | {p['processes']} | {p['children']} | {p['distinct_child_images']} | "
                     f"{p['descendant_share']:.4f} |")
    same = r["rule_roots"] == r["configured_roots"]
    lines += ["", "Rule (same as ATLASv2) selects: " + ", ".join(f"`{x}`" for x in r["rule_roots"]) + ". "
              "Configured OpTC roots (config/research.yaml optc.lineage_roots, derived on the first five hosts and "
              "kept unchanged for the enlarged set, as pre-registered): "
              + ", ".join(f"`{x}`" for x in r["configured_roots"]) + (". They match." if same else ". MISMATCH.")]
    MD_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()

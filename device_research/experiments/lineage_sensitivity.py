"""Lineage accumulation on ATLASv2 at 1x and in the score-level sensitivity framework, next to the other accumulators.

Evidence is summed along process lineage with no time decay (`lineage`: the process plus its ancestors;
`lineage_tree`: every process so far in the same lineage component, siblings included), with inheritance
stopped at the lineage roots in config/device.yaml. Thresholds, alert episodes, seeds, placements, ablations
and host spread are exactly those of score_sensitivity; placed attack steps keep their own parent-child links
and never link to benign processes.
"""

# TensorFlow fails to initialise on Windows if pyarrow (pulled in by pandas) loads first
import tensorflow  # noqa: F401

import json

from device_research import evidence as ev
from device_research import lineage as rl
from device_research.experiments import score_sensitivity as ss
from device_research.experiments.v2_evidence_1x import load_events
from device_research.settings import REPO_ROOT, load_config
from score.device import config


# SETTINGS ------

RESULTS_DIR = REPO_ROOT / "device_research" / "results"
JSON_FILE = RESULTS_DIR / "lineage_sensitivity.json"
MD_FILE = RESULTS_DIR / "lineage_sensitivity.md"
LINEAGE = ["lineage", "lineage_tree"]


# HEADLINE ------

def headline(report):
    """Return Markdown lines: unmasked detections (detected minus masked) per accumulator, gap and spread."""
    s, m = report["setup"], report["matrix"]
    gaps = ["in_capture"] + [str(g) for g in s["gaps_s"]]
    label = {"in_capture": "1x", "original": "orig", "60": "1m", "600": "10m", "3600": "1h", "21600": "6h"}
    lines = ["## Headline: unmasked detections of 16, all sources", "",
             "Detected minus masked, mean over seeds. Single host first, then split across h1 and h2.", ""]
    for b in s["budgets"]:
        head = [f"{label[g]}" for g in gaps] + [f"split {label[g]}" for g in gaps[1:]]
        lines += [f"Budget {b}/host-week", "", "| Accumulator | " + " | ".join(head) + " |",
                  "|---|" + "---|" * len(head)]
        for n in s["accumulators"]:
            row = []
            for spread, gs in (("single", gaps), ("split", gaps[1:])):
                for g in gs:
                    c = m[n][str(b)][g]["none"][spread]
                    row.append(f"{c['detected']['mean'] - (c['masked']['mean'] if c['masked'] else 0.0):.1f}")
            lines.append(f"| {n} | " + " | ".join(row) + " |")
        lines.append("")
    return lines


# MAIN ------

def main():
    """Run every accumulator plus the lineage ones and write JSON and Markdown."""
    dcfg = config.load()
    days = load_config()["atlasv2"]["lodo_days"]
    events = ev.add_lodo_columns(load_events(), days)
    procs = events[events["event_id"] == 1].sort_values(["stream", "t", "record_id"], kind="stable")
    parent, raw_parent, method = rl.lineage_parents(events, procs, dcfg["lineage"]["roots"])
    names = ev.accumulator_names(dcfg["calibrated"]["accumulators"]) + LINEAGE
    report = ss.run(procs, names, parent)
    report["setup"]["lineage"] = {"roots": dcfg["lineage"]["roots"],
                                  "linked_share": float((parent >= 0).mean()),
                                  "resolved_share_before_cuts": float((raw_parent >= 0).mean())}
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_FILE.write_text(json.dumps(report, indent=1, default=str), encoding="utf-8")
    write(report)
    print(MD_FILE.read_text(encoding="utf-8"))


def write(report):
    """Write the lineage report: setup, headline, then the full tables."""
    lin = report["setup"]["lineage"]
    extra = [
        "Lineage: `lineage` sums the process's evidence and its ancestors' accumulated risk; `lineage_tree` sums "
        "every process created so far in the same component. No time decay in either. Inheritance stops at "
        + ", ".join(f"`{r}`" for r in lin["roots"]) + f" (chosen on train days, see lineage_roots.md). "
        f"{lin['resolved_share_before_cuts']:.3f} of process creations have a resolved parent; "
        f"{lin['linked_share']:.3f} keep one after root cuts and per-stream cuts.", "",
        "Placement keeps each attack's own parent-child links (to other attack steps on the same host). Links "
        "from attack steps to non-attack processes are dropped when steps are placed, and links to steps put on "
        "the other host are dropped in the split spread, so splitting breaks lineage. `1x in capture` uses the "
        "capture's full lineage.", "",
    ] + headline(report)
    ss.write_markdown(report, MD_FILE, "Lineage accumulation on ATLASv2: 1x and score-level sensitivity", extra)


if __name__ == "__main__":
    import sys
    if "--report-only" in sys.argv:
        write(json.loads(JSON_FILE.read_text(encoding="utf-8")))
        print(MD_FILE.read_text(encoding="utf-8"))
    else:
        main()
